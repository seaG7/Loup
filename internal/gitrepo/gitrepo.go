package gitrepo

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrShallowNoMergeBase is returned when a shallow clone lacks merge-base history.
var ErrShallowNoMergeBase = errors.New("shallow repository lacks merge-base history")

// ChangeKind classifies a file change in a diff.
type ChangeKind string

const (
	ChangeAdded    ChangeKind = "A"
	ChangeModified ChangeKind = "M"
	ChangeDeleted  ChangeKind = "D"
	ChangeRenamed  ChangeKind = "R"
	ChangeCopied   ChangeKind = "C"
)

// FileChange represents one changed file in a commit range or working tree.
type FileChange struct {
	Kind      ChangeKind
	Path      string // POSIX slash path (new path for renames)
	OldPath   string // populated for renames/copies
	OldMode   string
	NewMode   string
	OldOID    string
	NewOID    string
	Untracked bool
}

// CommitInfo summarizes a commit from first-parent history.
type CommitInfo struct {
	SHA       string
	ParentSHA string
	Subject   string
	Author    string
	Timestamp time.Time
}

// WorktreeInfo describes an active git worktree.
type WorktreeInfo struct {
	Path   string
	HEAD   string
	Branch string
}

// Repo is a pure-Go, CGO-free handle to a Git repository / worktree.
type Repo struct {
	TopLevel  string
	GitDir    string
	CommonDir string
	IsShallow bool
}

// Open locates the Git repository containing dir (supports worktrees).
func Open(ctx context.Context, dir string) (*Repo, error) {
	out, err := runGit(ctx, dir, "rev-parse", "--show-toplevel", "--git-dir", "--git-common-dir", "--is-shallow-repository")
	if err != nil {
		return nil, fmt.Errorf("open git repo at %s: %w", dir, err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 4 {
		return nil, fmt.Errorf("unexpected git rev-parse output: %q", out)
	}

	top := filepath.Clean(strings.TrimSpace(lines[0]))
	gitDir := resolvePath(dir, strings.TrimSpace(lines[1]))
	commonDir := resolvePath(dir, strings.TrimSpace(lines[2]))
	isShallow := strings.TrimSpace(lines[3]) == "true"

	return &Repo{
		TopLevel:  top,
		GitDir:    gitDir,
		CommonDir: commonDir,
		IsShallow: isShallow,
	}, nil
}

func resolvePath(base, p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Clean(filepath.Join(base, p))
}

// CacheDir returns the worktree-isolated Loup cache directory (<git-dir>/loup).
func (r *Repo) CacheDir() string {
	return filepath.Join(r.GitDir, "loup")
}

// CurrentBranch returns the checked-out branch name (or "HEAD" if detached).
func (r *Repo) CurrentBranch(ctx context.Context) string {
	out, err := r.git(ctx, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return "HEAD"
	}
	return strings.TrimSpace(out)
}

// HeadSHA returns the full HEAD commit SHA (empty if repository has no commits).
func (r *Repo) HeadSHA(ctx context.Context) (string, error) {
	return r.ResolveCommitSHA(ctx, "HEAD")
}

// ResolveCommitSHA resolves any git ref (branch, tag, HEAD~1, SHA) to its full 40-char commit SHA.
func (r *Repo) ResolveCommitSHA(ctx context.Context, ref string) (string, error) {
	out, err := r.git(ctx, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (r *Repo) resolveLocalOrOrigin(ctx context.Context, ref string) string {
	if ref == "" {
		return ""
	}
	if _, err := r.git(ctx, "rev-parse", "--verify", "--quiet", ref+"^{commit}"); err == nil {
		return ref
	}
	if !strings.HasPrefix(ref, "origin/") && !strings.HasPrefix(ref, "refs/") {
		if _, err := r.git(ctx, "rev-parse", "--verify", "--quiet", "origin/"+ref+"^{commit}"); err == nil {
			return "origin/" + ref
		}
	}
	return ref
}

// ResolveDefaultBranch resolves the base branch dynamically without hardcoding "main".
// Priority: explicitBase -> CI PR base env (GITHUB_BASE_REF / CI_MERGE_REQUEST_TARGET_BRANCH_NAME) ->
// configDefault (if != "auto") -> CI repo default env -> origin/HEAD -> HEAD.
// Automatically falls back to origin/<ref> when only remote tracking refs exist (GitHub Actions / GitLab CI!).
func (r *Repo) ResolveDefaultBranch(ctx context.Context, explicitBase, configDefault string) string {
	if explicitBase != "" {
		return r.resolveLocalOrOrigin(ctx, explicitBase)
	}
	// SECURITY P0: CI PR target branch env vars ALWAYS override repo configDefault so an untrusted
	// PR-HEAD `loup.toml` setting `default_branch = "HEAD~1"` can never skip earlier PR commits!
	if prBase := cmp.Or(
		os.Getenv("GITHUB_BASE_REF"),
		os.Getenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME"),
	); prBase != "" {
		return r.resolveLocalOrOrigin(ctx, prBase)
	}
	if configDefault != "" && configDefault != "auto" {
		return r.resolveLocalOrOrigin(ctx, configDefault)
	}
	if ci := cmp.Or(
		os.Getenv("GITHUB_EVENT_REPOSITORY_DEFAULT_BRANCH"),
		os.Getenv("CI_DEFAULT_BRANCH"),
	); ci != "" {
		return r.resolveLocalOrOrigin(ctx, ci)
	}
	if out, err := r.git(ctx, "symbolic-ref", "--short", "refs/remotes/origin/HEAD"); err == nil {
		ref := strings.TrimSpace(out)
		if ref != "" {
			local := strings.TrimPrefix(ref, "origin/")
			if _, verifyErr := r.git(ctx, "rev-parse", "--verify", "--quiet", local+"^{commit}"); verifyErr == nil {
				return local
			}
			return ref
		}
	}
	return cmp.Or(r.CurrentBranch(ctx), "HEAD")
}

// ListWorkingFiles returns all existing tracked + non-ignored untracked POSIX relative paths
// (respects .gitignore, excludes unstaged deleted tracked files, gitlinks/submodules 160000, and symlinks 120000!).
// Runs `--stage -z` and `-d -o --exclude-standard -t -z` in parallel (1 git round-trip instead of 3 sequential forks).
func (r *Repo) ListWorkingFiles(ctx context.Context) ([]string, error) {
	var (
		rawStage []byte
		stageErr error
		rawDO    []byte
		doErr    error
		wg       sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		rawStage, stageErr = r.gitBytes(ctx, "-c", "core.quotepath=false", "ls-files", "--stage", "-z")
	}()
	go func() {
		defer wg.Done()
		rawDO, doErr = r.gitBytes(ctx, "-c", "core.quotepath=false", "ls-files", "-d", "-o", "--exclude-standard", "-t", "-z")
	}()
	wg.Wait()
	if stageErr != nil {
		return nil, fmt.Errorf("git ls-files --stage: %w", stageErr)
	}
	deleted := make(map[string]bool)
	var others []string
	if doErr == nil && len(rawDO) > 0 {
		for entry := range bytes.SplitSeq(rawDO, []byte{0}) {
			if len(entry) < 3 || entry[1] != ' ' {
				continue
			}
			tag := entry[0]
			p := strings.ReplaceAll(filepath.ToSlash(string(entry[2:])), `\`, "/")
			if p == "" {
				continue
			}
			switch tag {
			case 'R':
				deleted[p] = true
			case '?':
				others = append(others, p)
			}
		}
	}
	seen := make(map[string]struct{})
	var out []string
	for entry := range bytes.SplitSeq(rawStage, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		meta, pathBytes, ok := bytes.Cut(entry, []byte{'\t'})
		if !ok || len(pathBytes) == 0 {
			continue
		}
		// Skip gitlinks/submodules (160000) and symlinks (120000) cleanly!
		if bytes.HasPrefix(meta, []byte("160000 ")) || bytes.HasPrefix(meta, []byte("120000 ")) {
			continue
		}
		p := strings.ReplaceAll(filepath.ToSlash(string(pathBytes)), `\`, "/")
		if deleted[p] {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	for _, p := range others {
		if _, ok := seen[p]; ok {
			continue
		}
		if info, lErr := os.Lstat(filepath.Join(r.TopLevel, filepath.FromSlash(p))); lErr == nil && (info.Mode()&os.ModeSymlink != 0 || info.IsDir()) {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	slices.Sort(out)
	return out, nil
}

// MergeBase finds the common ancestor between baseRef and headRef.
func (r *Repo) MergeBase(ctx context.Context, baseRef, headRef string) (string, error) {
	if strings.HasPrefix(baseRef, "-") || strings.HasPrefix(headRef, "-") {
		return "", fmt.Errorf("invalid git ref starting with '-'")
	}
	out, err := r.git(ctx, "merge-base", baseRef, headRef)
	if err != nil {
		low := strings.ToLower(err.Error())
		if r.IsShallow && !strings.Contains(low, "not a valid object name") && !strings.Contains(low, "unknown revision") {
			return "", fmt.Errorf("%w (base=%s head=%s): %v", ErrShallowNoMergeBase, baseRef, headRef, err)
		}
		return "", fmt.Errorf("merge-base %s %s: %w", baseRef, headRef, err)
	}
	return strings.TrimSpace(out), nil
}

// DiffRange compares baseRef..headRef using null-terminated raw diff with rename detection (-M40%).
// Submodules (mode 160000) are automatically skipped.
func (r *Repo) DiffRange(ctx context.Context, baseRef, headRef string) ([]FileChange, error) {
	if strings.HasPrefix(baseRef, "-") || strings.HasPrefix(headRef, "-") {
		return nil, fmt.Errorf("invalid git ref starting with '-'")
	}
	raw, err := r.gitBytes(ctx, "-c", "core.quotepath=false", "-c", "diff.renameLimit=10000", "diff", "--raw", "-z", "-M40%", baseRef, headRef)
	if err != nil {
		return nil, fmt.Errorf("git diff %s..%s: %w", baseRef, headRef, err)
	}
	return parseRawDiffZ(raw), nil
}

// EmptyTreeSHA is Git's universal empty-tree hash for unborn-HEAD (0-commit) repository diffs.
const EmptyTreeSHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// DiffWorkingTree compares baseRef against the live working tree (staged + unstaged + untracked).
// On unborn HEAD (0-commit repositories), falls back cleanly to Git's EmptyTreeSHA.
func (r *Repo) DiffWorkingTree(ctx context.Context, baseRef string) ([]FileChange, error) {
	if strings.HasPrefix(baseRef, "-") {
		return nil, fmt.Errorf("invalid git ref starting with '-'")
	}
	raw, err := r.gitBytes(ctx, "-c", "core.quotepath=false", "-c", "diff.renameLimit=10000", "diff", "--raw", "-z", "-M40%", baseRef)
	if err != nil {
		if baseRef == "HEAD" && isUnbornHeadErr(err) {
			raw, err = r.gitBytes(ctx, "-c", "core.quotepath=false", "-c", "diff.renameLimit=10000", "diff", "--raw", "-z", "-M40%", EmptyTreeSHA)
		}
		if err != nil {
			return nil, fmt.Errorf("git diff working tree against %s: %w", baseRef, err)
		}
	}
	changes := parseRawDiffZ(raw)

	// Append untracked non-ignored files so AI-created new files are verified pre-commit.
	untrackedRaw, err := r.gitBytes(ctx, "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard", "-z")
	if err == nil && len(untrackedRaw) > 0 {
		seen := make(map[string]struct{}, len(changes))
		for _, c := range changes {
			seen[c.Path] = struct{}{}
		}
		for entry := range bytes.SplitSeq(untrackedRaw, []byte{0}) {
			if len(entry) == 0 {
				continue
			}
			p := filepath.ToSlash(string(entry))
			if _, ok := seen[p]; ok {
				continue
			}
			changes = append(changes, FileChange{
				Kind:      ChangeAdded,
				Path:      p,
				NewMode:   "100644",
				Untracked: true,
			})
		}
	}
	return changes, nil
}

// DiffStaged compares baseRef (default HEAD, falling back to EmptyTreeSHA on 0-commit repos)
// strictly against the Git index (staged files only — never scanning unrelated unstaged/untracked drafts).
func (r *Repo) DiffStaged(ctx context.Context, baseRef string) ([]FileChange, error) {
	if baseRef == "" {
		baseRef = "HEAD"
	}
	if strings.HasPrefix(baseRef, "-") {
		return nil, fmt.Errorf("invalid git ref starting with '-'")
	}
	raw, err := r.gitBytes(ctx, "-c", "core.quotepath=false", "-c", "diff.renameLimit=10000", "diff", "--cached", "--raw", "-z", "-M40%", baseRef)
	if err != nil {
		if baseRef == "HEAD" && isUnbornHeadErr(err) {
			raw, err = r.gitBytes(ctx, "-c", "core.quotepath=false", "-c", "diff.renameLimit=10000", "diff", "--cached", "--raw", "-z", "-M40%", EmptyTreeSHA)
		}
		if err != nil {
			return nil, fmt.Errorf("git diff staged against %s: %w", baseRef, err)
		}
	}
	return parseRawDiffZ(raw), nil
}

func isUnbornHeadErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "ambiguous argument 'head'") ||
		strings.Contains(low, "unknown revision") ||
		strings.Contains(low, "bad revision") ||
		strings.Contains(low, "not a valid object name")
}

// DiffNumStat returns total added + deleted text lines across a commit range or working tree
// (including newly created untracked text files when headRef == "").
func (r *Repo) DiffNumStat(ctx context.Context, baseRef, headRef string) int {
	total := 0
	for _, n := range r.DiffNumStatByFile(ctx, baseRef, headRef) {
		total += n
	}
	return total
}

// DiffNumStatByFile returns per-file added + deleted text lines across a commit range or working tree
// (including untracked text files when headRef == "").
func (r *Repo) DiffNumStatByFile(ctx context.Context, baseRef, headRef string) map[string]int {
	out := make(map[string]int)
	if strings.HasPrefix(baseRef, "-") || strings.HasPrefix(headRef, "-") {
		return out
	}
	args := []string{"-c", "core.quotepath=false", "-c", "diff.renameLimit=10000", "diff", "--numstat", "--ignore-cr-at-eol", "-z", "-M40%"}
	if headRef != "" {
		args = append(args, baseRef+".."+headRef)
	} else if baseRef != "" {
		args = append(args, baseRef)
	}
	if raw, err := r.gitBytes(ctx, args...); err == nil && len(raw) > 0 {
		tokens := bytes.Split(raw, []byte{0})
		for i := 0; i < len(tokens); i++ {
			tok := tokens[i]
			if len(tok) == 0 {
				continue
			}
			// Format with -z: "<add>\t<del>\t<path>" or for renames "<add>\t<del>\t\0<old>\0<new>"
			parts := bytes.SplitN(tok, []byte{'\t'}, 3)
			if len(parts) < 3 {
				continue
			}
			addN, _ := strconv.Atoi(string(parts[0]))
			delN, _ := strconv.Atoi(string(parts[1]))
			relPath := string(parts[2])
			if relPath == "" && i+2 < len(tokens) {
				// Rename entry: parts[2] is empty, followed by oldPath and newPath NUL-terminated tokens.
				relPath = string(tokens[i+2])
				i += 2
			}
			if relPath != "" && (addN > 0 || delN > 0) {
				out[filepath.ToSlash(relPath)] += max(0, addN) + max(0, delN)
			}
		}
	}
	if headRef == "" {
		if rawUntracked, err := r.gitBytes(ctx, "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard", "-z"); err == nil && len(rawUntracked) > 0 {
			count := 0
			for tok := range bytes.SplitSeq(rawUntracked, []byte{0}) {
				if len(tok) == 0 {
					continue
				}
				count++
				if count > 256 {
					break
				}
				rel := filepath.ToSlash(string(tok))
				p := filepath.Join(r.TopLevel, filepath.FromSlash(rel))
				if info, sErr := os.Stat(p); sErr != nil || info.IsDir() || info.Size() > 512*1024 {
					continue
				}
				if data, rErr := os.ReadFile(p); rErr == nil && len(data) > 0 && !bytes.ContainsRune(data[:min(len(data), 512)], 0) {
					n := bytes.Count(data, []byte{'\n'})
					if data[len(data)-1] != '\n' {
						n++
					}
					out[rel] += n
				}
			}
		}
	}
	return out
}

// ListTreeFiles lists tracked POSIX paths under prefix at a specific git ref.
func (r *Repo) ListTreeFiles(ctx context.Context, ref, prefix string) ([]string, error) {
	args := []string{"-c", "core.quotepath=false", "ls-tree", "-r", "--name-only", "-z", ref}
	if prefix != "" {
		args = append(args, "--", filepath.ToSlash(prefix))
	}
	raw, err := r.gitBytes(ctx, args...)
	if err != nil {
		return nil, err
	}
	var out []string
	for tok := range bytes.SplitSeq(raw, []byte{0}) {
		if len(tok) > 0 {
			out = append(out, filepath.ToSlash(string(tok)))
		}
	}
	slices.Sort(out)
	return out, nil
}

// DirtyPaths returns tracked POSIX relative paths that have unstaged or staged changes.
// Used alongside ListBlobOIDs so clean tracked files hit cache with ZERO disk reads!
func (r *Repo) DirtyPaths(ctx context.Context) (map[string]bool, error) {
	return r.statusPaths(ctx, "--untracked-files=no")
}

// DirtyAndUntrackedPaths returns all modified, deleted, AND non-ignored untracked POSIX relative paths
// (used by MCP session cache invalidation so new files never serve stale context!).
func (r *Repo) DirtyAndUntrackedPaths(ctx context.Context) (map[string]bool, error) {
	return r.statusPaths(ctx, "--untracked-files=all")
}

func (r *Repo) statusPaths(ctx context.Context, untrackedFlag string) (map[string]bool, error) {
	raw, err := r.gitBytes(ctx, "--no-optional-locks", "-c", "core.quotepath=false", "status", "--porcelain", untrackedFlag, "-z")
	if err != nil {
		return nil, err
	}
	dirty := make(map[string]bool)
	tokens := bytes.Split(raw, []byte{0})
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) < 4 {
			continue
		}
		xy := string(tok[:2])
		p := filepath.ToSlash(string(tok[3:]))
		dirty[p] = true
		if (xy[0] == 'R' || xy[0] == 'C' || xy[1] == 'R' || xy[1] == 'C') && i+1 < len(tokens) {
			i++
			dirty[filepath.ToSlash(string(tokens[i]))] = true
		}
	}
	return dirty, nil
}

// ShowFile reads the file content at a specific git ref, normalized to LF.
func (r *Repo) ShowFile(ctx context.Context, ref, relPath string) ([]byte, error) {
	spec := ref + ":" + filepath.ToSlash(relPath)
	raw, err := r.gitBytes(ctx, "show", spec)
	if err != nil {
		return nil, err
	}
	return NormalizeLF(raw), nil
}

// ReadWorkingFile reads a regular file from the working tree confined via os.OpenRoot
// (rejecting intermediate-directory symlinks, leaf symlinks, directories, and repo-escape paths), normalized to LF.
func (r *Repo) ReadWorkingFile(relPath string) ([]byte, error) {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	norm = strings.TrimPrefix(path.Clean(norm), "./")
	localRel := filepath.FromSlash(norm)
	if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "../") || !filepath.IsLocal(localRel) {
		return nil, fmt.Errorf("refusing path outside repository: %q", relPath)
	}
	root, err := os.OpenRoot(r.TopLevel)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(localRel)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink read: %q", relPath)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("refusing directory read: %q", relPath)
	}
	raw, err := root.ReadFile(localRel)
	if err != nil {
		return nil, err
	}
	return NormalizeLF(raw), nil
}

// ListBlobOIDs returns a map of POSIX relative path -> Git Blob OID for tracked regular files.
// Using blob OIDs eliminates racy-git mtime bugs and shares cache entries across branches.
func (r *Repo) ListBlobOIDs(ctx context.Context) (map[string]string, error) {
	raw, err := r.gitBytes(ctx, "-c", "core.quotepath=false", "ls-files", "-s", "-z")
	if err != nil {
		return nil, fmt.Errorf("git ls-files -s: %w", err)
	}
	result := make(map[string]string)
	for entry := range bytes.SplitSeq(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		meta, pathPart, ok := bytes.Cut(entry, []byte{'\t'})
		if !ok {
			continue
		}
		fields := bytes.Fields(meta)
		if len(fields) < 2 {
			continue
		}
		mode := string(fields[0])
		if mode == "160000" || mode == "120000" { // skip submodules and symlinks
			continue
		}
		result[strings.ReplaceAll(filepath.ToSlash(string(pathPart)), `\`, "/")] = string(fields[1])
	}
	return result, nil
}

// RecentCommits returns up to n commits along first-parent history.
func (r *Repo) RecentCommits(ctx context.Context, n int) ([]CommitInfo, error) {
	if n <= 0 {
		return nil, nil
	}
	format := "%H%x1f%P%x1f%aI%x1f%an%x1f%s%x1e"
	out, err := r.git(ctx, "log", "--first-parent", fmt.Sprintf("-n%d", n), "--format="+format)
	if err != nil {
		return nil, fmt.Errorf("git log --first-parent: %w", err)
	}
	var commits []CommitInfo
	for rec := range strings.SplitSeq(out, "\x1e") {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		parts := strings.Split(rec, "\x1f")
		if len(parts) < 5 {
			continue
		}
		parent, _, _ := strings.Cut(parts[1], " ")
		ts, _ := time.Parse(time.RFC3339, parts[2])
		commits = append(commits, CommitInfo{
			SHA:       parts[0],
			ParentSHA: parent,
			Timestamp: ts,
			Author:    parts[3],
			Subject:   parts[4],
		})
	}
	return commits, nil
}

// ListWorktrees returns all active non-bare git worktrees for the repository.
func (r *Repo) ListWorktrees(ctx context.Context) ([]WorktreeInfo, error) {
	out, err := r.git(ctx, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, fmt.Errorf("git worktree list: %w", err)
	}
	var wts []WorktreeInfo
	var cur *WorktreeInfo
	curBare := false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			if cur != nil && !curBare {
				wts = append(wts, *cur)
			}
			cur = nil
			curBare = false
			continue
		}
		if p, ok := strings.CutPrefix(line, "worktree "); ok {
			cur = &WorktreeInfo{Path: filepath.Clean(p)}
			curBare = false
		} else if cur != nil {
			if h, ok := strings.CutPrefix(line, "HEAD "); ok {
				cur.HEAD = h
			} else if b, ok := strings.CutPrefix(line, "branch "); ok {
				cur.Branch = strings.TrimPrefix(b, "refs/heads/")
			} else if line == "bare" {
				curBare = true
			}
		}
	}
	if cur != nil && !curBare {
		wts = append(wts, *cur)
	}
	return wts, nil
}

// NormalizeLF converts CRLF to LF so Windows and Linux compute identical AST/MinHash fingerprints.
func NormalizeLF(b []byte) []byte {
	if !bytes.Contains(b, []byte{'\r'}) {
		return b
	}
	return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
}

// parseRawDiffZ parses `git diff --raw -z` output, skipping submodules (160000).
func parseRawDiffZ(raw []byte) []FileChange {
	tokens := bytes.Split(raw, []byte{0})
	var out []FileChange
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) == 0 || tok[0] != ':' {
			continue
		}
		// Header format: :oldmode newmode oldoid newoid status
		fields := strings.Fields(string(tok[1:]))
		if len(fields) < 5 {
			continue
		}
		oldMode, newMode := fields[0], fields[1]
		oldOID, newOID := fields[2], fields[3]
		statusRaw := fields[4]
		if oldMode == "160000" || newMode == "160000" {
			// Skip submodule gitlinks cleanly.
			if strings.HasPrefix(statusRaw, "R") || strings.HasPrefix(statusRaw, "C") {
				i += 2
			} else {
				i++
			}
			continue
		}

		kind := ChangeKind(statusRaw[:1])
		fc := FileChange{
			Kind:    kind,
			OldMode: oldMode,
			NewMode: newMode,
			OldOID:  oldOID,
			NewOID:  newOID,
		}
		if kind == ChangeRenamed || kind == ChangeCopied {
			if i+2 >= len(tokens) {
				break
			}
			fc.OldPath = filepath.ToSlash(string(tokens[i+1]))
			fc.Path = filepath.ToSlash(string(tokens[i+2]))
			i += 2
		} else {
			if i+1 >= len(tokens) {
				break
			}
			fc.Path = filepath.ToSlash(string(tokens[i+1]))
			i++
		}
		out = append(out, fc)
	}
	slices.SortFunc(out, func(a, b FileChange) int {
		return cmp.Compare(a.Path, b.Path)
	})
	return out
}

// RecentCommitSubjects returns up to limit commit subjects in baseRef..HEAD (newest first).
func (r *Repo) RecentCommitSubjects(ctx context.Context, baseRef string, limit int) []string {
	if limit <= 0 || baseRef == "" || baseRef == "HEAD" || strings.HasPrefix(baseRef, "-") {
		return nil
	}
	out, err := r.git(ctx, "log", fmt.Sprintf("-n%d", limit), "--format=%s", baseRef+"..HEAD")
	if err != nil {
		return nil
	}
	var res []string
	for line := range strings.SplitSeq(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			res = append(res, t)
		}
	}
	return res
}

func (r *Repo) git(ctx context.Context, args ...string) (string, error) {
	return runGit(ctx, r.TopLevel, args...)
}

func gitNeutralLocaleEnv() []string {
	return append(os.Environ(), "LC_ALL=C", "LANG=C")
}

func (r *Repo) gitBytes(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = r.TopLevel
	cmd.Env = gitNeutralLocaleEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = gitNeutralLocaleEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}
