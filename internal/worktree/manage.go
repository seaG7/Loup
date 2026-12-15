package worktree

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

const (
	leasesFileName        = "leases.json"
	defaultLeaseTTL       = 2 * time.Hour
	maxCopyIgnoredFiles   = 50
	maxCopyIgnoredFileSz  = 1 * 1024 * 1024 // 1 MiB per file cap
)

// StatusEntry summarizes live health, ahead/behind counts, 3-way merge conflict probe,
// uncommitted dirty overlap, and semantic contract collisions for one worktree (`loup wt list`).
type StatusEntry struct {
	Path          string   `json:"path"`
	Branch        string   `json:"branch"`
	HEAD          string   `json:"head"`
	Current       bool     `json:"current,omitempty"`
	DirtyCount    int      `json:"dirty_count"`
	Ahead         int      `json:"ahead"`
	Behind        int      `json:"behind"`
	MergeConflict bool     `json:"merge_conflict,omitempty"`
	ConflictFiles []string `json:"conflict_files,omitempty"`
	DirtyOverlap  []string `json:"dirty_overlap,omitempty"`
	SemanticHits  []string `json:"semantic_hits,omitempty"`
}

// CreateOptions configures `loup wt new <branch>`.
type CreateOptions struct {
	Branch          string
	BaseRef         string
	Path            string
	CopyIgnored     bool
	CopyIgnoredList []string // HEAD-trusted allowlist of ignored relative paths (defaults to .env*)
	ExecArgs        []string // Strictly from CLI flag (NEVER from config!), executed via exec.Command (zero shell)
}

// Lease records a soft claim over path/glob patterns by a worktree in `<git-common-dir>/loup/leases.json`.
type Lease struct {
	Worktree  string    `json:"worktree"`
	Branch    string    `json:"branch"`
	Globs     []string  `json:"globs"`
	ClaimedAt time.Time `json:"claimed_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ListStatus inspects all worktrees of the repo: branch, dirty count, ahead/behind vs defaultBranch,
// true 3-way merge-tree conflict probe (with automatic Git < 2.38 fallback), separate dirty_overlap,
// and semantic contract-consumer collisions via the CSR graph.
func ListStatus(ctx context.Context, currentRepo *gitrepo.Repo, defaultBranch string, g *graph.Graph) ([]StatusEntry, error) {
	if currentRepo == nil {
		return nil, errors.New("nil repository")
	}
	wts, err := currentRepo.ListWorktrees(ctx)
	if err != nil {
		return nil, err
	}
	baseRef := cmp.Or(defaultBranch, "HEAD")

	// Collect current worktree dirty paths for separate `dirty_overlap` column!
	curDirtySet := make(map[string]bool)
	var curDirtyList []string
	if curChanges, dErr := currentRepo.DiffWorkingTree(ctx, "HEAD"); dErr == nil {
		for _, ch := range curChanges {
			curDirtySet[ch.Path] = true
			curDirtyList = append(curDirtyList, ch.Path)
		}
	}
	var curBlast map[string]bool
	if g != nil && len(curDirtyList) > 0 {
		curBlast = blastWithBarrels(g, curDirtyList)
	}

	out := make([]StatusEntry, 0, len(wts))
	for _, wt := range wts {
		isCur := sameDir(wt.Path, currentRepo.TopLevel)
		ent := StatusEntry{
			Path:    wt.Path,
			Branch:  cmp.Or(wt.Branch, "detached"),
			HEAD:    wt.HEAD[:min(8, len(wt.HEAD))],
			Current: isCur,
		}
		wtRepo, oErr := gitrepo.Open(ctx, wt.Path)
		if oErr != nil {
			out = append(out, ent)
			continue
		}
		dirtyChanges, _ := wtRepo.DiffWorkingTree(ctx, "HEAD")
		ent.DirtyCount = len(dirtyChanges)
		ent.Ahead, ent.Behind = aheadBehind(ctx, wt.Path, baseRef, "HEAD")

		if !isCur {
			// 1. Separate uncommitted dirty overlap against current worktree
			var wtDirtyPaths []string
			for _, dc := range dirtyChanges {
				wtDirtyPaths = append(wtDirtyPaths, dc.Path)
				if curDirtySet[dc.Path] {
					ent.DirtyOverlap = append(ent.DirtyOverlap, dc.Path)
				}
			}
			slices.Sort(ent.DirtyOverlap)

			// 2. True 3-way committed merge conflict probe (Git >= 2.38 `--write-tree` + Git < 2.38 fallback!)
			if wt.HEAD != "" && baseRef != "" {
				conflict, cFiles := ProbeMergeConflict(ctx, currentRepo.TopLevel, baseRef, wt.HEAD)
				ent.MergeConflict = conflict
				ent.ConflictFiles = cFiles
			}

			// 3. Semantic contract-consumer collisions via Export-Only CSR graph
			if g != nil && len(wtDirtyPaths) > 0 {
				var sem []string
				wtBlast := blastWithBarrels(g, wtDirtyPaths)
				for _, p := range wtDirtyPaths {
					if !curDirtySet[p] && curBlast[p] {
						sem = append(sem, p)
					}
				}
				for _, p := range curDirtyList {
					if wtBlast[p] {
						sem = append(sem, p)
					}
				}
				slices.Sort(sem)
				ent.SemanticHits = slices.Compact(sem)
			}
		}
		out = append(out, ent)
	}
	return out, nil
}

// ProbeMergeConflict checks whether merging `headRef` into `baseRef` would produce textual merge conflicts
// without modifying the working tree or index (`git merge-tree --write-tree`, with automatic Git < 2.38 fallback).
func ProbeMergeConflict(ctx context.Context, repoRoot, baseRef, headRef string) (bool, []string) {
	if baseRef == "" || headRef == "" || baseRef == headRef {
		return false, nil
	}
	if strings.HasPrefix(baseRef, "-") || strings.HasPrefix(headRef, "-") {
		return false, nil
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "merge-tree", "--write-tree", "--name-only", baseRef, headRef)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return false, nil
	}
	// Detect Git < 2.38 (`unknown option --write-tree` / `usage: git merge-tree <base-tree> <branch1> <branch2>`)
	errStr := strings.ToLower(stderr.String())
	if strings.Contains(errStr, "unknown option") || strings.Contains(errStr, "usage:") {
		return probeMergeConflictLegacy(ctx, repoRoot, baseRef, headRef)
	}
	// Only exit code 1 from `git merge-tree --write-tree` WITH a valid tree OID on line 1 of stdout
	// indicates a real merge conflict! Missing refs (`not something we can merge`) also exit 1 with empty stdout.
	ee, ok := errors.AsType[*exec.ExitError](err)
	if !ok || ee.ExitCode() != 1 {
		return false, nil
	}
	lines := strings.Split(strings.ReplaceAll(stdout.String(), "\r\n", "\n"), "\n")
	if len(lines) < 2 || !isHexOID(strings.TrimSpace(lines[0])) {
		return false, nil
	}
	var files []string
	for _, ln := range lines[1:] {
		t := strings.TrimSpace(ln)
		if t == "" {
			break // blank line separates conflicted file list from informational messages
		}
		files = append(files, filepath.ToSlash(t))
	}
	if len(files) == 0 {
		return false, nil
	}
	slices.Sort(files)
	files = slices.Compact(files)
	return true, files
}

func isHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func probeMergeConflictLegacy(ctx context.Context, repoRoot, baseRef, headRef string) (bool, []string) {
	mbCmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "merge-base", baseRef, headRef)
	mbOut, err := mbCmd.Output()
	if err != nil {
		return false, nil
	}
	mb := strings.TrimSpace(string(mbOut))
	if mb == "" {
		return false, nil
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "merge-tree", mb, baseRef, headRef)
	out, err := cmd.Output()
	if err != nil {
		return false, nil
	}
	s := string(out)
	if !strings.Contains(s, "<<<<<<<") && !strings.Contains(s, "changed in both") {
		return false, nil
	}
	var files []string
	for line := range strings.SplitSeq(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "our ") || strings.HasPrefix(t, "their ") {
			fields := strings.Fields(t)
			if len(fields) >= 4 {
				files = append(files, filepath.ToSlash(fields[3]))
			}
		}
	}
	slices.Sort(files)
	files = slices.Compact(files)
	return true, files
}

func aheadBehind(ctx context.Context, dir, baseRef, headRef string) (int, int) {
	if baseRef == "" || headRef == "" || strings.HasPrefix(baseRef, "-") || strings.HasPrefix(headRef, "-") {
		return 0, 0
	}
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-list", "--left-right", "--count", baseRef+"..."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return 0, 0
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) != 2 {
		return 0, 0
	}
	behind, _ := strconv.Atoi(fields[0])
	ahead, _ := strconv.Atoi(fields[1])
	return ahead, behind
}

// Create creates a new isolated git worktree with strict ref validation (`git check-ref-format --branch`,
// rejects `-` prefix, `--` separator), optional confined `--copy-ignored` (`os.OpenRoot` + `os.Lstat`,
// zero symlinks, `<= 1 MiB`/file, `<= 50` files, `0o600` on `.env*`), cache-seeding of `facts.cbor.zst`,
// and optional CLI-only `--exec` via `exec.Command` (zero shell!).
func Create(ctx context.Context, repo *gitrepo.Repo, opts CreateOptions) (string, error) {
	if repo == nil {
		return "", errors.New("nil repository")
	}
	branch := strings.TrimSpace(opts.Branch)
	if branch == "" || strings.HasPrefix(branch, "-") {
		return "", fmt.Errorf("invalid branch name %q (must be non-empty and not start with '-')", branch)
	}
	// Validate via git check-ref-format --branch
	chk := exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "check-ref-format", "--branch", branch)
	if out, err := chk.CombinedOutput(); err != nil {
		return "", fmt.Errorf("invalid git branch %q: %s", branch, strings.TrimSpace(string(out)))
	}

	targetPath := strings.TrimSpace(opts.Path)
	if targetPath == "" {
		safeName := strings.NewReplacer("/", "-", "\\", "-", " ", "-").Replace(branch)
		targetPath = filepath.Join(filepath.Dir(repo.TopLevel), filepath.Base(repo.TopLevel)+"-"+safeName)
	}
	targetPath, err := filepath.Abs(targetPath)
	if err != nil {
		return "", err
	}

	// Check if branch already exists locally; if not, create it at baseRef.
	branchExists := exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "show-ref", "--verify", "--quiet", "refs/heads/"+branch).Run() == nil
	var wtArgs []string
	if branchExists {
		wtArgs = []string{"-C", repo.TopLevel, "worktree", "add", "--", targetPath, branch}
	} else {
		baseRef := cmp.Or(strings.TrimSpace(opts.BaseRef), "HEAD")
		if strings.HasPrefix(baseRef, "-") {
			return "", fmt.Errorf("invalid base ref %q", baseRef)
		}
		wtArgs = []string{"-C", repo.TopLevel, "worktree", "add", "-b", branch, "--", targetPath, baseRef}
	}
	addCmd := exec.CommandContext(ctx, "git", wtArgs...)
	if out, err := addCmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git worktree add failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	// Copy-seed facts.cbor.zst so the new worktree starts warm (<10ms indexing)!
	if newRepo, rErr := gitrepo.Open(ctx, targetPath); rErr == nil {
		seedFactsCache(repo.CacheDir(), newRepo.CacheDir())
	}

	// Optional confined `--copy-ignored` (zero symlinks, os.OpenRoot confined, <=1 MiB, <=50 files, 0o600 on .env*)
	if opts.CopyIgnored {
		if err := copyIgnoredConfined(repo.TopLevel, targetPath, opts.CopyIgnoredList); err != nil {
			return targetPath, fmt.Errorf("copy-ignored: %w", err)
		}
	}

	// Optional CLI-only `--exec` via direct exec.Command (NO shell interpolation!)
	if len(opts.ExecArgs) > 0 {
		exCmd := exec.CommandContext(ctx, opts.ExecArgs[0], opts.ExecArgs[1:]...)
		exCmd.Dir = targetPath
		exCmd.Stdout = os.Stdout
		exCmd.Stderr = os.Stderr
		if err := exCmd.Run(); err != nil {
			return targetPath, fmt.Errorf("worktree --exec %q failed: %w", opts.ExecArgs[0], err)
		}
	}
	return targetPath, nil
}

func seedFactsCache(srcCacheDir, dstCacheDir string) {
	if srcCacheDir == "" || dstCacheDir == "" {
		return
	}
	src := filepath.Join(srcCacheDir, graph.FactsCacheFileName)
	raw, err := os.ReadFile(src)
	if err != nil || len(raw) == 0 {
		return
	}
	_ = os.MkdirAll(dstCacheDir, 0o755)
	_ = os.WriteFile(filepath.Join(dstCacheDir, graph.FactsCacheFileName), raw, 0o644)
}

func copyIgnoredConfined(srcRoot, dstRoot string, allowList []string) error {
	root, err := os.OpenRoot(srcRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	dst, err := os.OpenRoot(dstRoot)
	if err != nil {
		return err
	}
	defer func() { _ = dst.Close() }()

	excludedDir := func(name string) bool {
		switch strings.ToLower(name) {
		case ".git", "node_modules", "vendor", ".venv", "venv", "target", "dist", "build", ".next", ".nuxt", "__pycache__", ".claude", ".loup":
			return true
		}
		return false
	}

	var candidates []string
	if len(allowList) > 0 {
		for _, p := range allowList {
			norm := filepath.ToSlash(strings.TrimSpace(p))
			if norm == "" || !filepath.IsLocal(filepath.FromSlash(norm)) {
				continue
			}
			candidates = append(candidates, norm)
		}
	} else {
		// Default safe ignored bootstrap files: `.env*` at repo root AND nested sub-packages (up to depth 3),
		// strictly avoiding symlinks and build/vendor/cache trees!
		var walkEnv func(relDir string, depth int)
		walkEnv = func(relDir string, depth int) {
			if depth > 3 || len(candidates) >= maxCopyIgnoredFiles {
				return
			}
			absDir := srcRoot
			if relDir != "" {
				absDir = filepath.Join(srcRoot, filepath.FromSlash(relDir))
			}
			entries, rErr := os.ReadDir(absDir)
			if rErr != nil {
				return
			}
			for _, e := range entries {
				if len(candidates) >= maxCopyIgnoredFiles {
					return
				}
				name := e.Name()
				if excludedDir(name) || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				rel := name
				if relDir != "" {
					rel = relDir + "/" + name
				}
				if e.IsDir() {
					walkEnv(rel, depth+1)
					continue
				}
				low := strings.ToLower(name)
				if low == ".env" || strings.HasPrefix(low, ".env.") {
					candidates = append(candidates, rel)
				}
			}
		}
		walkEnv("", 0)
	}

	copied := 0
	for _, rel := range candidates {
		if copied >= maxCopyIgnoredFiles {
			break
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		skip := false
		for _, seg := range parts {
			if seg == "" || excludedDir(seg) || seg == ".." || seg == "." {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		// Strictly reject source symlinks via Lstat BEFORE opening!
		fi, lErr := root.Lstat(rel)
		if lErr != nil || !fi.Mode().IsRegular() || fi.Size() > maxCopyIgnoredFileSz {
			continue
		}
		f, oErr := root.Open(rel)
		if oErr != nil {
			continue
		}
		data, rErr := io.ReadAll(io.LimitReader(f, maxCopyIgnoredFileSz+1))
		_ = f.Close()
		if rErr != nil || int64(len(data)) > maxCopyIgnoredFileSz {
			continue
		}

		// Confined destination parent creation inside dstRoot (rejects any symlinked directory component!).
		curDir := ""
		for _, seg := range parts[:len(parts)-1] {
			if curDir == "" {
				curDir = seg
			} else {
				curDir += "/" + seg
			}
			dfi, dErr := dst.Lstat(curDir)
			if errors.Is(dErr, os.ErrNotExist) {
				if mkErr := dst.Mkdir(curDir, 0o755); mkErr != nil {
					return mkErr
				}
			} else if dErr != nil {
				return dErr
			} else if !dfi.IsDir() || (dfi.Mode()&os.ModeSymlink != 0) {
				return fmt.Errorf("destination parent %q is a symlink or non-directory", curDir)
			}
		}

		// Reject symlink or non-regular file already existing at destination target!
		if dfi, dErr := dst.Lstat(rel); dErr == nil {
			if !dfi.Mode().IsRegular() {
				return fmt.Errorf("destination %q is a symlink or non-regular file", rel)
			}
		} else if !errors.Is(dErr, os.ErrNotExist) {
			return dErr
		}

		perm := os.FileMode(0o644)
		baseLow := strings.ToLower(filepath.Base(rel))
		if baseLow == ".env" || strings.HasPrefix(baseLow, ".env.") {
			perm = 0o600
		}
		outF, wErr := dst.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if wErr != nil {
			return wErr
		}
		_ = outF.Chmod(perm)
		if _, wErr := outF.Write(data); wErr != nil {
			_ = outF.Close()
			return wErr
		}
		if cErr := outF.Close(); cErr != nil {
			return cErr
		}
		copied++
	}
	return nil
}

// Remove removes a sibling git worktree matched by branch name or directory path (including
// `.claude/worktrees/*` and `worktrunk` paths), cleans up its soft leases, and optionally deletes the branch.
func Remove(ctx context.Context, repo *gitrepo.Repo, target string, force bool, deleteBranch bool) (string, error) {
	if repo == nil {
		return "", errors.New("nil repository")
	}
	target = strings.TrimSpace(target)
	if target == "" || strings.HasPrefix(target, "-") {
		return "", fmt.Errorf("invalid worktree target %q", target)
	}
	wts, err := repo.ListWorktrees(ctx)
	if err != nil {
		return "", err
	}
	var matched *gitrepo.WorktreeInfo
	for i := range wts {
		wt := wts[i]
		if wt.Branch == target || sameDir(wt.Path, target) || filepath.Base(wt.Path) == target {
			matched = &wt
			break
		}
	}
	if matched == nil {
		return "", fmt.Errorf("worktree %q not found", target)
	}
	if sameDir(matched.Path, repo.TopLevel) {
		return "", fmt.Errorf("refusing to remove the current active worktree %q", matched.Path)
	}
	rmArgs := []string{"-C", repo.TopLevel, "worktree", "remove"}
	if force {
		rmArgs = append(rmArgs, "--force")
	}
	rmArgs = append(rmArgs, "--", matched.Path)
	if out, err := exec.CommandContext(ctx, "git", rmArgs...).CombinedOutput(); err != nil {
		return "", fmt.Errorf("git worktree remove failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	// Clean up any leases held by the removed worktree
	_ = dropLeasesForWorktree(repo, matched.Path)
	if deleteBranch && matched.Branch != "" && !strings.HasPrefix(matched.Branch, "-") {
		bFlag := "-d"
		if force {
			bFlag = "-D"
		}
		_ = exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "branch", bFlag, "--", matched.Branch).Run()
	}
	return matched.Path, nil
}

// Prune runs `git worktree prune` and removes stale/orphaned soft leases from `<git-common-dir>/loup/leases.json`.
func Prune(ctx context.Context, repo *gitrepo.Repo) ([]string, error) {
	if repo == nil {
		return nil, errors.New("nil repository")
	}
	out, err := exec.CommandContext(ctx, "git", "-C", repo.TopLevel, "worktree", "prune", "-v").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("git worktree prune failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	var pruned []string
	for line := range strings.SplitSeq(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			pruned = append(pruned, t)
		}
	}
	// Prune leases referencing non-existent or unregistered worktrees
	wts, wErr := repo.ListWorktrees(ctx)
	if wErr == nil && repo.SharedCacheDir() != "" {
		existing := ListLeases(repo)
		var kept []Lease
		dropped := 0
		for _, l := range existing {
			alive := false
			for _, wt := range wts {
				if sameDir(l.Worktree, wt.Path) {
					alive = true
					break
				}
			}
			if alive {
				kept = append(kept, l)
			} else {
				dropped++
			}
		}
		if dropped > 0 {
			_ = os.MkdirAll(repo.SharedCacheDir(), 0o755)
			_ = writeLeasesAtomic(filepath.Join(repo.SharedCacheDir(), leasesFileName), kept)
			pruned = append(pruned, fmt.Sprintf("pruned %d stale lease(s)", dropped))
		}
	}
	return pruned, nil
}

func dropLeasesForWorktree(repo *gitrepo.Repo, wtPath string) error {
	if repo == nil || repo.SharedCacheDir() == "" {
		return nil
	}
	existing := ListLeases(repo)
	var kept []Lease
	changed := false
	for _, l := range existing {
		if sameDir(l.Worktree, wtPath) {
			changed = true
			continue
		}
		kept = append(kept, l)
	}
	if !changed {
		return nil
	}
	if err := os.MkdirAll(repo.SharedCacheDir(), 0o755); err != nil {
		return err
	}
	return writeLeasesAtomic(filepath.Join(repo.SharedCacheDir(), leasesFileName), kept)
}

// Claim records a soft lease for the current worktree in `<git-common-dir>/loup/leases.json` (TTL default 2h).
func Claim(repo *gitrepo.Repo, branch string, globs []string, ttl time.Duration) error {
	if repo == nil || len(globs) == 0 {
		return errors.New("at least one path or glob pattern is required for claim")
	}
	if ttl <= 0 {
		ttl = defaultLeaseTTL
	}
	shared := repo.SharedCacheDir()
	if err := os.MkdirAll(shared, 0o755); err != nil {
		return err
	}
	now := time.Now().UTC()
	existing := ListLeases(repo)
	cleanGlobs := make([]string, 0, len(globs))
	for _, g := range globs {
		if ng := strings.TrimSpace(filepath.ToSlash(g)); ng != "" {
			cleanGlobs = append(cleanGlobs, ng)
		}
	}
	// Replace any existing lease from the same worktree or merge globs cleanly
	updated := false
	for i := range existing {
		if sameDir(existing[i].Worktree, repo.TopLevel) {
			existing[i].Branch = cmp.Or(branch, existing[i].Branch)
			existing[i].Globs = append(existing[i].Globs, cleanGlobs...)
			slices.Sort(existing[i].Globs)
			existing[i].Globs = slices.Compact(existing[i].Globs)
			existing[i].ExpiresAt = now.Add(ttl)
			updated = true
			break
		}
	}
	if !updated {
		existing = append(existing, Lease{
			Worktree:  filepath.Clean(repo.TopLevel),
			Branch:    cmp.Or(branch, "HEAD"),
			Globs:     cleanGlobs,
			ClaimedAt: now,
			ExpiresAt: now.Add(ttl),
		})
	}
	return writeLeasesAtomic(filepath.Join(shared, leasesFileName), existing)
}

// Release removes the current worktree's matching (or all, if globs empty) soft leases.
func Release(repo *gitrepo.Repo, globs []string) error {
	if repo == nil {
		return errors.New("nil repository")
	}
	shared := repo.SharedCacheDir()
	existing := ListLeases(repo)
	dropSet := make(map[string]bool, len(globs))
	for _, g := range globs {
		dropSet[strings.TrimSpace(filepath.ToSlash(g))] = true
	}
	var kept []Lease
	for _, l := range existing {
		if !sameDir(l.Worktree, repo.TopLevel) {
			kept = append(kept, l)
			continue
		}
		if len(dropSet) == 0 {
			continue // release all leases for this worktree
		}
		var rem []string
		for _, g := range l.Globs {
			if !dropSet[g] {
				rem = append(rem, g)
			}
		}
		if len(rem) > 0 {
			l.Globs = rem
			kept = append(kept, l)
		}
	}
	if err := os.MkdirAll(shared, 0o755); err != nil {
		return err
	}
	return writeLeasesAtomic(filepath.Join(shared, leasesFileName), kept)
}

// ListLeases returns all active (non-expired) soft leases from `<git-common-dir>/loup/leases.json`.
func ListLeases(repo *gitrepo.Repo) []Lease {
	if repo == nil || repo.SharedCacheDir() == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(repo.SharedCacheDir(), leasesFileName))
	if err != nil {
		return nil
	}
	var all []Lease
	if json.Unmarshal(raw, &all) != nil {
		return nil
	}
	now := time.Now().UTC()
	var active []Lease
	for _, l := range all {
		if l.ExpiresAt.IsZero() || l.ExpiresAt.After(now) {
			active = append(active, l)
		}
	}
	return active
}

func writeLeasesAtomic(path string, leases []Lease) error {
	if leases == nil {
		leases = []Lease{}
	}
	raw, err := json.MarshalIndent(leases, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "leases-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	for range 5 {
		if err := os.Rename(tmpName, path); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = os.Remove(tmpName)
	return fmt.Errorf("atomic rename failed for %s", path)
}
