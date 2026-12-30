package gitrepo

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// SharedCacheDir returns the worktree-shared Loup cache directory (<git-common-dir>/loup),
// or LOUP_CACHE_DIR when explicitly overridden (matching CacheDir for strict read-only isolation).
func (r *Repo) SharedCacheDir() string {
	if override := strings.TrimSpace(os.Getenv("LOUP_CACHE_DIR")); override != "" {
		return filepath.Clean(override)
	}
	if r == nil {
		return ""
	}
	if r.CommonDir != "" {
		return filepath.Join(r.CommonDir, "loup")
	}
	return r.CacheDir()
}

// tryOpenFast resolves TopLevel, GitDir, CommonDir, and HEAD commit SHA in pure Go (<0.5ms, zero git forks!).
// Supports standard `.git` directories, worktree gitfiles, AND pure-Go `GIT_DIR` (e.g. inside `pre-commit` hooks).
func tryOpenFast(cwd string) (*Repo, string, bool) {
	if cwd == "" || os.Getenv("GIT_CEILING_DIRECTORIES") != "" {
		return nil, "", false
	}
	cur, err := filepath.Abs(cwd)
	if err != nil {
		return nil, "", false
	}
	if _, statErr := os.Stat(cur); statErr != nil {
		return nil, "", false
	}
	// If GIT_DIR/GIT_WORK_TREE/GIT_COMMON_DIR are set (common inside git hooks like pre-commit),
	// resolve purely in Go when they match `cwd` (or fall through to normal `.git` walk when `cwd` is a different repo/worktree).
	envGD := strings.TrimSpace(os.Getenv("GIT_DIR"))
	envWT := strings.TrimSpace(os.Getenv("GIT_WORK_TREE"))
	envCD := strings.TrimSpace(os.Getenv("GIT_COMMON_DIR"))
	if (envGD != "" || envWT != "" || envCD != "") && !shouldStripGitOverrideEnv(cur) {
		if envGD != "" {
			gd := envGD
			if !filepath.IsAbs(gd) {
				if procCwd, wdErr := os.Getwd(); wdErr == nil && procCwd != "" {
					gd = filepath.Join(procCwd, gd)
				} else {
					gd = filepath.Join(cur, gd)
				}
			}
			gd = filepath.Clean(gd)
			if fi, sErr := os.Stat(gd); sErr != nil || !fi.IsDir() {
				return nil, "", false
			}
			top := ""
			if envWT != "" {
				top = envWT
				if !filepath.IsAbs(top) {
					if procCwd, wdErr := os.Getwd(); wdErr == nil && procCwd != "" {
						top = filepath.Join(procCwd, top)
					} else {
						top = filepath.Join(cur, top)
					}
				}
				top = filepath.Clean(top)
			} else if localGD := resolveLocalGitDir(cur); localGD != "" && sameCleanPath(localGD, gd) {
				// Find exact repo root owning `.git`
				walk := cur
				for {
					if _, lErr := os.Lstat(filepath.Join(walk, ".git")); lErr == nil {
						top = walk
						break
					}
					p := filepath.Dir(walk)
					if p == walk {
						break
					}
					walk = p
				}
			}
			if top != "" {
				return openFromResolvedGitDir(top, gd, envCD)
			}
		}
		return nil, "", false
	}
	for {
		dotGit := filepath.Join(cur, ".git")
		fi, statErr := os.Lstat(dotGit)
		if statErr == nil {
			return parseDotGitFast(cur, dotGit, fi)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil, "", false
}

// readHeadFast reads the current branch name ("HEAD" when detached) and commit SHA (empty when unborn)
// directly from `<gitDir>/HEAD` + loose/packed refs without spawning `git.exe`.
func readHeadFast(gitDir, commonDir string) (branch string, sha string, ok bool) {
	if gitDir == "" {
		return "", "", false
	}
	if commonDir == "" {
		commonDir = gitDir
	}
	if _, err := os.Stat(filepath.Join(commonDir, "reftable")); err == nil {
		return "", "", false
	}
	headRaw, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return "", "", false
	}
	headStr := strings.TrimSpace(string(headRaw))
	if ref, isRef := strings.CutPrefix(headStr, "ref:"); isRef {
		ref = strings.TrimSpace(ref)
		if !strings.HasPrefix(ref, "refs/heads/") || strings.Contains(ref, "..") || strings.ContainsAny(ref, "\\\x00") {
			return "", "", false
		}
		resolvedSHA, resolved := resolveLooseOrPackedRef(gitDir, commonDir, ref)
		if !resolved {
			return "", "", false
		}
		branch = strings.TrimPrefix(ref, "refs/heads/")
		return branch, resolvedSHA, true
	}
	if isHexSHA(headStr) {
		return "HEAD", headStr, true
	}
	return "", "", false
}

// OpenFast resolves TopLevel, GitDir, CommonDir, and HEAD commit SHA in pure Go (<0.5ms, zero git forks!)
// by walking parents for `.git` (directory or worktree gitfile) and reading `HEAD` + loose/packed refs.
// Automatically falls back to `Open(ctx, cwd)` when encountering reftable, GIT_DIR overrides, or unusual git layouts.
func OpenFast(ctx context.Context, cwd string) (*Repo, string, error) {
	if cwd == "" {
		return nil, "", errors.New("empty working directory")
	}
	if repo, headSHA, ok := tryOpenFast(cwd); ok {
		return repo, headSHA, nil
	}
	return OpenWithHeadFallback(ctx, cwd)
}

func OpenWithHeadFallback(ctx context.Context, cwd string) (*Repo, string, error) {
	repo, err := openWithGitCLI(ctx, cwd)
	if err != nil {
		return nil, "", err
	}
	sha, _ := repo.HeadSHA(ctx)
	return repo, sha, nil
}

func parseDotGitFast(topLevel, dotGit string, fi os.FileInfo) (*Repo, string, bool) {
	var gitDir string
	if fi.IsDir() {
		gitDir = dotGit
	} else if fi.Mode().IsRegular() {
		raw, err := os.ReadFile(dotGit)
		if err != nil {
			return nil, "", false
		}
		line := strings.TrimSpace(string(raw))
		target, ok := strings.CutPrefix(line, "gitdir:")
		if !ok {
			return nil, "", false
		}
		target = strings.TrimSpace(target)
		if !filepath.IsAbs(target) {
			target = filepath.Join(topLevel, target)
		}
		gitDir = filepath.Clean(target)
	} else {
		return nil, "", false
	}

	return openFromResolvedGitDir(topLevel, gitDir, "")
}

func openFromResolvedGitDir(topLevel, gitDir, envCommonDir string) (*Repo, string, bool) {
	commonDir := gitDir
	if envCommonDir != "" {
		if filepath.IsAbs(envCommonDir) {
			commonDir = filepath.Clean(envCommonDir)
		} else if procCwd, err := os.Getwd(); err == nil && procCwd != "" {
			commonDir = filepath.Clean(filepath.Join(procCwd, envCommonDir))
		} else {
			commonDir = filepath.Clean(filepath.Join(gitDir, envCommonDir))
		}
	} else if rawCommon, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		rel := strings.TrimSpace(string(rawCommon))
		if rel != "" {
			if filepath.IsAbs(rel) {
				commonDir = filepath.Clean(rel)
			} else {
				commonDir = filepath.Clean(filepath.Join(gitDir, rel))
			}
		}
	}

	// If repo uses reftable backend (`reftable/` dir exists), defer to `git` CLI cleanly.
	if _, err := os.Stat(filepath.Join(commonDir, "reftable")); err == nil {
		return nil, "", false
	}

	headRaw, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return nil, "", false
	}
	headStr := strings.TrimSpace(string(headRaw))
	headSHA := ""
	if ref, ok := strings.CutPrefix(headStr, "ref:"); ok {
		ref = strings.TrimSpace(ref)
		if !strings.HasPrefix(ref, "refs/") || strings.Contains(ref, "..") || strings.ContainsAny(ref, "\\\x00") {
			return nil, "", false
		}
		var resolved bool
		headSHA, resolved = resolveLooseOrPackedRef(gitDir, commonDir, ref)
		if !resolved {
			return nil, "", false
		}
	} else if isHexSHA(headStr) {
		headSHA = headStr
	} else {
		return nil, "", false
	}

	_, shallowErr := os.Stat(filepath.Join(commonDir, "shallow"))
	return &Repo{
		TopLevel:  filepath.Clean(topLevel),
		GitDir:    gitDir,
		CommonDir: commonDir,
		IsShallow: shallowErr == nil,
	}, headSHA, true
}

func resolveLooseOrPackedRef(gitDir, commonDir, ref string) (string, bool) {
	refRel := filepath.FromSlash(ref)
	for _, base := range []string{gitDir, commonDir} {
		if raw, err := os.ReadFile(filepath.Join(base, refRel)); err == nil {
			s := strings.TrimSpace(string(raw))
			if isHexSHA(s) {
				return s, true
			}
			return "", false // Symbolic ref chain or malformed loose ref -> fall back to git CLI
		}
	}
	f, err := os.Open(filepath.Join(commonDir, "packed-refs"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", true // Unborn branch (valid repo with no commits yet)
		}
		return "", false // Permission/IO error -> fall back to git CLI
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || ln[0] == '#' || ln[0] == '^' {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) >= 2 && fields[1] == ref && isHexSHA(fields[0]) {
			return fields[0], true
		}
	}
	if sc.Err() != nil {
		return "", false
	}
	return "", true
}

// resolveRemoteHeadFast reads `<commonDir>/refs/remotes/origin/HEAD` in pure Go (zero git spawns!)
// returning e.g. `"origin/main"` when the symbolic ref is present and valid.
func resolveRemoteHeadFast(gitDir, commonDir string) (string, bool) {
	if gitDir == "" {
		return "", false
	}
	if commonDir == "" {
		commonDir = gitDir
	}
	if _, err := os.Stat(filepath.Join(commonDir, "reftable")); err == nil {
		return "", false
	}
	for _, base := range []string{gitDir, commonDir} {
		raw, err := os.ReadFile(filepath.Join(base, "refs", "remotes", "origin", "HEAD"))
		if err != nil {
			continue
		}
		line := strings.TrimSpace(string(raw))
		if ref, ok := strings.CutPrefix(line, "ref:"); ok {
			ref = strings.TrimSpace(ref)
			if short, ok := strings.CutPrefix(ref, "refs/remotes/"); ok && short != "" {
				return short, true
			}
		}
		return "", false
	}
	return "", false
}

// refExistsFast checks whether a local branch (`refs/heads/<ref>`) or remote tracking branch
// (`refs/remotes/<ref>`) exists in loose or packed refs purely in Go (0 git spawns).
func refExistsFast(gitDir, commonDir, ref string) bool {
	if gitDir == "" || ref == "" || strings.Contains(ref, "..") || strings.ContainsAny(ref, "\\\x00~^:") {
		return false
	}
	if commonDir == "" {
		commonDir = gitDir
	}
	if _, err := os.Stat(filepath.Join(commonDir, "reftable")); err == nil {
		return false
	}
	candidates := []string{ref}
	if !strings.HasPrefix(ref, "refs/") {
		candidates = []string{"refs/heads/" + ref, "refs/remotes/" + ref}
	}
	for _, c := range candidates {
		if sha, ok := resolveLooseOrPackedRef(gitDir, commonDir, c); ok && sha != "" {
			return true
		}
	}
	return false
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
