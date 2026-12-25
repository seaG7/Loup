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

// OpenFast resolves TopLevel, GitDir, CommonDir, and HEAD commit SHA in pure Go (<0.5ms, zero git forks!)
// by walking parents for `.git` (directory or worktree gitfile) and reading `HEAD` + loose/packed refs.
// Automatically falls back to `Open(ctx, cwd)` when encountering reftable or unusual git layouts.
func OpenFast(ctx context.Context, cwd string) (*Repo, string, error) {
	if cwd == "" {
		return nil, "", errors.New("empty working directory")
	}
	cur, err := filepath.Abs(cwd)
	if err != nil {
		return OpenWithHeadFallback(ctx, cwd)
	}
	for {
		dotGit := filepath.Join(cur, ".git")
		fi, statErr := os.Lstat(dotGit)
		if statErr == nil {
			repo, headSHA, ok := parseDotGitFast(cur, dotGit, fi)
			if ok {
				return repo, headSHA, nil
			}
			return OpenWithHeadFallback(ctx, cwd)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return OpenWithHeadFallback(ctx, cwd)
}

func OpenWithHeadFallback(ctx context.Context, cwd string) (*Repo, string, error) {
	repo, err := Open(ctx, cwd)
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

	commonDir := gitDir
	if rawCommon, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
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
			if strings.HasPrefix(s, "ref:") {
				return "", false // Symbolic ref chain -> fall back to git CLI
			}
			if isHexSHA(s) {
				return s, true
			}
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
	return "", true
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
