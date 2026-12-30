package gitrepo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// shouldStripGitOverrideEnv reports whether process-level GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE/GIT_COMMON_DIR
// env vars (typically inherited from a parent git hook like pre-commit) belong to a DIFFERENT repository
// or worktree than `dir` and must therefore be stripped before spawning `git` in `dir`.
func shouldStripGitOverrideEnv(dir string) bool {
	if dir == "" {
		return false
	}
	envGitDir := strings.TrimSpace(os.Getenv("GIT_DIR"))
	envWorkTree := strings.TrimSpace(os.Getenv("GIT_WORK_TREE"))
	envIndexFile := strings.TrimSpace(os.Getenv("GIT_INDEX_FILE"))
	envCommonDir := strings.TrimSpace(os.Getenv("GIT_COMMON_DIR"))
	if envGitDir == "" && envWorkTree == "" && envIndexFile == "" && envCommonDir == "" {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		absDir = filepath.Clean(dir)
	}
	cwd, _ := os.Getwd()

	resolveFromCwd := func(p string) string {
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		if cwd != "" {
			return filepath.Clean(filepath.Join(cwd, p))
		}
		a, e := filepath.Abs(p)
		if e == nil {
			return filepath.Clean(a)
		}
		return filepath.Clean(p)
	}

	if envWorkTree != "" {
		absWT := resolveFromCwd(envWorkTree)
		if !isSameOrSubPath(absDir, absWT) {
			return true
		}
	}

	if envGitDir != "" {
		absGD := resolveFromCwd(envGitDir)
		// Only strip GIT_DIR as a leaked parent-hook env var when it actually points to an existing
		// git directory belonging to a different repo/worktree (never silently swallow a broken GIT_DIR!).
		if fi, sErr := os.Stat(absGD); sErr == nil && fi.IsDir() {
			if localGD := resolveLocalGitDir(absDir); localGD != "" && !sameCleanPath(localGD, absGD) {
				return true
			}
			if strings.EqualFold(filepath.Base(absGD), ".git") && !isSameOrSubPath(absDir, filepath.Dir(absGD)) {
				return true
			}
			// Linked worktree gitdir (`.../.git/worktrees/<wt>`) carries a `gitdir` file pointing to `<wt>/.git`.
			if rawWTGit, rErr := os.ReadFile(filepath.Join(absGD, "gitdir")); rErr == nil {
				wtDotGit := strings.TrimSpace(string(rawWTGit))
				if wtDotGit != "" {
					if !filepath.IsAbs(wtDotGit) {
						wtDotGit = filepath.Join(absGD, wtDotGit)
					}
					wtRoot := filepath.Dir(filepath.Clean(wtDotGit))
					if !isSameOrSubPath(absDir, wtRoot) {
						return true
					}
				}
			}
		}
	} else if (envIndexFile != "" || envCommonDir != "") && cwd != "" {
		cwdGD := resolveLocalGitDir(cwd)
		dirGD := resolveLocalGitDir(absDir)
		if cwdGD != "" && dirGD != "" && !sameCleanPath(cwdGD, dirGD) {
			return true
		}
	}

	return false
}

func isGitOverrideEnvKey(key string) bool {
	return strings.EqualFold(key, "GIT_DIR") ||
		strings.EqualFold(key, "GIT_WORK_TREE") ||
		strings.EqualFold(key, "GIT_INDEX_FILE") ||
		strings.EqualFold(key, "GIT_COMMON_DIR")
}

func resolveLocalGitDir(startDir string) string {
	cur := filepath.Clean(startDir)
	for {
		dotGit := filepath.Join(cur, ".git")
		fi, err := os.Lstat(dotGit)
		if err == nil {
			if fi.IsDir() {
				return dotGit
			}
			if fi.Mode().IsRegular() {
				raw, rErr := os.ReadFile(dotGit)
				if rErr != nil {
					return ""
				}
				line := strings.TrimSpace(string(raw))
				target, ok := strings.CutPrefix(line, "gitdir:")
				if !ok {
					return ""
				}
				target = strings.TrimSpace(target)
				if !filepath.IsAbs(target) {
					target = filepath.Join(cur, target)
				}
				return filepath.Clean(target)
			}
			return ""
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

// absolutizeGitEnvValue resolves relative GIT_DIR / GIT_WORK_TREE / GIT_INDEX_FILE / GIT_COMMON_DIR
// values against the current process working directory so spawning `git` with a different `cmd.Dir`
// (e.g. repo root vs subdirectory inside `pre-commit`) never fails with `fatal: not a git repository: '.git'`.
func absolutizeGitEnvValue(val string) string {
	v := strings.TrimSpace(val)
	if v == "" || filepath.IsAbs(v) {
		return val
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		return filepath.Clean(filepath.Join(cwd, v))
	}
	if a, err := filepath.Abs(v); err == nil {
		return filepath.Clean(a)
	}
	return val
}

func evalCleanPath(p string) string {
	c := filepath.Clean(p)
	if realP, err := filepath.EvalSymlinks(c); err == nil && realP != "" {
		return filepath.Clean(realP)
	}
	return c
}

func sameCleanPath(a, b string) bool {
	ca := evalCleanPath(a)
	cb := evalCleanPath(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isSameOrSubPath(child, root string) bool {
	c := evalCleanPath(child)
	r := evalCleanPath(root)
	if sameCleanPath(c, r) {
		return true
	}
	rel, err := filepath.Rel(r, c)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
