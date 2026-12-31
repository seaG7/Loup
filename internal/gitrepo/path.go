package gitrepo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var realRootCache sync.Map // map[absRoot string]string

func cachedRealRoot(absRoot string) string {
	if v, ok := realRootCache.Load(absRoot); ok {
		return v.(string)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}
	realRootCache.Store(absRoot, realRoot)
	return realRoot
}

// ToRepoRel resolves symlinks on BOTH repoRoot and target path so symlinks (`foo.toml -> loup.toml`,
// `leak -> /etc/passwd`, or dangling symlinks) can NEVER bypass policy guards or escape the repository root.
// Uses a cached realRoot + kernel-confined os.OpenRoot.Lstat fast path for existing regular non-symlink
// files (eliminating 2x EvalSymlinks NTFS walks on PreToolUse), always falling back to the full upward
// EvalSymlinks walk on ErrNotExist, symlinks, or paths outside realRoot!
func ToRepoRel(repoRoot, rawPath string) string {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" || rawPath == "." {
		return ""
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return ""
	}
	realRoot := cachedRealRoot(absRoot)

	var full string
	if filepath.IsAbs(rawPath) {
		full = filepath.Clean(rawPath)
	} else {
		full = filepath.Join(realRoot, filepath.FromSlash(rawPath))
	}

	// Fast path: if full is lexically under realRoot, verify via kernel-confined os.OpenRoot.Lstat
	// that the target AND every intermediate parent directory component are real non-symlink entries!
	// (Go's Root.Lstat follows intermediate relative symlinks inside root, so checking each parent prefix
	// prevents in-repo directory symlinks like `docs/sub -> ../.claude` from bypassing policy guards.)
	if relCand, ok := lexicalRelUnder(realRoot, full); ok {
		if root, oErr := os.OpenRoot(realRoot); oErr == nil {
			fastOK := true
			if strings.ContainsRune(relCand, filepath.Separator) {
				for cur := filepath.Dir(relCand); cur != "" && cur != "."; cur = filepath.Dir(cur) {
					pinfo, pErr := root.Lstat(cur)
					if pErr != nil || !pinfo.IsDir() || pinfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
						fastOK = false
						break
					}
				}
			}
			if fastOK {
				if info, lErr := root.Lstat(relCand); lErr == nil && info.Mode().IsRegular() && info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
					_ = root.Close()
					return filepath.ToSlash(relCand)
				}
			}
			_ = root.Close()
		}
	}

	// Full upward EvalSymlinks fallback for newly created files (Write), symlinks, or root-alias paths (/var -> /private/var).
	// Dangling symlinks (`EvalSymlinks` fails while `Lstat` sees ModeSymlink) fail closed!
	realFull := full
	cur := full
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			realFull = filepath.Join(parts...)
			break
		}
		if info, lErr := os.Lstat(cur); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "" // Dangling symlink -> fail closed!
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}

	rel, err := filepath.Rel(realRoot, realFull)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

func lexicalRelUnder(root, target string) (string, bool) {
	sep := string(filepath.Separator)
	r := filepath.Clean(root)
	t := filepath.Clean(target)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		if !strings.HasPrefix(strings.ToLower(t), strings.ToLower(r+sep)) {
			return "", false
		}
	} else if !strings.HasPrefix(t, r+sep) {
		return "", false
	}
	rel, err := filepath.Rel(r, t)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return "", false
	}
	return rel, true
}
