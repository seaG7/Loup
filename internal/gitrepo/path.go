package gitrepo

import (
	"os"
	"path/filepath"
	"strings"
)

// ToRepoRel resolves symlinks on BOTH repoRoot and target path so symlinks (`foo.toml -> loup.toml`,
// `leak -> /etc/passwd`, or dangling symlinks) can NEVER bypass policy guards or escape the repository root.
func ToRepoRel(repoRoot, rawPath string) string {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" || rawPath == "." {
		return ""
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return ""
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}

	var full string
	if filepath.IsAbs(rawPath) {
		full = filepath.Clean(rawPath)
	} else {
		full = filepath.Join(realRoot, filepath.FromSlash(rawPath))
	}

	// Walk upward to the deepest existing ancestor so non-existent nested dirs AND in-repo symlinks
	// pointing outside or to protected files are ALWAYS resolved cleanly!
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
