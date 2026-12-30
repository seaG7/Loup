package docs

import "testing"

func TestWave41StalePathNonFileTokenFilters(t *testing.T) {
	top := map[string]bool{"cmd": true, "internal": true, "docs": true, "README.md": true}

	// Real-world FPs seen across 5 repos MUST be treated as non-file tokens (skipped).
	for _, fp := range []string{
		"3100/5433/6380/3190",
		"3100/3190/3191/5433/6380",
		"3.0/3.5",
		"H5a/c/d",
		"github.com/example/backend",
		"GET/POST",
		"api/users",
		"frontend/backend",
		"foo/bar",
	} {
		if !isLikelyNonFileRouteToken(fp, top) {
			t.Errorf("isLikelyNonFileRouteToken(%q) = false, want true (should not trigger stale_path FP)", fp)
		}
	}

	// Genuine stale file paths MUST NOT be skipped!
	for _, realPath := range []string{
		"internal/old/foo.go",
		"docs/missing.md",
		"apps/web/src/Missing.tsx",
		"legacy/removed.py",
		"internal/deleted_pkg/sub",
		"src/nonexistent/module",
	} {
		if isLikelyNonFileRouteToken(realPath, top) {
			t.Errorf("isLikelyNonFileRouteToken(%q) = true, want false (must catch real stale path)", realPath)
		}
	}
}
