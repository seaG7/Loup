package docs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave28AuditContextFilesClineAndWindsurf(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".clinerules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".windsurf", "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, ".clinerules", "style.md"), []byte("# Cline rule\nKeep handlers thin.\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".windsurfrules"), []byte("# Windsurf\nUse typed errors.\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".windsurf", "rules", "api.md"), []byte("# API\nValidate payloads.\n"), 0o644)

	rep := AuditContextFiles(dir, nil, nil)
	seen := make(map[string]bool)
	for _, f := range rep.Files {
		seen[f.File] = true
	}
	for _, want := range []string{".clinerules/style.md", ".windsurfrules", ".windsurf/rules/api.md"} {
		if !seen[want] {
			t.Fatalf("expected %s in AuditContextFiles, got %+v", want, rep.Files)
		}
	}
}
