package gitrepo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave44_S1_ToRepoRelFastPath(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	sub := filepath.Join(root, "pkg", "svc")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	existing := filepath.Join(sub, "handler.go")
	if err := os.WriteFile(existing, []byte("package svc\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Existing regular file -> fast path matches exact slash-normalized rel path.
	if got := ToRepoRel(root, existing); got != "pkg/svc/handler.go" {
		t.Fatalf("expected pkg/svc/handler.go, got %q", got)
	}
	// Non-existent new file inside existing dir -> upward fallback succeeds.
	if got := ToRepoRel(root, filepath.Join(sub, "new_file.go")); got != "pkg/svc/new_file.go" {
		t.Fatalf("expected pkg/svc/new_file.go, got %q", got)
	}
	// Path outside repo root -> rejected.
	outFile := filepath.Join(outside, "escape.go")
	_ = os.WriteFile(outFile, []byte("package x\n"), 0o644)
	if got := ToRepoRel(root, outFile); got != "" {
		t.Fatalf("expected empty rel for outside file, got %q", got)
	}
	// Symlink inside repo escaping to outside -> rejected (skip if OS disallows symlink creation without privilege).
	linkPath := filepath.Join(sub, "evil_link.go")
	if err := os.Symlink(outFile, linkPath); err == nil {
		if got := ToRepoRel(root, linkPath); got != "" {
			t.Fatalf("expected escaping symlink to be rejected, got %q", got)
		}
	}
	// In-repo directory symlink pointing to .claude -> MUST resolve to .claude/settings.json, never alias path!
	claudeDir := filepath.Join(root, ".claude")
	_ = os.MkdirAll(claudeDir, 0o755)
	_ = os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte("{}"), 0o644)
	aliasDir := filepath.Join(root, "docs", "sub")
	_ = os.MkdirAll(filepath.Dir(aliasDir), 0o755)
	if err := os.Symlink(claudeDir, aliasDir); err == nil {
		if got := ToRepoRel(root, filepath.Join(aliasDir, "settings.json")); got != ".claude/settings.json" {
			t.Fatalf("expected in-repo dir symlink to resolve to .claude/settings.json, got %q", got)
		}
	}
}
