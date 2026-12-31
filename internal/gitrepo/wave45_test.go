package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWave45_ListTreeFilesMultiAndListStagedEntries(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "Test")
	_ = os.MkdirAll(filepath.Join(dir, ".loup", "rules"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "docs"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "rules", "r.toml"), []byte("id = \"r\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "docs", "arch.md"), []byte("# Arch\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	ctx := context.Background()
	repo, _, err := OpenFast(ctx, dir)
	if err != nil {
		t.Fatalf("OpenFast: %v", err)
	}

	multi, err := repo.ListTreeFilesMulti(ctx, "HEAD", []string{".loup", "docs", "nonexistent-dir"})
	if err != nil {
		t.Fatalf("ListTreeFilesMulti: %v", err)
	}
	if len(multi) != 2 {
		t.Fatalf("expected 2 files under .loup+docs, got %v", multi)
	}

	// Stage a new file and verify ListStagedEntries sees exact stage-0 blob OID without git status.
	_ = os.WriteFile(filepath.Join(dir, "staged.go"), []byte("package main\nfunc Staged() {}\n"), 0o644)
	runGit("add", "staged.go")
	entries, err := repo.ListStagedEntries(ctx)
	if err != nil {
		t.Fatalf("ListStagedEntries: %v", err)
	}
	foundStaged := false
	for _, ent := range entries {
		if ent.Path == "staged.go" && len(ent.BlobOID) == 40 {
			foundStaged = true
		}
	}
	if !foundStaged {
		t.Fatalf("expected staged.go with 40-char blob OID in ListStagedEntries, got %+v", entries)
	}
}
