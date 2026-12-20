package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestListWorkingSnapshotPorcelainParity(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	write := func(rel, body string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".gitignore", "ignored.log\n")
	write("keep.go", "package p\n")
	write("modify.go", "package p\n")
	write("delete_me.go", "package p\n")
	write("docs/Диздок.md", "# Док\n")
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	// Modify one, delete one on disk, add untracked + ignored
	write("modify.go", "package p\n// changed\n")
	_ = os.Remove(filepath.Join(dir, "delete_me.go"))
	write("new_untracked.go", "package p\n")
	write("ignored.log", "noise\n")

	ctx := context.Background()
	repo, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := repo.ListWorkingSnapshot(ctx)
	if err != nil {
		t.Fatalf("ListWorkingSnapshot failed: %v", err)
	}
	if snap.DirtyErr != nil {
		t.Fatalf("unexpected DirtyErr: %v", snap.DirtyErr)
	}
	for _, want := range []string{".gitignore", "docs/Диздок.md", "keep.go", "modify.go", "new_untracked.go"} {
		if !slices.Contains(snap.Files, want) {
			t.Errorf("expected %q in snap.Files, got %v", want, snap.Files)
		}
	}
	for _, absent := range []string{"delete_me.go", "ignored.log"} {
		if slices.Contains(snap.Files, absent) {
			t.Errorf("did not expect %q in snap.Files, got %v", absent, snap.Files)
		}
	}
	if !snap.DirtyMap["modify.go"] || !snap.DirtyMap["delete_me.go"] {
		t.Errorf("expected modify.go and delete_me.go in DirtyMap, got %v", snap.DirtyMap)
	}
	if snap.DirtyMap["keep.go"] {
		t.Errorf("clean keep.go should not be dirty")
	}
	if snap.BlobOIDs["keep.go"] == "" {
		t.Errorf("expected blob OID populated for keep.go")
	}
}
