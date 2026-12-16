package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestUnbornHeadDiffWorkingTreeAndDiffStaged(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init")
	_ = os.WriteFile(filepath.Join(dir, "staged.go"), []byte("package main\nfunc Staged() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "untracked.go"), []byte("package main\nfunc Untracked() {}\n"), 0o644)
	run("add", "staged.go")

	ctx := context.Background()
	repo, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}

	wt, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil {
		t.Fatalf("DiffWorkingTree on 0-commit repo failed: %v", err)
	}
	if len(wt) != 2 {
		t.Fatalf("expected 2 changes (staged + untracked) on unborn HEAD, got %+v", wt)
	}

	staged, err := repo.DiffStaged(ctx, "HEAD")
	if err != nil {
		t.Fatalf("DiffStaged on 0-commit repo failed: %v", err)
	}
	if len(staged) != 1 || staged[0].Path != "staged.go" {
		t.Fatalf("expected strictly [staged.go] from DiffStaged, got %+v", staged)
	}
}
