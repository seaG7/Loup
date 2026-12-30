package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestOpenHeadSHACurrentBranchPureGoAndEnvGuard(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "t@example.com")
	run("config", "user.name", "T")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "a.txt")
	run("commit", "-m", "init")

	repo, err := Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	sha, err := repo.HeadSHA(ctx)
	if err != nil || len(sha) != 40 {
		t.Fatalf("HeadSHA = %q, err = %v", sha, err)
	}
	if br := repo.CurrentBranch(ctx); br != "main" {
		t.Fatalf("CurrentBranch = %q, want main", br)
	}

	// Verify non-existent subdirectory fails cleanly rather than walking up.
	if _, err := Open(ctx, filepath.Join(dir, "does-not-exist")); err == nil {
		t.Fatalf("expected Open on non-existent dir to fail")
	}

	// Verify matching GIT_DIR resolves purely in Go (0 git spawns in pre-commit),
	// while non-matching/detached GIT_DIR (without GIT_WORK_TREE) and GIT_CEILING_DIRECTORIES defer cleanly.
	t.Setenv("GIT_DIR", filepath.Join(dir, ".git"))
	if fastRepo, fastSHA, ok := tryOpenFast(dir); !ok || fastRepo == nil || fastSHA != sha {
		t.Fatalf("expected tryOpenFast to support matching GIT_DIR, got ok=%v sha=%q (want %q)", ok, fastSHA, sha)
	}
	t.Setenv("GIT_DIR", filepath.Join(dir, "nonexistent-git-dir"))
	if _, _, ok := tryOpenFast(dir); ok {
		t.Fatalf("expected tryOpenFast to return false when GIT_DIR points to a non-existent dir")
	}
	t.Setenv("GIT_DIR", "")
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	if _, _, ok := tryOpenFast(dir); ok {
		t.Fatalf("expected tryOpenFast to return false when GIT_CEILING_DIRECTORIES is set")
	}
}
