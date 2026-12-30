package gitrepo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func initTestRepoW33(t *testing.T, dir string) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	run("init")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("base\n"), 0o644)
	run("add", "a.txt")
	run("commit", "-m", "init")
}

func TestWave33_GitDirIsolationAcrossReposAndWorktrees(t *testing.T) {
	repoA := t.TempDir()
	repoB := t.TempDir()
	initTestRepoW33(t, repoA)
	initTestRepoW33(t, repoB)

	_ = os.WriteFile(filepath.Join(repoB, "b_only.txt"), []byte("from-B\n"), 0o644)
	cmd := exec.Command("git", "add", "b_only.txt")
	cmd.Dir = repoB
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, string(out))
	}
	cmd = exec.Command("git", "commit", "-m", "add b_only")
	cmd.Dir = repoB
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v (%s)", err, string(out))
	}

	// Simulate running inside repoA's pre-commit hook where GIT_DIR/GIT_INDEX_FILE point to repoA!
	t.Setenv("GIT_DIR", filepath.Join(repoA, ".git"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(repoA, ".git", "index"))

	// 1. Opening repoA with GIT_DIR pointing to repoA MUST succeed via pure-Go tryOpenFast!
	rA, shaA, okFast := tryOpenFast(repoA)
	if !okFast || rA == nil || shaA == "" {
		t.Fatalf("expected pure-Go tryOpenFast to support matching GIT_DIR, got ok=%v sha=%q", okFast, shaA)
	}

	// 2. Opening and querying repoB while GIT_DIR points to repoA MUST strip leaked env and see b_only.txt!
	rB, err := Open(context.Background(), repoB)
	if err != nil {
		t.Fatalf("Open(repoB) failed under foreign GIT_DIR: %v", err)
	}
	if !sameCleanPath(rB.TopLevel, repoB) {
		t.Fatalf("Open(repoB) resolved wrong TopLevel %q (want %q)", rB.TopLevel, repoB)
	}
	snap, err := rB.ListWorkingSnapshot(context.Background())
	if err != nil {
		t.Fatalf("ListWorkingSnapshot(repoB) failed: %v", err)
	}
	foundB := false
	for _, f := range snap.Files {
		if f == "b_only.txt" {
			foundB = true
		}
	}
	if !foundB {
		t.Fatalf("expected b_only.txt in repoB snapshot (GIT_DIR leaked from repoA!), got %v", snap.Files)
	}
}

func TestWave33_Stage0BlobOIDDuringMergeConflict(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) error {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		_, err := cmd.CombinedOutput()
		return err
	}
	initTestRepoW33(t, dir)
	if err := run("checkout", "-b", "branch-a"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("ours\n"), 0o644)
	_ = run("add", "a.txt")
	_ = run("commit", "-m", "ours")

	_ = run("checkout", "-")
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), []byte("theirs\n"), 0o644)
	_ = run("add", "a.txt")
	_ = run("commit", "-m", "theirs")

	// Trigger merge conflict on a.txt (index now has stages 1, 2, 3 and NO stage 0!).
	_ = run("merge", "branch-a")

	repo, err := Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := repo.ListWorkingSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if oid, has := snap.BlobOIDs["a.txt"]; has {
		t.Fatalf("conflicted file a.txt must NOT populate stage-0 BlobOIDs (got %q)", oid)
	}
	oids, err := repo.ListBlobOIDs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if oid, has := oids["a.txt"]; has {
		t.Fatalf("ListBlobOIDs must skip conflicted stages for a.txt (got %q)", oid)
	}
}

func TestWave33_RunCmdWithTreeKillTimeoutReturnsCtxErr(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd.exe", "/c", "ping -n 10 127.0.0.1 >nul")
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", "sleep 5")
	}
	start := time.Now()
	err := RunCmdWithTreeKill(ctx, cmd)
	if err != context.DeadlineExceeded {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("RunCmdWithTreeKill took too long after cancel: %v", elapsed)
	}
}
