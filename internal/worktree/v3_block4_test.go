package worktree

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestV3Block4WorktreeCreateValidationLeasesAndMergeProbe(t *testing.T) {
	dir := t.TempDir()
	run := func(wd string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = wd
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@test.local", "GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@test.local")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run(dir, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(dir, "app.txt"), []byte("line1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".env\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("API=local\n"), 0o600)
	run(dir, "add", "app.txt", ".gitignore")
	run(dir, "commit", "-m", "init")

	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// 1. Flag-like branch name `-evil` MUST be rejected!
	if _, err := Create(context.Background(), repo, CreateOptions{Branch: "-evil"}); err == nil {
		t.Fatalf("expected dash-prefixed branch name to be rejected")
	}

	// 2. Create real sibling worktree with --copy-ignored
	wtDir := filepath.Join(t.TempDir(), "wt-feat")
	created, err := Create(context.Background(), repo, CreateOptions{
		Branch:      "feat/wt-test",
		Path:        wtDir,
		CopyIgnored: true,
	})
	if err != nil {
		t.Fatalf("Create worktree failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(created, ".env")); err != nil {
		t.Fatalf("expected .env copied via --copy-ignored: %v", err)
	}

	// 3. Soft leases Claim / List / Release in SharedCacheDir
	if err := Claim(repo, "main", []string{"internal/auth/**"}, time.Hour); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if ls := ListLeases(repo); len(ls) != 1 || len(ls[0].Globs) != 1 {
		t.Fatalf("expected 1 active lease, got %+v", ls)
	}
	if err := Release(repo, nil); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if ls := ListLeases(repo); len(ls) != 0 {
		t.Fatalf("expected 0 leases after release, got %+v", ls)
	}

	// 4. Create conflicting edits in main & feat/wt-test -> ProbeMergeConflict detects it!
	_ = os.WriteFile(filepath.Join(dir, "app.txt"), []byte("main change\n"), 0o644)
	run(dir, "add", "app.txt")
	run(dir, "commit", "-m", "main edit")

	_ = os.WriteFile(filepath.Join(created, "app.txt"), []byte("feat change\n"), 0o644)
	run(created, "add", "app.txt")
	run(created, "commit", "-m", "feat edit")

	conflict, cFiles := ProbeMergeConflict(context.Background(), dir, "main", "feat/wt-test")
	if !conflict || len(cFiles) == 0 {
		t.Fatalf("expected 3-way merge conflict on app.txt, got conflict=%v files=%v", conflict, cFiles)
	}

	entries, err := ListStatus(context.Background(), repo, "main", nil)
	if err != nil || len(entries) < 2 {
		t.Fatalf("ListStatus failed: err=%v entries=%+v", err, entries)
	}
	foundConflict := false
	for _, e := range entries {
		if e.Branch == "feat/wt-test" && e.MergeConflict {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Fatalf("expected ListStatus to surface MergeConflict on feat/wt-test: %+v", entries)
	}

	// 5. ProbeMergeConflict must NOT treat invalid/missing ref (exit 128) or flag-prefixed ref as merge conflict!
	if c, _ := ProbeMergeConflict(context.Background(), dir, "main", "refs/heads/does-not-exist-xyz"); c {
		t.Fatalf("missing ref (exit 128) must NOT be reported as merge conflict")
	}
	if c, _ := ProbeMergeConflict(context.Background(), dir, "--allow-unrelated-histories", "main"); c {
		t.Fatalf("dash-prefixed ref must be rejected by ProbeMergeConflict")
	}
}
