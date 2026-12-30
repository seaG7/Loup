package hooks

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestWave41StopNoGitMonotonicSeqAndIncrementalSkipSet(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@loup.dev")
	run("config", "user.name", "Loup Test")
	_ = os.WriteFile(filepath.Join(dir, "a.go"), []byte("package p\nfunc A() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "b.go"), []byte("package p\nfunc B() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "a_test.go"), []byte("package p\nimport \"testing\"\nfunc TestA(t *testing.T) {}\n"), 0o644)
	run("add", ".")
	run("commit", "-m", "init")

	repo, err := gitrepo.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	headSHA, _ := repo.HeadSHA(t.Context())
	cfg := config.Default()
	sessID := "sess-wave41"

	// Turn 1: a non-readonly Bash command runs -> records `*bash*` AND bumps SessionMutSeq.
	RecordSessionEditedPaths(repo.CacheDir(), sessID, []string{"*bash*"})
	fp0, ph0, _, _ := ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, nil)
	SaveStopCleanCachedWithDetails(repo, repo.CacheDir(), headSHA, ph0, fp0, nil, nil, sessID)

	// Turn 2 (no new mutations since Stop): TryStopCleanFastNoGit MUST hit even though `*bash*` ran in Turn 1!
	if !TryStopCleanFastNoGit(repo, headSHA, cfg, sessID) {
		t.Fatalf("expected TryStopCleanFastNoGit=true when no new mutations ran after clean Stop")
	}

	// Turn 3: another Bash command runs -> SessionMutSeq increments -> TryStopCleanFastNoGit MUST miss!
	RecordSessionEditedPaths(repo.CacheDir(), sessID, []string{"*bash*"})
	if TryStopCleanFastNoGit(repo, headSHA, cfg, sessID) {
		t.Fatalf("expected TryStopCleanFastNoGit=false after new Bash mutation")
	}

	// Background Bash command disables TryStopCleanFastNoGit even if seq matches!
	SaveStopCleanCachedWithDetails(repo, repo.CacheDir(), headSHA, ph0, fp0, nil, nil, sessID)
	MarkSessionBgBash(repo.CacheDir(), sessID)
	if TryStopCleanFastNoGit(repo, headSHA, cfg, sessID) {
		t.Fatalf("expected TryStopCleanFastNoGit=false while background Bash marker is fresh")
	}

	// Incremental skip set tests: edit a.go and b.go -> clean -> edit ONLY b.go -> a.go skipped, b.go checked!
	_ = os.WriteFile(filepath.Join(dir, "a.go"), []byte("package p\nfunc A() int { return 1 }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "b.go"), []byte("package p\nfunc B() int { return 1 }\n"), 0o644)
	changes1, _ := repo.DiffWorkingTreeFast(t.Context())
	fp1, ph1, fh1, _ := ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, changes1)
	SaveStopCleanCachedWithDetails(repo, repo.CacheDir(), headSHA, ph1, fp1, changes1, fh1, sessID)

	_ = os.WriteFile(filepath.Join(dir, "b.go"), []byte("package p\nfunc B() int { return 2 }\n"), 0o644)
	changes2, _ := repo.DiffWorkingTreeFast(t.Context())
	_, ph2, fh2, _ := ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, changes2)
	skip := LoadStopIncrementalSkipSet(repo.CacheDir(), headSHA, ph2, sessID, changes2, fh2)
	if !skip["a.go"] || skip["b.go"] {
		t.Fatalf("expected a.go skipped and b.go NOT skipped, got %+v", skip)
	}

	// Monotonic-superset guard: reverting a.go MUST drop skip set completely (return nil)!
	run("checkout", "--", "a.go")
	changes3, _ := repo.DiffWorkingTreeFast(t.Context())
	_, ph3, fh3, _ := ComputeStopCleanFingerprintWithDetails(repo, headSHA, cfg, changes3)
	if skip3 := LoadStopIncrementalSkipSet(repo.CacheDir(), headSHA, ph3, sessID, changes3, fh3); skip3 != nil {
		t.Fatalf("expected nil skip set when previously dirty file was reverted, got %+v", skip3)
	}
}
