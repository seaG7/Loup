package hooks

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func initTempWave1CRepo(t *testing.T) (string, *gitrepo.Repo) {
	t.Helper()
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
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/w1c\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "go.sum"), []byte("example.com/dep v1.0.0 h1:AAA=\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc.go"), []byte("package pkg\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc_test.go"), []byte("package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal() } }\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return dir, repo
}

func TestWave1C_StopDiffOnlyCatchesCoreBlockersAndStaysSilentWhenClean(t *testing.T) {
	dir, repo := initTempWave1CRepo(t)
	ctx := context.Background()
	cfg := config.Default()
	parser := astcore.NewParser()
	headSHA, _ := repo.HeadSHA(ctx)

	// 1. Clean edit (no blockers) -> silent allow & single stop-clean.json cached.
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc.go"), []byte("package pkg\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n"), 0o644)
	changes, err := repo.DiffWorkingTreeFast(ctx)
	if err != nil || len(changes) != 1 {
		t.Fatalf("expected 1 fast change, got %d (err=%v)", len(changes), err)
	}
	cleanDec := HandleStopDiffOnly(ctx, repo, cfg, parser, changes, Event{HeadSHA: headSHA, SessionID: "s1"})
	if cleanDec.Blocked {
		t.Fatalf("expected clean diff-only Stop to pass, got blocked: %+v", cleanDec)
	}
	fp := ComputeStopCleanFingerprint(repo, headSHA, cfg, changes)
	SaveStopCleanCached(repo.CacheDir(), headSHA, fp)
	if !IsStopCleanCached(repo.CacheDir(), headSHA, fp) {
		t.Fatal("expected single stop-clean.json cache hit")
	}

	// 2. Test skip added + chatbot residue + lockfile hash tampering -> ALL caught by diff-only Stop!
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc_test.go"), []byte("package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) { t.Skip(\"flaky\"); if Add(1, 2) != 3 { t.Fatal() } }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc.go"), []byte("package pkg\n// Sure! Here's the updated code for Add:\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "go.sum"), []byte("example.com/dep v1.0.0 h1:BBB=\n"), 0o644)

	badChanges, err := repo.DiffWorkingTreeFast(ctx)
	if err != nil || len(badChanges) != 3 {
		t.Fatalf("expected 3 fast changes, got %d (err=%v)", len(badChanges), err)
	}
	badDec := HandleStopDiffOnly(ctx, repo, cfg, parser, badChanges, Event{HeadSHA: headSHA, SessionID: "s2"})
	if !badDec.Blocked {
		t.Fatalf("expected diff-only Stop to block core defects, got %+v", badDec)
	}
	joinedRules := strings.Join(badDec.RuleIDs, ",")
	for _, want := range []string{"TEST_SKIP_ADDED", "CHATBOT_RESIDUE", "LOCKFILE_HASH_TAMPERING"} {
		if !strings.Contains(joinedRules, want) {
			t.Errorf("expected diff-only Stop to catch %s, got rules=%v msg=%s", want, badDec.RuleIDs, badDec.Message)
		}
		// 1C P0-3 regression: verify NO duplicate emissions of LOCKFILE_HASH_TAMPERING or CHATBOT_RESIDUE!
		if strings.Count(joinedRules, want) != 1 {
			t.Errorf("expected exactly 1 emission of %s, got rules=%v", want, badDec.RuleIDs)
		}
	}

	// 3. 1C P1-7 regression: ComputeStopCleanFingerprint ignores UX-only Hooks.Profile changes!
	cfgAlt := cfg
	cfgAlt.Hooks.Profile = "full"
	fp1 := ComputeStopCleanFingerprint(repo, headSHA, cfg, badChanges)
	fp2 := ComputeStopCleanFingerprint(repo, headSHA, cfgAlt, badChanges)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("expected identical stop-clean fingerprint across UX-only local overrides: %q vs %q", fp1, fp2)
	}

	// 4. 1C P0-1 regression: excluded-only file with hardcoded secret (len(filtered)==0) MUST still block!
	cfgExcl := cfg
	cfgExcl.Git.ExcludePaths = []string{"generated/**"}
	_ = os.MkdirAll(filepath.Join(dir, "generated"), 0o755)
	pemLeak := "package generated\nconst k = `" + "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "MIIEpAIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1+fWIcPm15A==\n`\n"
	_ = os.WriteFile(filepath.Join(dir, "generated", "leak.go"), []byte(pemLeak), 0o644)
	exclOnly := []gitrepo.FileChange{{Path: "generated/leak.go", Kind: gitrepo.ChangeAdded, Untracked: true}}
	exclDec := HandleStopDiffOnly(ctx, repo, cfgExcl, parser, exclOnly, Event{HeadSHA: headSHA, SessionID: "s3"})
	if !exclDec.Blocked || !strings.Contains(strings.Join(exclDec.RuleIDs, ","), "RAW_SECRET_IN_CODE") {
		t.Fatalf("expected excluded-only file secret to block even when len(filtered)==0, got %+v", exclDec)
	}
}

func TestWave1C_ConcurrentLockFreeSessionEditsAndSubagentNeutrality(t *testing.T) {
	dir, repo := initTempWave1CRepo(t)
	ctx := context.Background()
	cfg := config.Default()
	parser := astcore.NewParser()
	cacheDir := repo.CacheDir()

	// Plant a blocker edit owned by parent session "parent-sess".
	_ = os.WriteFile(filepath.Join(dir, "pkg", "calc_test.go"), []byte("package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) { t.Skip(\"parent wip\") }\n"), 0o644)
	RecordSessionEditedPaths(cacheDir, "parent-sess", []string{"pkg/calc_test.go"})

	// 8 parallel goroutines hammering RecordSessionEditedPaths + HandleSubagentStop (Windows lock-free check!).
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			// Concurrent appends to shared session-edits file
			RecordSessionEditedPaths(cacheDir, "concurrent-sess", []string{fmt.Sprintf("pkg/file_%d.go", idx)})
			// Read-only subagent with its own SessionID must NEVER be blamed for parent's blocker!
			roDec := HandleSubagentStop(ctx, repo, cfg, parser, Event{SessionID: fmt.Sprintf("ro-sub-%d", idx)})
			if roDec.Blocked {
				errs <- fmt.Sprintf("read-only subagent %d was falsely blocked: %s", idx, roDec.Message)
			}
			// Omitted SessionID while parent session has fresh edits must fail-open!
			anonDec := HandleSubagentStop(ctx, repo, cfg, parser, Event{})
			if anonDec.Blocked {
				errs <- fmt.Sprintf("anonymous subagent %d was falsely blocked: %s", idx, anonDec.Message)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}

	loaded := LoadSessionEditedPaths(cacheDir, "concurrent-sess")
	if len(loaded) != 8 {
		t.Fatalf("expected all 8 concurrently appended session edits preserved, got %d: %v", len(loaded), loaded)
	}

	// Mutating subagent that ACTUALLY edited calc_test.go MUST still be blocked!
	parentDec := HandleSubagentStop(ctx, repo, cfg, parser, Event{SessionID: "parent-sess"})
	if !parentDec.Blocked {
		t.Fatalf("expected mutating session subagent-stop to catch its own TEST_SKIP_ADDED blocker")
	}

	// Live dogfooding neutrality: read-only subagent invoked via `Stop` (with ConversationID, 0 edits)
	// while parent owns dirty tree MUST NOT be blamed!
	changes, _ := repo.DiffWorkingTreeFast(ctx)
	roStopDec := HandleStopDiffOnly(ctx, repo, cfg, parser, changes, Event{ConversationID: "ro-antigravity-sub"})
	if roStopDec.Blocked {
		t.Fatalf("expected read-only subagent invoked via Stop to be neutral, got blocked: %+v", roStopDec)
	}
}

func TestWave1C_PruneCacheDirCleansLegacyAndStaleMarkers(t *testing.T) {
	cacheDir := t.TempDir()
	oldTime := time.Now().Add(-48 * time.Hour)
	legacyFiles := []string{
		"read-symmap.json",
		"stop-clean-111111111111.json",
		"design-profile-222222222222.json",
		"filters-head-333333333333.cache",
		"hook-seen-aaaa-bbbb.mark",
		"session-edits-cccc.txt",
		"leftover.tmp",
	}
	for _, name := range legacyFiles {
		p := filepath.Join(cacheDir, name)
		_ = os.WriteFile(p, []byte("x"), 0o600)
		_ = os.Chtimes(p, oldTime, oldTime)
	}
	keepFresh := filepath.Join(cacheDir, "session-edits-fresh.txt")
	_ = os.WriteFile(keepFresh, []byte("pkg/a.go\n"), 0o600)
	keepFilters := filepath.Join(cacheDir, "filters-head.cache")
	_ = os.WriteFile(keepFilters, []byte("#head:abcdef1234567890\nok"), 0o600)

	PruneCacheDir(cacheDir, "abcdef1234567890")

	for _, name := range legacyFiles {
		if _, err := os.Stat(filepath.Join(cacheDir, name)); !os.IsNotExist(err) {
			t.Errorf("expected PruneCacheDir to remove %q", name)
		}
	}
	if _, err := os.Stat(keepFresh); err != nil {
		t.Errorf("expected fresh session-edits file to be preserved: %v", err)
	}
	if _, err := os.Stat(keepFilters); err != nil {
		t.Errorf("expected single-file filters-head.cache to be preserved: %v", err)
	}
}
