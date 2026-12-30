package hooks

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func initWave36GitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")
	return dir
}

func TestWave36_PreToolHotPathAndSessionIsolatedStopCache(t *testing.T) {
	dir := initWave36GitRepo(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
	})
	repo, headSHA, err := gitrepo.OpenFast(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()

	// 1. Clean read-only session (len(changes) == 0) caches cleanly WITHOUT requiring session-edits file!
	cleanFP := ComputeStopCleanFingerprint(repo, headSHA, cfg, nil)
	SaveStopCleanCachedWithMeta(repo, repo.CacheDir(), headSHA, cleanFP, nil, "sess-A")
	if !IsStopCleanCachedForSession(repo.CacheDir(), headSHA, cleanFP, "sess-A") {
		t.Fatalf("expected IsStopCleanCachedForSession true for sess-A")
	}
	if !TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-A") {
		t.Fatalf("expected TryStopCleanFastNoGit hit for clean read-only sess-A without session-edits file")
	}
	// Session isolation: sess-B must NOT read sess-A's stop-clean cache!
	if IsStopCleanCachedForSession(repo.CacheDir(), headSHA, cleanFP, "sess-B") {
		t.Fatalf("expected sess-B stop-clean cache isolated from sess-A")
	}
	if TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-B") {
		t.Fatalf("expected TryStopCleanFastNoGit miss for isolated sess-B")
	}

	// 2. Burst TTL check: entries older than stopCleanNoGitBurstTTL MUST expire (so external edits are caught on next Stop).
	stopPath := filepath.Join(repo.CacheDir(), "stop-clean-"+sessionHashKey("sess-A")+".json")
	raw, err := os.ReadFile(stopPath)
	if err != nil {
		t.Fatal(err)
	}
	var ent stopCleanCacheEntry
	if err := json.Unmarshal(raw, &ent); err != nil {
		t.Fatal(err)
	}
	ent.VerifiedAt = time.Now().Add(-(stopCleanNoGitBurstTTL + 5*time.Second))
	updated, _ := json.Marshal(ent)
	_ = os.WriteFile(stopPath, updated, 0o600)
	if TryStopCleanFastNoGit(repo, headSHA, cfg, "sess-A") {
		t.Fatalf("expected expired (>%v) stop-clean burst entry to miss", stopCleanNoGitBurstTTL)
	}

	// 3. RecordSessionEditedPaths strictly appends (no compaction on hot path); CompactSessionEdits compacts lazily.
	bloatPath := filepath.Join(repo.CacheDir(), "session-edits-"+sessionHashKey("sess-hot")+".txt")
	_ = os.WriteFile(bloatPath, []byte(strings.Repeat("main.go\n", 1500)), 0o600)
	beforeInfo, _ := os.Stat(bloatPath)
	RecordSessionEditedPaths(repo.CacheDir(), "sess-hot", []string{"other.go"})
	afterAppendInfo, _ := os.Stat(bloatPath)
	if afterAppendInfo.Size() <= beforeInfo.Size() {
		t.Fatalf("expected RecordSessionEditedPaths to strictly append without hot-path compaction: before=%d after=%d", beforeInfo.Size(), afterAppendInfo.Size())
	}
	CompactSessionEdits(repo.CacheDir(), "sess-hot")
	afterCompactInfo, _ := os.Stat(bloatPath)
	if afterCompactInfo.Size() > 256 {
		t.Fatalf("expected CompactSessionEdits to compact bloated file <= 256B, got %d", afterCompactInfo.Size())
	}
}

func TestWave36_JITColdCacheDoesNotStampSeenAndMtimeInvalidates(t *testing.T) {
	dir := initWave36GitRepo(t, map[string]string{
		"docs/kb/auth.md":       "---\nid: auth-rule\ntitle: Auth Rule\nstatus: active\napplies_to:\n  paths:\n    - internal/auth/**\n---\nAlways verify JWT issuer.\n",
		"internal/auth/auth.go": "package auth\nfunc Verify() {}\n",
	})
	repo, headSHA, err := gitrepo.OpenFast(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Hooks.JITContext = true

	// 1. Cold kb-cache.json: PreToolUse must NOT stamp hook-seen-*.mark!
	ev := Event{
		ToolName:  "Edit",
		SessionID: "sess-jit-cold",
		HeadSHA:   headSHA,
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "internal/auth/auth.go")},
	}
	decCold := HandlePre(context.Background(), repo, cfg, ev, nil)
	if decCold.AdditionalContext != "" {
		t.Fatalf("expected empty JIT context on cold kb-cache.json, got %q", decCold.AdditionalContext)
	}
	entries, _ := os.ReadDir(repo.CacheDir())
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "hook-seen-") {
			t.Fatalf("cold kb-cache.json MUST NOT stamp %s", e.Name())
		}
	}

	// 2. Warm kb-cache.json off-hot-path -> next PreToolUse delivers JIT context and stamps seen marker!
	WarmHeadJITCacheLight(context.Background(), repo, headSHA, cfg.Docs.KBDirs)
	decWarm := HandlePre(context.Background(), repo, cfg, ev, nil)
	if !strings.Contains(decWarm.AdditionalContext, "Auth Rule") {
		t.Fatalf("expected JIT context after warming kb-cache.json, got %q", decWarm.AdditionalContext)
	}
	// Repeat immediately -> deduped by seen marker!
	decRepeat := HandlePre(context.Background(), repo, cfg, ev, nil)
	if decRepeat.AdditionalContext != "" {
		t.Fatalf("expected repeat PreToolUse deduped by seen marker, got %q", decRepeat.AdditionalContext)
	}
	// Bump kb-cache.json mtime forward -> seen marker invalidated -> re-delivered!
	kbPath := filepath.Join(repo.CacheDir(), headJitCacheFile)
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(kbPath, future, future)
	decRefreshed := HandlePre(context.Background(), repo, cfg, ev, nil)
	if !strings.Contains(decRefreshed.AdditionalContext, "Auth Rule") {
		t.Fatalf("expected refreshed kb-cache.json mtime to invalidate seen marker and re-deliver JIT, got %q", decRefreshed.AdditionalContext)
	}
}

func TestWave36_UpdatedInputKeyPreservationAndCore3AutoWrap(t *testing.T) {
	t.Setenv("LOUP_IN_WRAP", "")
	ev := Event{
		ToolName:  "run_command",
		ToolInput: map[string]any{"CommandLine": "go test ./..."},
	}
	cmd, key := ev.ExtractCommandWithKey()
	if cmd != "go test ./..." || key != "CommandLine" {
		t.Fatalf("expected (go test ./..., CommandLine), got (%q, %q)", cmd, key)
	}
	wrappedJSON := buildPreAutoWrapJSONWithKey("loup wrap -- go test ./...", "CommandLine", ev.ToolInput, "claude", "PreToolUse", false)
	if !strings.Contains(wrappedJSON, `"CommandLine":"loup wrap -- go test ./..."`) {
		t.Fatalf("expected updatedInput to preserve exact key CommandLine, got: %s", wrappedJSON)
	}

	okLook := func(string) (string, error) { return "/usr/bin/loup", nil }
	// Core-3 auto_wrap patterns + PowerShell $env:CI="1"
	cases := []string{
		`node --test tests/unit.test.js`,
		`yarn exec vitest run`,
		`python -m pyright src/`,
		`poetry run python -m pytest tests/`,
		`uv run --with httpx --directory api pytest`,
		`npm run build:prod`,
		`$env:CI="1"; npx vitest`,
	}
	for _, c := range cases {
		if _, ok := AutoWrapCommand(c, "claude", okLook); !ok {
			t.Errorf("expected AutoWrapCommand(%q) = true", c)
		}
	}
}

func TestWave36_LoopBreakerAppendOnlyResetAndNormalizedCmdClass(t *testing.T) {
	cacheDir := t.TempDir()
	for i := 1; i <= 2; i++ {
		dec := applyHookLoopBreakerWithHash(cacheDir, "sess-lb", "main.go", "hash1", Decision{
			Blocked: true,
			Message: "blocked",
			RuleIDs: []string{"RAW_SECRET_IN_CODE"},
		})
		if dec.LoopCount != i || dec.LoopBroken {
			t.Fatalf("strike %d: expected count=%d LoopBroken=false, got %+v", i, i, dec)
		}
	}
	// Clean pass resets consecutive strikes!
	ResetHookLoopBreaker(cacheDir, "sess-lb")
	decAfterReset := applyHookLoopBreakerWithHash(cacheDir, "sess-lb", "main.go", "hash1", Decision{
		Blocked: true,
		Message: "blocked",
		RuleIDs: []string{"RAW_SECRET_IN_CODE"},
	})
	if decAfterReset.LoopCount != 1 || decAfterReset.LoopBroken {
		t.Fatalf("expected strike reset to 1 after ResetHookLoopBreaker, got %+v", decAfterReset)
	}
}

func TestWave36_JSONCInstallGitHookExecInsertAndWorktreeSafeExclude(t *testing.T) {
	dir := initWave36GitRepo(t, map[string]string{
		"main.go": "package main\nfunc main() {}\n",
	})
	// 1. JSONC with comments + trailing commas parses cleanly in InstallWithProfile!
	claudeDir := filepath.Join(dir, ".claude")
	_ = os.MkdirAll(claudeDir, 0o755)
	jsonc := "{\n  // user comment\n  \"permissions\": {\n    \"allow\": [\"Bash(ls)\",],\n  },\n  /* block comment */\n}\n"
	settingsPath := filepath.Join(claudeDir, "settings.local.json")
	if err := os.WriteFile(settingsPath, []byte(jsonc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := InstallWithProfile(dir, "claude", "local", "minimal", false)
	if err != nil {
		t.Fatalf("InstallWithProfile failed on JSONC config: %v", err)
	}
	if len(res.Files) == 0 {
		t.Fatalf("expected claude settings.local.json updated")
	}
	afterRaw, _ := os.ReadFile(settingsPath)
	if !strings.Contains(string(afterRaw), "Bash(ls)") || !strings.Contains(string(afterRaw), "hook pre") {
		t.Fatalf("expected sibling permissions preserved + loup hook installed, got:\n%s", string(afterRaw))
	}

	// 2. InstallGitHook inserts Loup block BEFORE `exec "$@"` so it is reachable!
	repo, _, err := gitrepo.OpenFast(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	preCommitPath := filepath.Join(repo.CommonDir, "hooks", "pre-commit")
	_ = os.MkdirAll(filepath.Dir(preCommitPath), 0o755)
	_ = os.WriteFile(preCommitPath, []byte("#!/bin/sh\n# existing wrapper\nexec lefthook run pre-commit \"$@\"\n"), 0o755)
	if _, err := InstallGitHook(repo.CommonDir, false); err != nil {
		t.Fatalf("InstallGitHook failed: %v", err)
	}
	hookRaw, _ := os.ReadFile(preCommitPath)
	hookStr := string(hookRaw)
	loupIdx := strings.Index(hookStr, "# --- LOUP-PRE-COMMIT-START ---")
	execIdx := strings.Index(hookStr, "exec lefthook")
	if loupIdx < 0 || execIdx < 0 || loupIdx > execIdx {
		t.Fatalf("expected Loup pre-commit block inserted BEFORE exec line, got:\n%s", hookStr)
	}

	// 3. Worktree-safe RemoveLocalRepoExcludes preserves shared info/exclude when linked worktree exists!
	wtDir := filepath.Join(t.TempDir(), "wt-sibling")
	cmd := exec.CommandContext(context.Background(), "git", "-C", dir, "worktree", "add", "-b", "wt-test", wtDir)
	if out, wErr := cmd.CombinedOutput(); wErr != nil {
		t.Fatalf("git worktree add failed: %v\n%s", wErr, string(out))
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "git", "-C", dir, "worktree", "remove", "--force", wtDir).Run()
	})
	if err := AddLocalRepoExcludes(dir, []string{".claude/settings.local.json"}); err != nil {
		t.Fatal(err)
	}
	if err := RemoveLocalRepoExcludes(wtDir); err != nil {
		t.Fatal(err)
	}
	excRaw, _ := os.ReadFile(filepath.Join(repo.CommonDir, "info", "exclude"))
	if !strings.Contains(string(excRaw), ".claude/settings.local.json") {
		t.Fatalf("expected RemoveLocalRepoExcludes in linked worktree to preserve shared info/exclude, got:\n%s", string(excRaw))
	}
}

func TestWave36_RedTeamRegressions(t *testing.T) {
	// MF-3: InstallGitHook ignores `exec 1>&2` FD redirections & heredoc `exec`, and inserts before control block when `exec` is indented!
	dir := t.TempDir()
	hookPath := filepath.Join(dir, "hooks", "pre-commit")
	_ = os.MkdirAll(filepath.Dir(hookPath), 0o755)
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\nexec 1>&2\ncat <<EOF\nexec fake_inside_heredoc\nEOF\necho done\n"), 0o755)
	if _, err := InstallGitHook(dir, false); err != nil {
		t.Fatal(err)
	}
	out1, _ := os.ReadFile(hookPath)
	if strings.Index(string(out1), "# --- LOUP-PRE-COMMIT-START ---") < strings.Index(string(out1), "echo done") {
		t.Fatalf("expected Loup appended after FD redirection and heredoc, got:\n%s", string(out1))
	}
	// Indented `exec` inside if/elif -> Loup inserted BEFORE `if` so both branches run Loup!
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\n# comment\nif [ -x /bin/a ]; then\n  exec /bin/a\nelif [ -x /bin/b ]; then\n  exec /bin/b\nfi\n"), 0o755)
	if _, err := InstallGitHook(dir, false); err != nil {
		t.Fatal(err)
	}
	out2, _ := os.ReadFile(hookPath)
	if strings.Index(string(out2), "# --- LOUP-PRE-COMMIT-START ---") > strings.Index(string(out2), "if [ -x /bin/a ]") {
		t.Fatalf("expected Loup inserted BEFORE indented-exec if/elif block, got:\n%s", string(out2))
	}

	// MF-4: Loop-breaker historical replay must NOT conflate distinct hashes H1, H2 when current call has empty contentHash!
	lbDir := t.TempDir()
	applyHookLoopBreakerWithHash(lbDir, "sess-rt", "a.go", "H1", Decision{Blocked: true, Message: "b", RuleIDs: []string{"R1"}})
	applyHookLoopBreakerWithHash(lbDir, "sess-rt", "a.go", "H2", Decision{Blocked: true, Message: "b", RuleIDs: []string{"R1"}})
	dec3 := applyHookLoopBreakerWithHash(lbDir, "sess-rt", "a.go", "", Decision{Blocked: true, Message: "b", RuleIDs: []string{"R1"}})
	if dec3.LoopCount != 2 || dec3.LoopBroken {
		t.Fatalf("expected strike=2 (H2 + empty) without conflating H1, got count=%d broken=%v", dec3.LoopCount, dec3.LoopBroken)
	}

	// MF-5: hasNodeTestFlag rejects `node --test -e "..."` and `node script.js --test`
	t.Setenv("LOUP_IN_WRAP", "")
	okLook := func(string) (string, error) { return "/usr/bin/loup", nil }
	for _, noWrap := range []string{
		`node --test -e "console.log(1)"`,
		`node script.js --test`,
		`node --test --test-reporter=json tests/a.test.js`,
	} {
		if _, ok := AutoWrapCommand(noWrap, "claude", okLook); ok {
			t.Errorf("expected AutoWrapCommand(%q) = false", noWrap)
		}
	}
}
