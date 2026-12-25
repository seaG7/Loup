package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestStageA_MultiAgentExcludeMergeAndWindowsPowerShellGuards(t *testing.T) {
	// 1. Multi-agent .git/info/exclude MUST merge instead of clobbering earlier agents!
	tmpGit := t.TempDir()
	if err := addLocalHookExcludes(tmpGit, []string{".claude/settings.local.json"}); err != nil {
		t.Fatal(err)
	}
	if err := addLocalHookExcludes(tmpGit, []string{".cursor/hooks.json", ".agents/skills/loup/SKILL.md"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(tmpGit, "info", "exclude"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{".claude/settings.local.json", ".cursor/hooks.json", ".agents/skills/loup/SKILL.md"} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected merged exclude to retain %q, got:\n%s", want, s)
		}
	}

	// 2. quoteHookBinary normalizes Windows backslashes for Git Bash + PowerShell compatibility.
	if got := quoteHookBinary(`C:\Users\alice\AppData\Local\loup\bin\loup.exe`); got != "C:/Users/alice/AppData/Local/loup/bin/loup.exe" {
		t.Fatalf("unexpected quoteHookBinary: %q", got)
	}
	if got := quoteHookBinary(`C:\Users\John Doe\loup.exe`); got != `"C:/Users/John Doe/loup.exe"` {
		t.Fatalf("unexpected quoted path with spaces: %q", got)
	}

	// 3. Windows backslash paths & PowerShell cmdlets MUST NOT bypass PreToolUse policy/destructive guards!
	for _, evil := range []string{
		`echo x > .\.claude\settings.json`,
		`Set-Content -Path .loup\rules\dag.toml -Value ""`,
		`Remove-Item -Force .\.loup\baseline.json`,
		`Out-File loup.toml`,
	} {
		if !checkShellPolicyWrite(evil, ".loup/baseline.json") {
			t.Fatalf("expected PowerShell/Windows policy mutation %q to be caught", evil)
		}
	}
	if blocked, _ := checkDestructiveShellCommand(`Remove-Item -Recurse -Force ..`); !blocked {
		t.Fatalf("expected PowerShell Remove-Item -Recurse -Force .. to be blocked")
	}

	// 4. Read-only tools MUST always stay 0-token silent in PreToolUse, and ctx seen markers work cleanly.
	cacheDir := t.TempDir()
	fakeRepo := &gitrepo.Repo{TopLevel: cacheDir, GitDir: cacheDir, CommonDir: cacheDir}
	readDec := HandlePre(context.Background(), fakeRepo, config.Default(), Event{
		Agent:     "claude",
		SessionID: "s1",
		ToolName:  "Read",
		ToolInput: map[string]any{"file_path": filepath.Join(cacheDir, "pkg", "big.go")},
	}, nil)
	if readDec.Blocked || readDec.AdditionalContext != "" || readDec.TokensInjectedEst != 0 {
		t.Fatalf("expected Read tool in PreToolUse to stay strictly 0-token silent, got %+v", readDec)
	}
	MarkFilesCtxSeen(fakeRepo.CacheDir(), []string{"pkg/big.go"})
	if !IsFileCtxRecentlySeen(fakeRepo.CacheDir(), "pkg/big.go") {
		t.Fatalf("expected IsFileCtxRecentlySeen=true immediately after MarkFilesCtxSeen")
	}
}

func TestPreToolUseMatchersExcludeReadTools(t *testing.T) {
	dir := t.TempDir()
	for _, agent := range []string{"claude", "cursor", "gemini"} {
		if _, err := InstallWithProfile(dir, agent, "repo", "minimal", false); err != nil {
			t.Fatalf("InstallWithProfile(%s) failed: %v", agent, err)
		}
	}
	checks := []struct {
		rel      string
		forbid   string
		mustHave string
	}{
		{".claude/settings.json", "Read|", "Bash|Edit|Write"},
		{".cursor/hooks.json", "Read|", "Shell|Bash|Terminal|Write|Edit"},
		{".gemini/settings.json", "read_file|", "write_file|replace|run_shell_command"},
	}
	for _, tc := range checks {
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(tc.rel)))
		if err != nil {
			t.Fatalf("read %s: %v", tc.rel, err)
		}
		s := string(raw)
		if strings.Contains(s, tc.forbid) {
			t.Errorf("%s must NOT include read-only tool matcher %q:\n%s", tc.rel, tc.forbid, s)
		}
		if !strings.Contains(s, tc.mustHave) {
			t.Errorf("%s missing expected mutating matcher %q:\n%s", tc.rel, tc.mustHave, s)
		}
	}
}

func TestParseEventStripsUTF8BOM(t *testing.T) {
	bomPayload := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`)...)
	ev := ParseEvent(bomPayload)
	if ev.ToolName != "Bash" || ev.ExtractCommand() != "rm -rf /" {
		t.Fatalf("ParseEvent failed on UTF-8 BOM payload: %+v", ev)
	}
}

func TestPreToolUsePolicyEditAllowsPlainMarkdownNotAIInstructions(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("version = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")

	ctx := context.Background()
	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()

	// 1. Plain README.md dirty alongside loup.toml edit MUST be allowed (aligned with verify/tamper.go).
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	decDoc := HandlePre(ctx, repo, cfg, Event{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(dir, "loup.toml")}}, nil)
	if decDoc.Blocked {
		t.Fatalf("expected plain README.md + loup.toml edit to be allowed, got blocked: %+v", decDoc)
	}

	// 2. AI instruction file (CLAUDE.md) dirty alongside loup.toml edit MUST STILL block!
	if err := os.WriteFile(filepath.Join(dir, "CLAUDE.md"), []byte("# sneaky prompt\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	decAI := HandlePre(ctx, repo, cfg, Event{ToolName: "Edit", ToolInput: map[string]any{"file_path": filepath.Join(dir, "loup.toml")}}, nil)
	if !decAI.Blocked || !strings.Contains(decAI.Message, "RULE_TAMPERING_IN_CODE_COMMIT") {
		t.Fatalf("expected CLAUDE.md + loup.toml edit to block, got: %+v", decAI)
	}
}

func TestPreToolUseColdCacheZeroGitNoopAndSessionCap(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	_ = os.MkdirAll(filepath.Join(dir, ".loup"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "memory.jsonl"), []byte(`{"id":"m-1","kind":"invariant","scope":"pkg/**","text":"Always preserve deterministic ordering in pkg","status":"active"}`+"\n"), 0o644)
	for _, f := range []string{"a.go", "b.go", "c.go", "d.go"} {
		_ = os.WriteFile(filepath.Join(dir, "pkg", f), []byte("package pkg\n"), 0o644)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")

	ctx := context.Background()
	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Hooks.JITContext = true

	// 1. Cold cache: PreToolUse MUST NOT warm kb-cache.json (0 git.exe, 0 writes) and stays silent.
	coldDec := HandlePre(ctx, repo, cfg, Event{
		Agent:     "claude",
		SessionID: "cap-sess-cold",
		ToolName:  "Edit",
		ToolInput: map[string]any{"file_path": filepath.Join(dir, "pkg", "a.go")},
	}, nil)
	if coldDec.AdditionalContext != "" {
		t.Fatalf("expected cold-cache PreToolUse noop, got %q", coldDec.AdditionalContext)
	}
	if _, err := os.Stat(filepath.Join(repo.CacheDir(), headJitCacheFile)); !os.IsNotExist(err) {
		t.Fatalf("expected PreToolUse NOT to write kb-cache.json on cold cache")
	}

	// 2. Pre-warmed cache: enforces <=3 JIT injections per session cap!
	WarmHeadJITCache(ctx, repo, "", cfg.Docs.KBDirs)
	injected := 0
	for _, f := range []string{"a.go", "b.go", "c.go", "d.go"} {
		dec := HandlePre(ctx, repo, cfg, Event{
			Agent:     "claude",
			SessionID: "cap-sess-warm",
			ToolName:  "Edit",
			ToolInput: map[string]any{"file_path": filepath.Join(dir, "pkg", f)},
		}, nil)
		if dec.AdditionalContext != "" {
			injected++
			if len(dec.AdditionalContext) > 960 {
				t.Fatalf("JIT injection exceeded 960-char (~250 tok) ceiling: %d chars", len(dec.AdditionalContext))
			}
		}
	}
	if injected != 3 {
		t.Fatalf("expected strictly <=3 JIT injections in one session (4 files), got %d", injected)
	}
}
