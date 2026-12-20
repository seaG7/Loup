package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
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

	// 4. Fast read-symmap.json + ctx seen marker
	cacheDir := t.TempDir()
	WriteReadSymMapIndex(cacheDir, []*astcore.FileFacts{{
		Path:      "pkg/big.go",
		LineCount: 520,
		Symbols: []astcore.SymbolDecl{
			{Kind: "func", Name: "Alpha", StartLine: 10, EndLine: 40},
			{Kind: "func", Name: "Beta", StartLine: 45, EndLine: 90},
			{Kind: "func", Name: "Gamma", StartLine: 95, EndLine: 150},
			{Kind: "func", Name: "Delta", StartLine: 160, EndLine: 220},
		},
	}})
	fakeRepo := &gitrepo.Repo{TopLevel: cacheDir, GitDir: cacheDir, CommonDir: cacheDir}
	// Fake repo CacheDir() = filepath.Join(GitDir, "loup"), so write index there too.
	WriteReadSymMapIndex(fakeRepo.CacheDir(), []*astcore.FileFacts{{
		Path:      "pkg/big.go",
		LineCount: 520,
		Symbols: []astcore.SymbolDecl{
			{Kind: "func", Name: "Alpha", StartLine: 10, EndLine: 40},
			{Kind: "func", Name: "Beta", StartLine: 45, EndLine: 90},
			{Kind: "func", Name: "Gamma", StartLine: 95, EndLine: 150},
			{Kind: "func", Name: "Delta", StartLine: 160, EndLine: 220},
		},
	}})
	symOut := buildLargeFileReadSymbolMap(fakeRepo, Event{SessionID: "s1", ToolName: "Read"}, "pkg/big.go")
	if !strings.Contains(symOut, "func Alpha (L10-L40)") {
		t.Fatalf("expected read-symmap output for large file, got %q", symOut)
	}
	// Second read in same session must be 0-token silent.
	if again := buildLargeFileReadSymbolMap(fakeRepo, Event{SessionID: "s1", ToolName: "Read"}, "pkg/big.go"); again != "" {
		t.Fatalf("expected repeat Read in same session to stay silent, got %q", again)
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
