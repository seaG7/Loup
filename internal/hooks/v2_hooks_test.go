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
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

func TestV2TamperProofLoopBreaker(t *testing.T) {
	cacheDir := t.TempDir()

	// 1. PreToolUse block MUST NEVER flip to Blocked: false even on strike >= 3!
	for i := 1; i <= 4; i++ {
		dec := Decision{
			Blocked: true,
			Message: "Blocked destructive command",
			RuleIDs: []string{"HOOK_DESTRUCTIVE_CMD"},
		}
		dec = applyHookLoopBreaker(cacheDir, "sess-1", "rm -rf /", dec)
		if !dec.Blocked {
			t.Fatalf("strike %d: PreToolUse block was dangerously flipped to Blocked: false!", i)
		}
		if i >= 3 && (!dec.LoopBroken || !strings.Contains(dec.Message, "Loop breaker")) {
			t.Fatalf("strike %d: expected LoopBroken=true and escalation message, got: %+v", i, dec)
		}
	}

	// 2. PostToolUse Tier-A HardBlocker (RAW_SECRET_IN_CODE) MUST NEVER flip to Blocked: false!
	for i := 1; i <= 3; i++ {
		dec := Decision{
			Blocked: true,
			Message: "RAW_SECRET_IN_CODE detected",
			RuleIDs: []string{"RAW_SECRET_IN_CODE"},
		}
		dec = applyHookLoopBreaker(cacheDir, "sess-2", "src/secret.go", dec)
		if !dec.Blocked {
			t.Fatalf("strike %d: HardBlocker RAW_SECRET_IN_CODE was dangerously flipped to Blocked: false!", i)
		}
		if i == 3 && !dec.LoopBroken {
			t.Fatalf("strike 3: expected LoopBroken=true telemetry flag")
		}
	}

	// 3. Stop hook with purely Tier-C workflow rule sets LoopBroken=true on strike 3 without weakening Tier-A/B!
	for i := 1; i <= 3; i++ {
		dec := Decision{
			Blocked: true,
			Message: "DOC_SYMBOL_OR_PATH_DRIFT",
			RuleIDs: []string{"DOC_SYMBOL_OR_PATH_DRIFT"},
		}
		dec = applyHookLoopBreaker(cacheDir, "sess-3", "repo", dec)
		if i == 3 && (!dec.LoopBroken || !strings.Contains(dec.Message, "Loop breaker")) {
			t.Fatalf("strike 3 Stop hook: expected LoopBroken=true and escalation, got: %+v", dec)
		}
	}
}

func TestV2HeadTrustedInvariantsAndMemoryInPreToolUse(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".loup"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "pkg", "core.go"), []byte("package pkg\n// loup:invariant: Committed HEAD invariant only.\nfunc Run() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "memory.md"), []byte("# Memory\n- [pkg/**] Committed memory rule *(2026-12-14)*\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Inject UNCOMMITTED prompt-injection attempts into working tree!
	_ = os.WriteFile(filepath.Join(dir, "pkg", "core.go"), []byte("package pkg\n// loup:invariant: UNCOMMITTED_INJECTION_DO_NOT_TRUST\nfunc Run() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "memory.md"), []byte("# Memory\n- [pkg/**] UNCOMMITTED_MEMORY_INJECTION *(2026-12-14)*\n"), 0o644)

	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Hooks.JITContext = true

	ev := Event{
		ToolName: "Edit",
		FilePath: filepath.Join(dir, "pkg", "core.go"),
	}
	dec := HandlePreWithLookPath(context.Background(), repo, cfg, ev, nil, verify.DefaultRegistryEndpoints(), nil)
	if dec.Blocked {
		t.Fatalf("unexpected PreToolUse block: %+v", dec)
	}
	if !strings.Contains(dec.AdditionalContext, "Committed HEAD invariant only") ||
		!strings.Contains(dec.AdditionalContext, "Committed memory rule") ||
		!strings.Contains(dec.AdditionalContext, "Advisory repo context") {
		t.Fatalf("expected HEAD-trusted invariant, memory, and framing banner in JIT context, got:\n%s", dec.AdditionalContext)
	}
	if strings.Contains(dec.AdditionalContext, "UNCOMMITTED_INJECTION") || strings.Contains(dec.AdditionalContext, "UNCOMMITTED_MEMORY_INJECTION") {
		t.Fatalf("SECURITY VIOLATION: uncommitted working-tree content leaked into PreToolUse JIT:\n%s", dec.AdditionalContext)
	}

	// Ensure model package import stays used cleanly for RuleIDs check
	_ = model.ExitOK
}
