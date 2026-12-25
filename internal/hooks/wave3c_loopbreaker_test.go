package hooks

import (
	"strings"
	"testing"
)

func TestWave3C_ThreeStrikeEscalationPreservesExit2AndResetsOnContentChange(t *testing.T) {
	cacheDir := t.TempDir()
	baseDec := Decision{
		Blocked: true,
		Message: "loup hook stop [BLOCK]: RAW_SECRET_IN_CODE in app/cfg.go:10",
		RuleIDs: []string{"RAW_SECRET_IN_CODE"},
	}

	// Strike 1 & 2 on identical offending content hash -> blocked, no escalation yet
	d1 := applyHookLoopBreakerWithHash(cacheDir, "sess-3c", "stop:app/cfg.go", "hash-v1", baseDec)
	if !d1.Blocked || d1.LoopBroken || d1.LoopCount != 1 {
		t.Fatalf("strike 1 unexpected: %+v", d1)
	}
	d2 := applyHookLoopBreakerWithHash(cacheDir, "sess-3c", "stop:app/cfg.go", "hash-v1", baseDec)
	if !d2.Blocked || d2.LoopBroken || d2.LoopCount != 2 {
		t.Fatalf("strike 2 unexpected: %+v", d2)
	}

	// Editing the offending line changes contentHash -> resets strike count back to 1 (no premature escalation!)
	dEdit := applyHookLoopBreakerWithHash(cacheDir, "sess-3c", "stop:app/cfg.go", "hash-v2", baseDec)
	if !dEdit.Blocked || dEdit.LoopBroken || dEdit.LoopCount != 1 {
		t.Fatalf("expected strike reset to 1 after genuine content edit, got: %+v", dEdit)
	}

	// 2 more identical retries on hash-v2 -> strike 3 triggers [ESCALATE TO USER] while STRICTLY preserving Blocked=true (exit 2)!
	_ = applyHookLoopBreakerWithHash(cacheDir, "sess-3c", "stop:app/cfg.go", "hash-v2", baseDec)
	d3 := applyHookLoopBreakerWithHash(cacheDir, "sess-3c", "stop:app/cfg.go", "hash-v2", baseDec)
	if !d3.Blocked {
		t.Fatalf("SECURITY INVARIANT VIOLATED: 3-strike escalation flipped Blocked=true to false!")
	}
	if !d3.LoopBroken || d3.LoopCount != 3 || !strings.Contains(d3.Message, "[ESCALATE TO USER]") {
		t.Fatalf("expected [ESCALATE TO USER] and LoopBroken=true on strike 3, got: %+v", d3)
	}
}
