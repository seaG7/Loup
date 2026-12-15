package digest

import (
	"testing"
)

func TestSpec13D_WrapThrashThreeStrikeLoopBreaker(t *testing.T) {
	cacheDir := t.TempDir()
	// 1st and 2nd identical failures -> NOT loop-broken yet
	if broken, cnt := RecordWrapOutcome(cacheDir, "feat/pay", "go-test", "pay_test.go:TestCharge failed in 12ms (0x1a2b3c)", false); broken || cnt != 1 {
		t.Fatalf("strike 1: expected (false, 1), got (%t, %d)", broken, cnt)
	}
	if broken, cnt := RecordWrapOutcome(cacheDir, "feat/pay", "go-test", "pay_test.go:TestCharge failed in 98ms (0x9f8e7d)", false); broken || cnt != 2 {
		t.Fatalf("strike 2 (normalized timing/addr): expected (false, 2), got (%t, %d)", broken, cnt)
	}
	// 3rd identical failure -> LOOP BREAKER FIRES!
	if broken, cnt := RecordWrapOutcome(cacheDir, "feat/pay", "go-test", "pay_test.go:TestCharge failed in 5ms (0xdeadbeef)", false); !broken || cnt != 3 {
		t.Fatalf("strike 3: expected (true, 3), got (%t, %d)", broken, cnt)
	}
	if last := ReadLastWrapThrash(cacheDir, "feat/pay"); last == "" {
		t.Fatalf("expected ReadLastWrapThrash to return active failure signature")
	}

	// Different failure resets streak to 1
	if broken, cnt := RecordWrapOutcome(cacheDir, "feat/pay", "go-test", "other_test.go:TestOther failed", false); broken || cnt != 1 {
		t.Fatalf("new failure should reset to (false, 1), got (%t, %d)", broken, cnt)
	}

	// PASS clears state completely
	if broken, cnt := RecordWrapOutcome(cacheDir, "feat/pay", "go-test", "", true); broken || cnt != 0 {
		t.Fatalf("pass should reset to (false, 0), got (%t, %d)", broken, cnt)
	}
	if last := ReadLastWrapThrash(cacheDir, "feat/pay"); last != "" {
		t.Fatalf("expected ReadLastWrapThrash empty after PASS, got %q", last)
	}
}
