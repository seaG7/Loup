package digest

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSpec14B_ThrashIsolatedByCmdClassAndGluedDigits(t *testing.T) {
	cacheDir := t.TempDir()

	// Glued temp-dir digits normalize identically & UTF-8 rune cap never slices mid-rune!
	s1 := NormalizeFailureSignature("FAIL /tmp/TestFoo384910293/db.sqlite: mismatch " + strings.Repeat("я", 180))
	s2 := NormalizeFailureSignature("FAIL /tmp/TestFoo991122334/db.sqlite: mismatch " + strings.Repeat("я", 180))
	if s1 != s2 {
		t.Fatalf("expected identical normalized signatures across temp-dir digits:\n%q\n%q", s1, s2)
	}
	if !utf8.ValidString(s1) {
		t.Fatalf("NormalizeFailureSignature produced invalid UTF-8: %q", s1)
	}

	// Interleaving `lint` PASS between `test` failures MUST NOT reset `test` strike counter!
	if broken, c := RecordWrapOutcome(cacheDir, "feat/x", "test", "TestAuth: 401", false); broken || c != 1 {
		t.Fatalf("strike 1: got broken=%v c=%d", broken, c)
	}
	if broken, c := RecordWrapOutcome(cacheDir, "feat/x", "lint", "", true); broken || c != 0 {
		t.Fatalf("lint pass: got broken=%v c=%d", broken, c)
	}
	if broken, c := RecordWrapOutcome(cacheDir, "feat/x", "test", "TestAuth: 401", false); broken || c != 2 {
		t.Fatalf("strike 2 after lint pass: got broken=%v c=%d", broken, c)
	}
	if broken, c := RecordWrapOutcome(cacheDir, "feat/x", "test", "TestAuth: 401", false); !broken || c != 3 {
		t.Fatalf("strike 3 expected loopBroken=true c=3, got broken=%v c=%d", broken, c)
	}
	if last := ReadLastWrapThrash(cacheDir, "feat/x"); !strings.Contains(last, "TestAuth: 401") {
		t.Fatalf("ReadLastWrapThrash across classes = %q", last)
	}
}
