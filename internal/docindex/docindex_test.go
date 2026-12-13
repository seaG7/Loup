package docindex

import (
	"math"
	"slices"
	"testing"
)

func TestParseMarkdownNegativeAssertionGuardAndUnitNormalizer(t *testing.T) {
	md := []byte(`# Architecture

## Verification Engine
See ` + "`internal/verify/engine.go`" + ` and ` + "`RunVerifier`" + ` with flag ` + "`--ci`" + `.
Note: ` + "`LegacyOldEngine`" + ` was removed and replaced by ` + "`RunVerifier`" + `.
`)
	secs := ParseMarkdown("docs/ARCH.md", md)
	if len(secs) != 2 {
		t.Fatalf("got %d sections, want 2", len(secs))
	}
	v := secs[1]
	if !slices.Contains(v.ReferencedPath, "internal/verify/engine.go") {
		t.Errorf("missing referenced path: %v", v.ReferencedPath)
	}
	if !slices.Contains(v.ReferencedSyms, "RunVerifier") {
		t.Errorf("missing RunVerifier: %v", v.ReferencedSyms)
	}
	if slices.Contains(v.ReferencedSyms, "LegacyOldEngine") {
		t.Errorf("Negative-Assertion Guard failed: LegacyOldEngine should be skipped")
	}

	// Unit normalizer: 30s == 30000ms, 25 bps == 0.25%
	v1, u1, ok1 := NormalizeConfigValue("30s")
	v2, u2, ok2 := NormalizeConfigValue("30000ms")
	if !ok1 || !ok2 || u1 != u2 || math.Abs(v1-v2) > 1e-6 {
		t.Errorf("expected 30s == 30000ms, got (%v %s) vs (%v %s)", v1, u1, v2, u2)
	}
	r1, ru1, _ := NormalizeConfigValue("25 bps")
	r2, ru2, _ := NormalizeConfigValue("0.25%")
	if ru1 != ru2 || math.Abs(r1-r2) > 1e-9 {
		t.Errorf("expected 25 bps == 0.25%%, got (%v %s) vs (%v %s)", r1, ru1, r2, ru2)
	}
}
