package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/digest"
)

func TestWave1D_ZeroInflationShortLogsAndHighCompressionNoisyLogs(t *testing.T) {
	// 1. Short failing logs (<= 30 lines): MUST NEVER inflate!
	for _, n := range []int{1, 5, 15, 30} {
		var sb strings.Builder
		sb.WriteString("--- FAIL: TestShort (0.01s)\n")
		for i := 1; i < n; i++ {
			fmt.Fprintf(&sb, "    calc_test.go:%d: expected 42, got %d\n", 10+i, i)
		}
		raw := []byte(sb.String())
		cleanRaw, cleanLines := cleanRawWrapOutput(raw)
		if cleanLines != n {
			t.Fatalf("n=%d: expected cleanLines=%d, got %d", n, n, cleanLines)
		}
		brief := digest.ParseRawLog(raw)
		inflatedBrief := brief.FormatTextWithBudget(3000) + "\n[full log saved locally: `loup wrap recall abc`]\n"
		out, fellBack := applyZeroInflationFailure(cleanRaw, cleanLines, inflatedBrief, false)
		if !fellBack {
			t.Fatalf("n=%d: expected short-log zero-inflation fallback", n)
		}
		if len(out) > len(cleanRaw) {
			t.Fatalf("n=%d: zero-inflation violated: out=%d bytes > raw=%d bytes", n, len(out), len(cleanRaw))
		}
	}

	// 2. Unstructured medium failing log (>30 lines) where brief exceeds raw bytes -> falls back cleanly!
	var med strings.Builder
	for i := range 35 {
		fmt.Fprintf(&med, "e%d\n", i)
	}
	cleanMed, medLines := cleanRawWrapOutput([]byte(med.String()))
	hugeRendered := strings.Repeat("LOUP REPAIR BRIEF FRAMING\n", 40)
	outMed, fellBack := applyZeroInflationFailure(cleanMed, medLines, hugeRendered, false)
	if !fellBack || len(outMed) > len(cleanMed) {
		t.Fatalf("expected safety-net fallback when rendered >= cleanRaw: fellBack=%v out=%d raw=%d", fellBack, len(outMed), len(cleanMed))
	}

	// 3. Noisy failing log (>= 100 lines, realistic `go test` format): MUST achieve >= 60% byte compression!
	var noisy strings.Builder
	for i := range 140 {
		fmt.Fprintf(&noisy, "--- FAIL: TestBatchCase_%03d (0.00s)\n", i)
		fmt.Fprintf(&noisy, "    batch_test.go:42: connection refused to 127.0.0.1:5432 (attempt %d)\n", i)
	}
	noisy.WriteString("FAIL\texample.com/pkg/batch\t0.123s\n")
	rawNoisy := []byte(noisy.String())
	cleanNoisy, noisyLines := cleanRawWrapOutput(rawNoisy)
	if noisyLines < 100 {
		t.Fatalf("expected >=100 raw lines, got %d", noisyLines)
	}
	briefNoisy := digest.ParseRawLog(rawNoisy)
	renderedNoisy := briefNoisy.FormatTextWithBudget(2000)
	finalNoisy, fellBackNoisy := applyZeroInflationFailure(cleanNoisy, noisyLines, renderedNoisy, false)
	if fellBackNoisy {
		t.Fatalf("expected noisy log to compress cleanly without fallback")
	}
	compressionPct := 100.0 * (1.0 - float64(len(finalNoisy))/float64(len(cleanNoisy)))
	if compressionPct < 60.0 {
		t.Fatalf("expected >=60%% byte compression on noisy log, got %.1f%% (raw=%d out=%d)", compressionPct, len(cleanNoisy), len(finalNoisy))
	}

	// 4. Exit-0 short output zero-inflation (1-line, 6-line, and 0-byte silent commands)!
	shortPass := "ok  \texample.com/pkg\t0.012s\n"
	passLine := "loup wrap: PASS (go test ./pkg | 1 lines suppressed | 12ms)\n"
	outPass, passFallback := applyZeroInflationPass(shortPass, 1, passLine, false)
	if !passFallback || outPass != shortPass {
		t.Fatalf("expected 1-line exit-0 pass not to inflate: fallback=%v out=%q", passFallback, outPass)
	}
	sixLinePass := "a\nb\nc\nd\ne\nf\n"
	outSix, sixFallback := applyZeroInflationPass(sixLinePass, 6, passLine, false)
	if !sixFallback || outSix != sixLinePass {
		t.Fatalf("expected 6-line short exit-0 pass not to inflate: fallback=%v out=%q", sixFallback, outSix)
	}
	outSilent, silentFallback := applyZeroInflationPass("", 0, passLine, false)
	if !silentFallback || outSilent != "PASS\n" {
		t.Fatalf("expected silent exit-0 pass to emit minimal PASS\\n, got fallback=%v out=%q", silentFallback, outSilent)
	}

	// 5. Clustering precision: distinct assertion values MUST NOT over-cluster (1D P1-6)!
	distinctAssert := []byte("--- FAIL: TestRetryA (0.00s)\n    a_test.go:10: expected retries=3, got retries=0\n\n--- FAIL: TestRetryB (0.00s)\n    a_test.go:10: expected retries=3, got retries=5\n\n--- FAIL: TestShardA (0.00s)\n    a_test.go:20: got shard0, want shard1\n\n--- FAIL: TestShardB (0.00s)\n    a_test.go:20: got shard1, want shard0\n")
	distBrief := digest.ParseRawLog(distinctAssert)
	if len(distBrief.Failures) != 4 {
		t.Fatalf("expected 4 distinct assertion failures without over-clustering, got %d: %+v", len(distBrief.Failures), distBrief.Failures)
	}
}
