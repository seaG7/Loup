package analytics

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave21_RollingVerdictAndPlatformStopBudget(t *testing.T) {
	if got := DefaultStopP95BudgetMs("windows", false); got != 150 {
		t.Fatalf("expected North Star Stop p95 budget 150ms on windows, got %d", got)
	}
	if got := DefaultStopP95BudgetMs("windows", true); got != 300 {
		t.Fatalf("expected North Star Stop p95 budget 300ms on large windows repo, got %d", got)
	}
	if got := DefaultStopP95BudgetMs("linux", false); got != 150 {
		t.Fatalf("expected linux Stop p95 budget 150ms, got %d", got)
	}

	dir := t.TempDir()
	now := time.Now().UTC()
	oldTs := now.AddDate(0, 0, -25).Unix()
	recentTs := now.Add(-1 * time.Hour).Unix()

	var sb strings.Builder
	// 25 old pre-fix timeouts (>14d ago)
	for range 25 {
		fmt.Fprintf(&sb, "%d\tstop\tclaude\ttimeout\t1600000\n", oldTs)
	}
	// 10 recent fast clean stop calls
	for range 10 {
		fmt.Fprintf(&sb, "%d\tstop\tclaude\tnoop\t95000\n", recentTs)
	}
	if err := os.WriteFile(filepath.Join(dir, HookTraceFileName), []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	allTime := LoadHookTrace(dir, time.Time{})
	rolling := LoadHookTraceRolling(dir, 14, 200)
	if allTime.StopTimeouts != 25 {
		t.Fatalf("expected 25 all-time timeouts, got %d", allTime.StopTimeouts)
	}
	if rolling.StopTimeouts != 0 || rolling.StopCalls != 10 {
		t.Fatalf("expected 0 rolling timeouts across 10 recent stops, got %+v", rolling)
	}

	events := []model.CommitRunEvent{
		{Timestamp: now, Source: "wrap", CmdClass: "git diff", TokensSavedEst: 4000, DigestRawLines: 200, DigestOutLines: 50, Passed: true},
	}
	sum := BuildGainSummaryWithVerdictTrace(events, allTime, &rolling, 0, 150)
	if !strings.HasPrefix(sum.ROIVerdict, "NET POSITIVE") {
		t.Fatalf("expected rolling verdict to recover to NET POSITIVE despite old >14d timeouts, got %q", sum.ROIVerdict)
	}

	// Even when rolling 14d has 0 hook calls (all timeouts >14d old), passing non-nil empty rolling trace MUST NOT fall back to DEGRADED!
	emptyRolling := HookTraceSummary{}
	recoveredEmpty := BuildGainSummaryWithVerdictTrace(events, allTime, &emptyRolling, 0, 150)
	if !strings.HasPrefix(recoveredEmpty.ROIVerdict, "NET POSITIVE") {
		t.Fatalf("expected empty rolling trace (all timeouts >14d old) to recover to NET POSITIVE, got %q", recoveredEmpty.ROIVerdict)
	}

	// Compound verdict must surface BOTH Stop timeout and wrap inflation without masking!
	badTrace := HookTraceSummary{TotalCalls: 20, StopCalls: 20, StopTimeouts: 2, StopP95Ms: 90}
	badEvents := []model.CommitRunEvent{
		{Timestamp: now, Source: "wrap", CmdClass: "gh run view", TokensInjectedEst: 15, DigestRawLines: 10, DigestOutLines: 15, Passed: true},
	}
	badSum := BuildGainSummaryWithVerdictTrace(badEvents, badTrace, nil, 7, 150)
	if !strings.Contains(badSum.ROIVerdict, "Stop timeout rate") || !strings.Contains(badSum.ROIVerdict, "wrap inflation") {
		t.Fatalf("expected compound verdict surfacing both timeout and wrap inflation, got %q", badSum.ROIVerdict)
	}
}
