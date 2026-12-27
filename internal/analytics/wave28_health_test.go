package analytics

import (
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave28HookTraceReasonsWindowAndHealth(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	// Record 6-column hook trace rows (timeouts + slow pre/stop reasons)
	AppendHookTraceWithReason(dir, "pre", "claude", "noop", "cold_cfg", 28000)
	AppendHookTraceWithReason(dir, "pre", "claude", "noop", "clean", 4000)
	AppendHookTraceWithReason(dir, "stop", "claude", "timeout", "timeout:diff", 1200000)
	AppendHookTraceWithReason(dir, "stop", "claude", "noop", "dirty:3", 210000)

	tr := LoadHookTrace(dir, time.Time{})
	if tr.TimeoutReasons["timeout:diff"] != 1 {
		t.Fatalf("expected timeout:diff=1, got %+v", tr.TimeoutReasons)
	}
	if tr.SlowReasons["pre:cold_cfg"] != 1 || tr.SlowReasons["stop:dirty:3"] != 1 {
		t.Fatalf("expected pre:cold_cfg=1 & stop:dirty:3=1, got %+v", tr.SlowReasons)
	}

	rt := LoadHookTraceRolling(dir, 14, 200)
	if rt.TimeoutReasons["timeout:diff"] != 1 || rt.SlowReasons["pre:cold_cfg"] != 1 {
		t.Fatalf("expected rolling trace reasons, got timeout=%+v slow=%+v", rt.TimeoutReasons, rt.SlowReasons)
	}

	// Test stats-window.json save/load & non-destructive filtering
	if err := SaveStatsWindow(dir, now.Add(-1*time.Hour), "test"); err != nil {
		t.Fatal(err)
	}
	sw, ok := LoadStatsWindow(dir)
	if !ok || sw.ResetAt.IsZero() {
		t.Fatalf("expected valid StatsWindow")
	}

	events := []model.CommitRunEvent{
		{
			SchemaVersion:  1,
			Timestamp:      now.Add(-10 * 24 * time.Hour),
			Branch:         "main",
			CommitSHA:      "old1",
			Source:         "wrap",
			CmdClass:       "go test",
			Passed:         true,
			TokensSavedEst: 500,
			DurationMs:     120,
		},
		{
			SchemaVersion:  1,
			Timestamp:      now.Add(-2 * 24 * time.Hour),
			Branch:         "main",
			CommitSHA:      "cur1",
			Source:         "check",
			Passed:         false,
			FindingsByRule: map[string]int{"ASSERTION_WEAKENED": 1},
			DurationMs:     340,
			CacheHits:      98,
			CacheMisses:    2,
			CacheStatsByKind: map[string]model.CacheKindStat{
				"facts": {Hits: 97, Misses: 2},
				"graph": {Hits: 1, Misses: 0},
			},
		},
		{
			SchemaVersion:  1,
			Timestamp:      now.Add(-1 * 24 * time.Hour),
			Branch:         "main",
			CommitSHA:      "cur1",
			Source:         "check",
			Passed:         true,
			DurationMs:     180,
			TokensSavedEst: 1200,
		},
	}

	filtered := FilterEventsSince(events, sw.ResetAt)
	if len(filtered) != 0 {
		t.Fatalf("expected 0 events after window cutoff, got %d", len(filtered))
	}

	gain := BuildGainSummaryWithVerdictTrace(events, tr, &rt, 0, 150)
	if gain.Trend7d == nil || gain.Trend7d.PrevRuns != 1 || gain.Trend7d.CurrRuns != 2 {
		t.Fatalf("expected 7d vs prev-7d trend delta, got %+v", gain.Trend7d)
	}
	if gain.CacheHitByKind["graph"] != 100 {
		t.Fatalf("expected graph cache hit 100%%, got %+v", gain.CacheHitByKind)
	}
	cli := FormatGainSummaryCLI(gain)
	for _, want := range []string{"Timeout Reasons:", "Slow Hook Reasons:", "Check Pass Rate:   local 1/2 (50%)", "facts=", "graph=100%", "7d vs Prev 7d:", "(100%)"} {
		if !strings.Contains(cli, want) {
			t.Errorf("Gain CLI missing %q:\n%s", want, cli)
		}
	}

	runM := AggregateRuns(events, nil, now)
	health := BuildHealthReport(events, tr, &rt, runM, gain, nil, "all time")
	if health.PreBudgetMs != 25 || health.Status != "DEGRADED" {
		t.Fatalf("expected PreBudgetMs=25 and DEGRADED status on stop timeout, got %+v", health)
	}
	hCLI := health.FormatCLI()
	if !strings.Contains(hCLI, "budget <=25ms") || !strings.Contains(hCLI, "CLI Latency:") || !strings.Contains(hCLI, "Timeout Reasons:") {
		t.Fatalf("Health CLI missing expected sections:\n%s", hCLI)
	}
}
