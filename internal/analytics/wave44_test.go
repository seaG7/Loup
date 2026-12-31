package analytics

import (
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave44_A6_TelemetryTruth(t *testing.T) {
	now := time.Now().UTC()

	// 1. MemoryStaleCount must clear back to 0 when a subsequent check event has 0 stale anchors.
	events := []model.CommitRunEvent{
		{Timestamp: now.Add(-2 * time.Minute), Branch: "main", CommitSHA: "aaa", Source: "check", Passed: true, MemoryStaleCount: 3},
		{Timestamp: now.Add(-1 * time.Minute), Branch: "main", CommitSHA: "bbb", Source: "check", Passed: true, MemoryStaleCount: 0},
	}
	agg := AggregateRuns(events, nil, now)
	if agg.MemoryStaleCount != 0 {
		t.Fatalf("expected sticky MemoryStaleCount to clear back to 0, got %d", agg.MemoryStaleCount)
	}

	// 2. SpawnProbe Save/Load round-trip.
	dir := t.TempDir()
	if got := LoadSpawnProbe(dir); got != nil {
		t.Fatalf("expected nil SpawnProbe before save, got %+v", got)
	}
	if err := SaveSpawnProbe(dir, SpawnProbe{OS: "windows", Binary: "loup.exe", SpawnMs: 145, CheckedAt: now}); err != nil {
		t.Fatalf("SaveSpawnProbe: %v", err)
	}
	sp := LoadSpawnProbe(dir)
	if sp == nil || sp.SpawnMs != 145 || sp.Binary != "loup.exe" {
		t.Fatalf("unexpected SpawnProbe round-trip: %+v", sp)
	}

	// 3. HealthReport Antigravity disclosure + OSSpawnMs + LowSampleNote rendering.
	trace := HookTraceSummary{
		TotalCalls: 10,
		ByAgent:    map[string]int{"antigravity": 10},
	}
	gain := BuildGainSummaryWithAgg(events, trace, nil, agg, 0, 150)
	gain.LowSampleNote = "low sample (n=12 since 2026-12-30 — pass --all-time for full history)"
	health := BuildHealthReport(events, trace, nil, agg, gain, nil, "since 2026-12-30")
	health.OSSpawnMs = sp.SpawnMs
	health.LowSampleNote = gain.LowSampleNote
	if len(health.AgentNotes) == 0 {
		t.Fatalf("expected Antigravity PreToolUse disclosure in AgentNotes")
	}
	outHealth := health.FormatCLI()
	for _, want := range []string{"low sample", "OS Spawn Latency:  145ms", "antigravity ignores PreToolUse additionalContext"} {
		if !strings.Contains(outHealth, want) {
			t.Errorf("expected HealthReport CLI to contain %q, got:\n%s", want, outHealth)
		}
	}
	outGain := FormatGainSummaryCLI(gain)
	if !strings.Contains(outGain, "low sample") {
		t.Errorf("expected GainSummary CLI to contain low sample note, got:\n%s", outGain)
	}
}
