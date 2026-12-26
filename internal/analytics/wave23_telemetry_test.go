package analytics

import (
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave23_RecallOffendersLocalCISplitAndCmdExclusion(t *testing.T) {
	now := time.Now().UTC()
	events := []model.CommitRunEvent{
		{Timestamp: now, Source: "cmd", CmdClass: "map", DurationMs: 420, TokensInjectedEst: 999},
		{Timestamp: now, Source: "check_noop", CmdClass: "check", DurationMs: 50, Passed: true},
		{Timestamp: now, Source: "check", Stage: "local", Passed: true, CacheHits: 90, CacheMisses: 10},
		{Timestamp: now, Source: "ci", Stage: "pr", Passed: false, FindingsByRule: map[string]int{"TEST_DELETED": 1}, CacheHits: 95, CacheMisses: 5},
		{Timestamp: now, Source: "wrap", CmdClass: "uv run pytest", TokensSavedEst: 5000, DigestRawLines: 400, DigestOutLines: 20, Passed: true},
		{Timestamp: now, Source: "wrap_recall", CmdClass: "wrap_recall", RecallOf: "uv run pytest", TokensInjectedEst: 800, Passed: true},
	}
	sum := BuildGainSummary(events)
	if sum.JITTokensInjected != 0 {
		t.Fatalf("Source=cmd must NEVER pollute JITTokensInjected, got %d", sum.JITTokensInjected)
	}
	agg := AggregateRuns(events, nil, now)
	if agg.TokensInjected != 800 {
		t.Fatalf("AggregateRuns must ignore Source=cmd TokensInjectedEst (expected 800 from wrap_recall only), got %d", agg.TokensInjected)
	}
	if sum.RecallByClass["uv run pytest"] != 800 {
		t.Fatalf("expected RecallByClass[uv run pytest]=800, got %+v", sum.RecallByClass)
	}
	if sum.LocalCheckRuns != 1 || sum.LocalCheckPassed != 1 || sum.CICheckRuns != 1 || sum.CICheckPassed != 0 {
		t.Fatalf("unexpected local/CI check split: local=%d/%d ci=%d/%d", sum.LocalCheckPassed, sum.LocalCheckRuns, sum.CICheckPassed, sum.CICheckRuns)
	}
	if sum.CacheHitPct < 92.0 || sum.CacheHitPct > 93.0 {
		t.Fatalf("expected ~92.5%% cache hit pct, got %.1f%%", sum.CacheHitPct)
	}
	cli := FormatGainSummaryCLI(sum)
	if !strings.Contains(cli, "Recall Offenders:  uv run pytest(~800 tok)") || !strings.Contains(cli, "Check Pass Split:") || !strings.Contains(cli, "Index Cache Hit:") {
		t.Fatalf("expected new telemetry sections in FormatGainSummaryCLI:\n%s", cli)
	}

	// HookTrace 6-column reason must stay compatible with LoadHookTrace
	dir := t.TempDir()
	AppendHookTraceWithReason(dir, "stop", "claude", "noop", "clean", 120000)
	AppendHookTrace(dir, "pre", "claude", "noop", 2000)
	tr := LoadHookTrace(dir, time.Time{})
	if tr.TotalCalls != 2 || tr.StopCalls != 1 || tr.PreCalls != 1 {
		t.Fatalf("expected 5-col + 6-col TSV parity, got %+v", tr)
	}
}
