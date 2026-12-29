package analytics

import (
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave32_PreCICatchesDedupAndHealthBreakdownAndCeilMs(t *testing.T) {
	now := time.Now().UTC()
	// Duplicate failed checks at same SHA + same findings MUST count once across ALL views!
	ev1 := model.CommitRunEvent{
		Timestamp:      now.Add(-2 * time.Minute),
		Branch:         "feat/x",
		CommitSHA:      "abc123",
		Source:         "check",
		Agent:          "claude",
		Passed:         false,
		LinesChanged:   12,
		DurationMs:     45,
		PhaseMs:        map[string]int{"index": 12, "verify": 28},
		FindingsByRule: map[string]int{"TEST_SKIP_ADDED": 1},
	}
	ev2Dup := ev1
	ev2Dup.Timestamp = now.Add(-1 * time.Minute)
	evHook := model.CommitRunEvent{
		Timestamp:   now,
		Branch:      "feat/x",
		CommitSHA:   "abc123",
		Source:      "hook",
		Agent:       "antigravity",
		HookBlocked: 2,
	}
	events := []model.CommitRunEvent{ev1, ev2Dup, evHook}

	runM := AggregateRuns(events, nil, now)
	gain := BuildGainSummary(events)
	if runM.PreCICatches != 3 || gain.PreCICatches != 3 {
		t.Fatalf("expected deduplicated PreCICatches=3 across AggregateRuns (%d) and GainSummary (%d)", runM.PreCICatches, gain.PreCICatches)
	}

	// ceilUsToMs never rounds sub-millisecond non-zero latency down to 0ms!
	if got := ceilUsToMs(900); got != 1 {
		t.Fatalf("expected ceilUsToMs(900)=1, got %d", got)
	}
	if got := ceilUsToMs(1999); got != 2 {
		t.Fatalf("expected ceilUsToMs(1999)=2, got %d", got)
	}

	// HealthReport surfaces PhaseMs, AgentCounts, and 30d advisory fix%/ovr% (P1-D1)!
	runM.RuleHealth = append(runM.RuleHealth, RuleHealth{
		RuleID:                "NOISY_ADV",
		FiredCount:            100,
		FixedInNextCommit:     80, // lifetime 80%, but 30d advisory is 0/10!
		AdvisoryFired30d:      10,
		AdvisoryFixed30d:      0,
		AdvisoryOverridden30d: 8,
		AutoDemote:            true,
	})
	hr := BuildHealthReport(events, HookTraceSummary{}, nil, runM, gain, nil, "14d")
	cli := hr.FormatCLI()
	if !strings.Contains(cli, "Phase Breakdown:") || !strings.Contains(cli, "verify") {
		t.Fatalf("expected Phase Breakdown in stats --health CLI, got:\n%s", cli)
	}
	if !strings.Contains(cli, "Agents Seen:") || !strings.Contains(cli, "claude") {
		t.Fatalf("expected Agents Seen in stats --health CLI, got:\n%s", cli)
	}
	if !strings.Contains(cli, "fix=0(0%) ovr=8(80%)") {
		t.Fatalf("expected 30d advisory percentages (0%% fix, 80%% ovr), not lifetime percentages:\n%s", cli)
	}

	// No banned vanity "Repo Health: X/10" headline in dashboard CLI or Markdown!
	rep := &FullReport{
		Runs: runM,
		Hotspots: &HotspotReport{
			RepoCodeHealth: 8.5,
			RepoHealthTier: "green",
			TopHotspots:    []FileHotspot{{Path: "app/core.go", CodeHealth: 6.2, Churn90d: 14, HotspotScore: 12.4}},
		},
	}
	if strings.Contains(rep.FormatCLI(), "Repo Health:") || strings.Contains(rep.RenderMarkdown(), "Repo Health:") {
		t.Fatalf("banned vanity 'Repo Health: X/10' headline must not appear in dashboard output")
	}
}
