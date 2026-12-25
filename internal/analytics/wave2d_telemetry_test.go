package analytics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave2D_ThreePillarGainWrapRecallAndHonestROIVerdict(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	events := []model.CommitRunEvent{
		{Timestamp: now, Source: "wrap", CmdClass: "go test", DigestRawLines: 300, DigestOutLines: 2, TokensSavedEst: 2000, Passed: true},
		{Timestamp: now, Source: "wrap_recall", CmdClass: "wrap_recall", DigestOutLines: 40, TokensInjectedEst: 300, Passed: true},
		{Timestamp: now, Source: "hook", CmdClass: "hook:pre", TokensInjectedEst: 120, Passed: true},
		// Exit-2 block message MUST NOT be counted as JIT overhead!
		{Timestamp: now, Source: "hook", CmdClass: "hook:stop", HookBlocked: 1, TokensInjectedEst: 450, Passed: false},
	}

	sum := BuildGainSummary(events)
	if sum.TokensSaved != 2000 || sum.TokensRecalled != 300 || sum.NetCompressionTokens != 1700 {
		t.Fatalf("unexpected Pillar 1 compression balance: %+v", sum)
	}
	if sum.JITTokensInjected != 120 || sum.JITMultiTurnCostEst != 1200 {
		t.Fatalf("unexpected Pillar 2 JIT cost: %+v", sum)
	}
	if sum.PreCICatches != 1 || sum.BlockTokensExcluded != 450 {
		t.Fatalf("unexpected Pillar 3 guardrail value: %+v", sum)
	}
	if sum.NetTokenDelta != 1580 {
		t.Fatalf("expected NetTokenDelta=1580 (1700-120), got %d", sum.NetTokenDelta)
	}
	if sum.ROIVerdict != "NET POSITIVE" {
		t.Fatalf("expected NET POSITIVE, got %q", sum.ROIVerdict)
	}

	cli := FormatGainSummaryCLI(sum)
	if !strings.Contains(cli, "[1. Compression]") || !strings.Contains(cli, "[2. JIT Cost]") || !strings.Contains(cli, "[3. Guardrails]") {
		t.Fatalf("expected 3-pillar CLI output, got:\n%s", cli)
	}

	// Stop timeout rate >= 1% -> DEGRADED
	degradedTimeout := BuildGainSummaryWithTrace(events, HookTraceSummary{
		TotalCalls:   50,
		StopCalls:    50,
		StopTimeouts: 1, // 2% >= 1%
		StopP95Ms:    80,
	}, 7)
	if !strings.HasPrefix(degradedTimeout.ROIVerdict, "DEGRADED") {
		t.Fatalf("expected DEGRADED on >=1%% Stop timeouts, got %q", degradedTimeout.ROIVerdict)
	}

	// Stop p95 > 150ms -> DEGRADED
	degradedSlow := BuildGainSummaryWithTrace(events, HookTraceSummary{
		TotalCalls: 20,
		StopCalls:  20,
		StopP95Ms:  220,
	}, 7)
	if !strings.HasPrefix(degradedSlow.ROIVerdict, "DEGRADED") {
		t.Fatalf("expected DEGRADED on Stop p95 > 150ms, got %q", degradedSlow.ROIVerdict)
	}

	// Wrap inflation -> INFLATION WARNING
	inflated := BuildGainSummary([]model.CommitRunEvent{
		{Timestamp: now, Source: "wrap", CmdClass: "go test", DigestRawLines: 20, DigestOutLines: 25, TokensSavedEst: 0, TokensInjectedEst: 30, Passed: true},
		{Timestamp: now, Source: "wrap", CmdClass: "go test", DigestRawLines: 500, DigestOutLines: 1, TokensSavedEst: 3000, Passed: true},
	})
	if inflated.WrapInflations != 1 || !strings.HasPrefix(inflated.ROIVerdict, "INFLATION WARNING") {
		t.Fatalf("expected WrapInflations=1 and INFLATION WARNING, got inflations=%d verdict=%q", inflated.WrapInflations, inflated.ROIVerdict)
	}

	// Legacy event without TokensSavedEst must NEVER synthesize *12 savings!
	legacy := BuildGainSummary([]model.CommitRunEvent{
		{Timestamp: now, Source: "", DigestRawLines: 500, DigestOutLines: 10, TokensSavedEst: 0, Passed: true},
	})
	if legacy.TokensSaved != 0 {
		t.Fatalf("expected 0 phantom *12 savings on legacy event, got %d", legacy.TokensSaved)
	}
}

func TestWave2D_AdvisoryFixedInNextCommitDedupAndAutoDemote(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var events []model.CommitRunEvent

	// 1. Noisy advisory fires 20 times across 20 distinct commits with 0 fixes -> AUTO_DEMOTE!
	//    Also emit duplicate identical runs on the same (SHA, LinesChanged) -> MUST be deduplicated!
	for i := 0; i < 20; i++ {
		ts := now.Add(-time.Duration(25-i) * 24 * time.Hour)
		sha := "sha-" + string(rune('a'+i))
		ev := model.CommitRunEvent{
			Timestamp:        ts,
			Branch:           "main",
			CommitSHA:        sha,
			Source:           "check",
			Passed:           true,
			LinesChanged:     42,
			AdvisoriesByRule: map[string]int{"NOISY_ADV": 1},
		}
		events = append(events, ev)
		// Exact duplicate check run on same SHA & LinesChanged -> MUST NOT double-count!
		evDup := ev
		evDup.Timestamp = ts.Add(time.Minute)
		events = append(events, evDup)
	}

	// 2. Useful advisory fires in working tree and is fixed on same SHA -> FixedInNextCommit == 1, NOT demoted!
	//    Whereas an ignored local check advisory committed and followed by a clean check on a NEW SHA must NOT earn fake fix credit!
	events = append(events,
		model.CommitRunEvent{
			Timestamp:        now.Add(-4 * time.Hour),
			Branch:           "feat",
			CommitSHA:        "f1",
			Source:           "check",
			Passed:           true,
			LinesChanged:     10,
			AdvisoriesByRule: map[string]int{"USEFUL_ADV": 1},
		},
		model.CommitRunEvent{
			Timestamp:    now.Add(-3 * time.Hour),
			Branch:       "feat",
			CommitSHA:    "f1",
			Source:       "check",
			Passed:       true,
			LinesChanged: 12,
		},
		model.CommitRunEvent{
			Timestamp:        now.Add(-2 * time.Hour),
			Branch:           "ignored",
			CommitSHA:        "i1",
			Source:           "check",
			Passed:           true,
			LinesChanged:     10,
			AdvisoriesByRule: map[string]int{"IGNORED_LOCAL_ADV": 1},
		},
		model.CommitRunEvent{
			Timestamp:    now.Add(-1 * time.Hour),
			Branch:       "ignored",
			CommitSHA:    "i2",
			Source:       "check",
			Passed:       true,
			LinesChanged: 5,
		},
	)

	// 3. Blocker rule fires 22 times with 0 fixes -> NEVER AutoDemote!
	for i := 0; i < 22; i++ {
		events = append(events, model.CommitRunEvent{
			Timestamp:      now.Add(-time.Duration(22-i) * time.Hour),
			Branch:         "blk",
			CommitSHA:      "blk-" + string(rune('a'+i)),
			Source:         "check",
			Passed:         false,
			LinesChanged:   10 + i,
			FindingsByRule: map[string]int{"TEST_DELETED": 1},
		})
	}

	m := AggregateRuns(events, nil, now)
	byID := make(map[string]RuleHealth)
	for _, rh := range m.RuleHealth {
		byID[rh.RuleID] = rh
	}

	noisy := byID["NOISY_ADV"]
	if noisy.FiredCount != 20 {
		t.Fatalf("expected NOISY_ADV FiredCount=20 after dedup (not 40), got %+v", noisy)
	}
	if !noisy.AutoDemote || noisy.Status != "AUTO_DEMOTE" {
		t.Fatalf("expected NOISY_ADV AutoDemote=true & Status=AUTO_DEMOTE, got %+v", noisy)
	}

	useful := byID["USEFUL_ADV"]
	if useful.FixedInNextCommit != 1 || useful.AdvisoryFixed30d != 1 || useful.AutoDemote {
		t.Fatalf("expected USEFUL_ADV FixedInNextCommit=1 & AutoDemote=false, got %+v", useful)
	}

	ignored := byID["IGNORED_LOCAL_ADV"]
	if ignored.FixedInNextCommit != 0 || ignored.AdvisoryFixed30d != 0 {
		t.Fatalf("ignored local check advisory across SHA change must NOT get fake fix credit, got %+v", ignored)
	}

	blk := byID["TEST_DELETED"]
	if blk.AutoDemote {
		t.Fatalf("blocker rule TEST_DELETED must NEVER be AutoDemote, got %+v", blk)
	}

	// Verify SyncDemotedAdvisories persists ONLY NOISY_ADV to advisory-demoted.json
	dir := t.TempDir()
	demoted, err := SyncDemotedAdvisories(dir, m.RuleHealth, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(demoted) != 1 || demoted[0] != "NOISY_ADV" {
		t.Fatalf("expected [NOISY_ADV], got %v", demoted)
	}
	raw, err := os.ReadFile(filepath.Join(dir, model.DemotedAdvisoriesFileName))
	if err != nil || !strings.Contains(string(raw), "NOISY_ADV") || strings.Contains(string(raw), "TEST_DELETED") {
		t.Fatalf("unexpected advisory-demoted.json contents (err=%v):\n%s", err, string(raw))
	}
}
