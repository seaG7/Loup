package analytics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave39SurvivalInteriorHunkSplitAndBotEmailFilter(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	// Commit 1 adds 10 lines (1..10).
	// Commit 2 (day 2) replaces line 5 with 6 new lines (interior hunk delStart=5, oldCnt=1, newCnt=6).
	// Commit 3 (day 3) deletes 3 of those Commit-2 middle lines (lines 6..8).
	// Commit 1's surviving lines are ONLY 1..4 and 11..15 — Commit 3 MUST NOT double-count Commit 1's lines!
	commits := []hunkCommit{
		{
			sha: "c1", author: "Alice", email: "alice@example.com", ts: t0,
			files: map[string][]lineChange{"pkg/core.go": {{oldStart: 0, oldCnt: 0, newStart: 1, newCnt: 10}}},
		},
		{
			sha: "c2", author: "Alice", email: "alice@example.com", ts: t0.Add(24 * time.Hour),
			files: map[string][]lineChange{"pkg/core.go": {{oldStart: 5, oldCnt: 1, newStart: 5, newCnt: 6}}},
		},
		{
			sha: "c3", author: "Alice", email: "alice@example.com", ts: t0.Add(48 * time.Hour),
			files: map[string][]lineChange{"pkg/core.go": {{oldStart: 6, oldCnt: 3, newStart: 6, newCnt: 0}}},
		},
		{
			sha: "c4", author: "CI User", email: "snyk-bot@users.noreply.github.com", ts: t0.Add(72 * time.Hour),
			files: map[string][]lineChange{"pkg/core.go": {{oldStart: 1, oldCnt: 10, newStart: 1, newCnt: 0}}},
		},
	}
	rep := EvaluateSurvivalFromCommits(commits, 1, 30)
	if rep.BotCommitsSkipped != 1 {
		t.Fatalf("expected snyk-bot email commit skipped, got BotCommitsSkipped=%d", rep.BotCommitsSkipped)
	}
	// Total added = 10 + 6 = 16; rewritten = 1 (line 5 of c1) + 3 (lines 6..8 of c2) = 4 (NOT 7!).
	if len(rep.Modules) != 1 || rep.Modules[0].AddedLines != 16 || rep.Modules[0].RewrittenIn14d != 4 {
		t.Fatalf("interior hunk split miscounted rework: got %+v (want added=16, rewritten=4)", rep.Modules)
	}
}

func TestWave39CacheZeroPercentDisplayAndAdaptSignals(t *testing.T) {
	ev := []model.CommitRunEvent{
		{
			SchemaVersion: 1,
			Timestamp:     time.Now().UTC(),
			Source:        "check",
			Passed:        true,
			CacheHits:     0,
			CacheMisses:   10,
			CacheStatsByKind: map[string]model.CacheKindStat{
				"facts": {Hits: 0, Misses: 10},
			},
		},
	}
	trace := HookTraceSummary{
		PreCalls:    10,
		PreP95Ms:    40,
		StopCalls:   10,
		StopP95Ms:   400,
		SlowReasons: map[string]int{"diff": 6},
		ByPhase:     []HookPhaseStats{{Phase: "pre", Calls: 10, LoopBreak: 2}},
	}
	gain := BuildGainSummaryWithAgg(ev, trace, nil, &RunMetrics{MemoryStaleCount: 3}, 0, 150)
	if gain.CacheSamples != 10 || gain.CacheHitPct != 0 {
		t.Fatalf("expected CacheSamples=10 CacheHitPct=0, got %+v", gain)
	}
	if gain.LoopBreaks != 2 {
		t.Fatalf("expected LoopBreaks=2 from HookTraceSummary, got %d", gain.LoopBreaks)
	}
	cli := FormatGainSummaryCLI(gain)
	if !strings.Contains(cli, "0.0%") {
		t.Errorf("expected 0.0%% cache hit rate to be rendered (not hidden!), got:\n%s", cli)
	}

	gain.WrapInflations = 2
	gain.WrapInflationTokens = 500
	gain.RecallByClass = map[string]int{"pytest": 800}
	adapt := BuildAdaptRecommendations(AdaptInput{
		RunsDir:      t.TempDir(),
		GOOS:         "windows",
		StopBudgetMs: 150,
		RunMetrics:   &RunMetrics{MemoryStaleCount: 3},
		Gain:         gain,
		Trace:        trace,
	})
	kinds := make(map[string]bool)
	for _, r := range adapt.Recommendations {
		kinds[r.Kind] = true
	}
	for _, want := range []string{"diagnose_slow_stop", "pre_hook_latency", "wrap_inflation", "high_recall_class", "stale_memory"} {
		if !kinds[want] {
			t.Errorf("expected adapt recommendation %q, got %+v", want, adapt.Recommendations)
		}
	}
	if kinds["raise_stop_timeout"] {
		t.Errorf("must NOT emit raise_stop_timeout")
	}
}

func TestWave39DomainsHashUniformMergeNoThrashing(t *testing.T) {
	repoDir := t.TempDir()
	cacheDir := t.TempDir()
	tomlContent := "[domains] # inline comment must not break hash\ncore = [\"internal/**\"]\n"
	if err := os.WriteFile(filepath.Join(repoDir, "loup.toml"), []byte(tomlContent), 0o644); err != nil {
		t.Fatal(err)
	}
	domHash := computeDomainsConfigHash(repoDir)
	if domHash == "" {
		t.Fatalf("expected non-empty DomainsHash for [domains] with inline comment")
	}
	saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
		HeadSHA:     "deadbeef",
		DomainsHash: domHash,
		Survival:    map[string]*SurvivalReport{"104:50": {}},
	})
	saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
		HeadSHA:      "deadbeef",
		DomainsHash:  domHash,
		HasChurn90:   true,
		RawChurn90:   map[string]int{},
		DecayChurn90: map[string]float64{},
	})
	saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
		HeadSHA:     "deadbeef",
		DomainsHash: domHash,
		Knowledge:   &KnowledgeReport{},
	})
	SaveCachedHotspotScores(cacheDir, "deadbeef", map[string]float64{"a.go": 1.5})

	disk := loadAnalyticsCache(cacheDir, "deadbeef")
	if disk == nil || disk.DomainsHash != domHash || disk.Survival["104:50"] == nil || !disk.HasChurn90 || disk.Knowledge == nil || disk.HotspotScores["a.go"] != 1.5 {
		t.Fatalf("expected all sibling cache sections preserved without thrashing, got %+v", disk)
	}
}
