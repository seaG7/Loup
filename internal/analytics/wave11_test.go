package analytics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave11TrivialCoChangePolyglot(t *testing.T) {
	cases := [][2]string{
		{"src/main/java/com/acme/OrderService.java", "src/test/java/com/acme/OrderServiceTest.java"},
		{"Services/Billing.cs", "Services/BillingTests.cs"},
		{"lib/auth/token.rb", "spec/auth/token_spec.rb"},
		{"src/Pay.php", "src/PayTest.php"},
		{"Gemfile", "Gemfile.lock"},
	}
	for _, tc := range cases {
		if !isTrivialCoChangePair(tc[0], tc[1]) {
			t.Errorf("expected trivial co-change pair for %q <-> %q", tc[0], tc[1])
		}
	}
	if isTrivialCoChangePair("internal/auth/login.go", "internal/billing/invoice.go") {
		t.Errorf("unrelated Go files must not be marked trivial")
	}
}

func TestWave11CompactionPreserves90DayWindow(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	// Write 5 old (>90d) events + 6 recent (<90d) events.
	for i := range 5 {
		_ = AppendRunEvent(dir, model.CommitRunEvent{
			SchemaVersion:  1,
			Timestamp:      now.Add(-time.Duration(120-i) * 24 * time.Hour),
			Branch:         "main",
			CommitSHA:      "old",
			Passed:         true,
			Source:         "check",
			FindingsByRule: map[string]int{"OLD_RULE": 1},
		})
	}
	for i := range 6 {
		_ = AppendRunEvent(dir, model.CommitRunEvent{
			SchemaVersion:  1,
			Timestamp:      now.Add(-time.Duration(40-i) * 24 * time.Hour),
			Branch:         "main",
			CommitSHA:      "recent",
			Passed:         false,
			Source:         "check",
			FindingsByRule: map[string]int{"RECENT_RULE": 1},
		})
	}

	runsPath := filepath.Join(dir, RunsFileName)
	// Compact with small keepLines=2 -> must STILL preserve ALL 6 events inside the 90-day window while dropping the 5 >90d events!
	compactRunsJSONLAt(dir, runsPath, 2, now)

	evs, err := LoadRunEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 6 {
		t.Fatalf("expected all 6 recent (<=90d) events preserved and 5 old (>90d) pruned, got %d", len(evs))
	}
	for _, ev := range evs {
		if ev.CommitSHA != "recent" {
			t.Fatalf("unexpected stale event retained: %+v", ev)
		}
	}
}

func TestWave11AnalyticsCacheRoundTripAndInvalidation(t *testing.T) {
	cacheDir := t.TempDir()
	saveAnalyticsCache(cacheDir, &analyticsCacheDisk{
		HeadSHA: "sha-aaa",
		Survival: map[string]*SurvivalReport{
			"90:10": {WindowDays: 90, CommitsScanned: 42, OverallReworkRate: 0.12},
		},
	})
	hit := loadAnalyticsCache(cacheDir, "sha-aaa")
	if hit == nil || hit.Survival["90:10"] == nil || hit.Survival["90:10"].CommitsScanned != 42 {
		t.Fatalf("expected cache hit for sha-aaa, got %+v", hit)
	}
	if miss := loadAnalyticsCache(cacheDir, "sha-bbb"); miss != nil {
		t.Fatalf("expected cache miss on different HEAD SHA, got %+v", miss)
	}
	// Fail-open on corrupt JSON
	_ = os.WriteFile(filepath.Join(cacheDir, analyticsCacheFile), []byte("{corrupt"), 0o644)
	if corrupt := loadAnalyticsCache(cacheDir, "sha-aaa"); corrupt != nil {
		t.Fatalf("expected nil on corrupt cache, got %+v", corrupt)
	}
}

func TestWave11DashboardRichCLISections(t *testing.T) {
	rep := &FullReport{
		RepoName: "loup-demo",
		Runs: &RunMetrics{
			TotalRuns:        12,
			FirstGreenRate:   0.75,
			TotalTokensSaved: 4000,
			PreCICatches:     6,
			FailureTaxonomy: map[model.FailureClass]int{
				model.FailIntegrityBlock: 4,
				model.FailInfraFlaky:     2,
			},
			SuppressionPressure: map[string]int{"@ts-ignore": 3},
			WeeklyBuckets: []WeeklyBucket{
				{WeekStart: "2026-11-30", Runs: 5, FirstGreenRate: 0.6, TokensSaved: 1200, PreCICatches: 2},
				{WeekStart: "2026-12-07", Runs: 7, FirstGreenRate: 0.85, TokensSaved: 2800, PreCICatches: 4},
			},
			RuleHealth: []RuleHealth{
				{RuleID: "CUSTOM:no-db-in-ui", FiredCount: 6, FixedInNextCommit: 2, OverriddenCount: 4},
				{RuleID: "CUSTOM:old-guard", FiredCount: 0, DeadFor90Days: true},
			},
		},
	}
	cli := rep.FormatCLI()
	for _, want := range []string{
		"8-Week Tokens Saved Trend",
		"Suppression Pressure",
		"@ts-ignore=3",
		"First-Green=75.0%",
	} {
		if !strings.Contains(cli, want) {
			t.Errorf("FormatCLI missing expected section %q:\n%s", want, cli)
		}
	}
}
