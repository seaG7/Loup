package mapgen

import (
	"strings"
	"testing"
)

func TestWave16UnifiedStudioMetricsTab(t *testing.T) {
	ir := BuildIR(Input{
		RepoName: "loup-demo",
		Health: &StudioHealth{
			FirstGreenRate:    0.75,
			TotalSessions:     12,
			OverallReworkRate: 0.14,
			ASTCloneRatio:     0.03,
			PreCICatches:      6,
			TokensSaved:       4000,
			Digest1ShotRate:   0.80,
			WeeklyTrend: []StudioWeekPoint{
				{Week: "2026-11-30", FirstGreenRate: 0.60, Sessions: 5},
				{Week: "2026-12-07", FirstGreenRate: 0.85, Sessions: 7},
			},
			FailureTaxonomy: []StudioCountItem{
				{Label: "integrity_block", Count: 4},
				{Label: "infra_flaky", Count: 2},
			},
			SuppressionPressure: []StudioCountItem{
				{Label: "@ts-ignore", Count: 3},
			},
			RuleHealth: []StudioRuleHealth{
				{RuleID: "CUSTOM:no-db-in-ui", Fired: 6, Fixed: 2, Overridden: 4, Status: "Noisy (>=50% override)"},
				{RuleID: "CUSTOM:old-guard", Fired: 0, Status: "Dead >90d"},
			},
			Proposals: []StudioProposal{
				{ID: "prop-1", Kind: "add_boundary", Title: "Add boundary", ApplyCmd: "loup tune --apply prop-1"},
				{ID: "prop-manual", Kind: "rework_hotspot", Title: "Manual review", ApplyCmd: ""},
			},
		},
	})
	html, err := RenderHTML(ir)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if strings.Contains(html, "onclick=") {
		t.Fatalf("unsafe inline onclick detected in map.html")
	}
	for _, want := range []string{
		"Content-Security-Policy",
		"lens-metrics",
		"#metrics",
		"8-Week ROI Trend",
		"Failure Taxonomy",
		"Rule Health",
		"CUSTOM:no-db-in-ui",
		`Noisy (\u003e=50% override)`,
		`Dead \u003e90d`,
		"@ts-ignore",
		"loup tune --apply prop-1",
		"renderMetricsPanel",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("unified map.html missing expected Metrics & Tuning element %q", want)
		}
	}
}
