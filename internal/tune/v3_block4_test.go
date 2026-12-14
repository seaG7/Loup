package tune

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestV3Block4Day1ProposalsMultisetExportsAndDryRunPreview(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/t\n\ngo 1.24\n"), 0o644)
	files := []*astcore.FileFacts{
		{Path: "internal/a/a.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/t/internal/b"}}},
		{Path: "internal/b/b.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/t/internal/a"}}},
	}
	g := graph.Build(dir, files)

	rep := &analytics.FullReport{
		RepoName: "demo",
		Hotspots: &analytics.HotspotReport{
			RepoCodeHealth: 4.8,
			TopHotspots: []analytics.FileHotspot{{
				Path:         "internal/a/a.go",
				CodeHealth:   4.2,
				HealthTier:   "red",
				LOC:          850,
				Churn90d:     9,
				HotspotScore: 14.5,
				Findings:     []string{"brain_method"},
			}},
		},
		Runs: &analytics.RunMetrics{
			TotalRuns:           10,
			LoopBreaks:          3,
			SuppressionPressure: map[string]int{"nolint": 6},
		},
	}

	props := GenerateProposalsWithGraph(dir, rep, nil, g, nil, time.Now().UTC())
	seenKind := make(map[string]bool)
	for _, p := range props {
		seenKind[p.Kind] = true
	}
	for _, want := range []string{"refactor_hotspot", "break_domain_cycle", "loop_breaker_hotspot", "suppression_spike", "enable_auto_wrap"} {
		if !seenKind[want] {
			t.Fatalf("expected Day-1/telemetry proposal kind %q, got %+v", want, seenKind)
		}
	}

	// Multiset exportsChanged: two methods sharing name `Close` with one changing signature MUST be detected!
	bf := &astcore.FileFacts{Symbols: []astcore.SymbolDecl{
		{Kind: "method", Name: "Close", Exported: true, Signature: "func (A) Close() error"},
		{Kind: "method", Name: "Close", Exported: true, Signature: "func (B) Close() error"},
	}}
	hf := &astcore.FileFacts{Symbols: []astcore.SymbolDecl{
		{Kind: "method", Name: "Close", Exported: true, Signature: "func (A) Close() error"},
		{Kind: "method", Name: "Close", Exported: true, Signature: "func (B) Close(ctx context.Context) error"},
	}}
	if !exportsChanged(bf, hf) {
		t.Fatalf("expected multiset exportsChanged to detect signature change on second same-named method")
	}

	// PreviewApplyProposal renders TOML preview cleanly without writing disk
	preview, err := PreviewApplyProposal(model.TuningProposal{
		ID:        "p1",
		Kind:      "add_boundary",
		RulePatch: &model.RuleSpec{ID: "NO_CYCLE", Kind: model.RuleBoundaryDeny, Severity: model.SevAdvisory},
	})
	if err != nil || !strings.Contains(preview, "NO_CYCLE") {
		t.Fatalf("PreviewApplyProposal failed: err=%v out=%q", err, preview)
	}
}
