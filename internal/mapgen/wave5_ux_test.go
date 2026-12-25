package mapgen

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
)

// countVisiblePrimaryEdges mirrors the exact Hide Foundations + Min Weight + Diff Only filter in assets/overview.js.
func countVisiblePrimaryEdges(ir MapIR, hideFoundations bool, minWeight int, diffOnly bool) int {
	if minWeight < 1 {
		minWeight = 1
	}
	hidden := make(map[string]bool)
	for _, sl := range [][]DomainCard{ir.Nodes, ir.CompositionRoots, ir.SharedFoundations} {
		for _, n := range sl {
			if (hideFoundations && n.Role == "shared_foundation") || (diffOnly && ir.HasDiff && n.DiffStatus == "") {
				hidden[n.ID] = true
			}
		}
	}
	visible := 0
	for _, e := range ir.Edges {
		if hidden[e.From] || hidden[e.To] {
			continue
		}
		w := e.Weight
		if w < 1 {
			w = 1
		}
		if w >= minWeight || e.IsCycle {
			visible++
		}
	}
	return visible
}

func TestWave5B_MapHTMLNoiseFiltersObjectiveAxesAndNoVanityHealth(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/big30\n\ngo 1.24\n"), 0o644)

	// Build a >= 32-domain graph: 2 shared foundations imported by almost all modules + 30 feature domains
	// with a mix of weight-1 edges and weight-2+ edges so Hide Foundations + Min Weight 2+ cuts >= 40% edges.
	var files []*astcore.FileFacts
	files = append(files,
		&astcore.FileFacts{Path: "internal/model/types.go", Lang: astcore.LangGo, LineCount: 90, Symbols: []astcore.SymbolDecl{{Name: "ID", Kind: "type", Exported: true}}},
		&astcore.FileFacts{Path: "internal/util/fmt.go", Lang: astcore.LangGo, LineCount: 70, Symbols: []astcore.SymbolDecl{{Name: "Fmt", Kind: "func", Exported: true}}},
	)
	for i := 0; i < 30; i++ {
		dom := fmt.Sprintf("internal/svc%02d", i)
		imps := []astcore.ImportSpec{
			{Target: "example.com/big30/internal/model"},
			{Target: "example.com/big30/internal/util"},
		}
		if i > 0 {
			imps = append(imps, astcore.ImportSpec{Target: fmt.Sprintf("example.com/big30/internal/svc%02d", i-1)})
		}
		files = append(files, &astcore.FileFacts{
			Path:      dom + "/a.go",
			Lang:      astcore.LangGo,
			LineCount: 120,
			Imports:   imps,
			Symbols:   []astcore.SymbolDecl{{Name: "Run", Kind: "func", Exported: true, CognitiveComplexity: 10 + (i % 20)}},
		})
		// Every 3rd domain has a second file creating a weight=2 edge to its predecessor
		if i > 0 && i%3 == 0 {
			files = append(files, &astcore.FileFacts{
				Path:      dom + "/b.go",
				Lang:      astcore.LangGo,
				LineCount: 80,
				Imports:   []astcore.ImportSpec{{Target: fmt.Sprintf("example.com/big30/internal/svc%02d", i-1)}},
			})
		}
	}

	g := graph.Build(dir, files)
	ir := BuildIR(Input{
		RepoName:        "big30",
		Graph:           g,
		Files:           files,
		Config:          config.Default(),
		ChangedFiles:    []string{"internal/svc05/a.go"},
		HotspotByFile:   map[string]float64{"internal/svc05/a.go": 28.4},
		ChurnByFile:     map[string]int{"internal/svc05/a.go": 12},
		CloneCountByDom: map[string]int{"internal/svc05": 3},
		BusFactorByDom:  map[string]int{"internal/svc05": 1},
		ReworkByDomain:  map[string]float64{"internal/svc05": 0.35},
	})

	totalNodes := len(ir.Nodes) + len(ir.CompositionRoots) + len(ir.SharedFoundations)
	if totalNodes < 30 {
		t.Fatalf("expected >= 30 domains, got %d", totalNodes)
	}
	if len(ir.SharedFoundations) == 0 {
		t.Fatalf("expected shared foundations detected in 32-domain graph")
	}

	baseEdges := countVisiblePrimaryEdges(ir, false, 1, false)
	filteredEdges := countVisiblePrimaryEdges(ir, true, 2, false)
	if baseEdges == 0 {
		t.Fatalf("expected non-zero baseline edges")
	}
	reduction := float64(baseEdges-filteredEdges) / float64(baseEdges)
	if reduction < 0.40 {
		t.Errorf("Wave 5 Exit Gate: expected >= 40%% visible edge reduction with Hide Foundations + Min Weight 2+, got %.1f%% (%d -> %d)",
			reduction*100, baseEdges, filteredEdges)
	}

	diffOnlyEdges := countVisiblePrimaryEdges(ir, false, 1, true)
	if diffOnlyEdges >= baseEdges {
		t.Errorf("expected Diff Only filter to strictly reduce visible edges (%d -> %d)", baseEdges, diffOnlyEdges)
	}

	htmlOut, err := RenderHTML(ir)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	// Vanity Code Health & >800 badge must be gone from map.html UI
	for _, banned := range []string{"Color: Code Health", `">800"`, `"H:" + hVal`, "Health &amp; Hotspots"} {
		if strings.Contains(htmlOut, banned) {
			t.Errorf("map.html still contains removed vanity health UI token %q", banned)
		}
	}
	// New noise filters & 4 objective axes must be present
	for _, want := range []string{
		"toggleFoundations",
		"minWeight",
		"toggleDiffOnly",
		"Hotspots &amp; Debt",
		"Color: Hotspot (Churn x CC)",
		"Color: 14d Rework",
		"Color: AST Clones",
		"Color: Bus Factor",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("map.html missing Wave 5B element %q", want)
		}
	}
	// Static file://-safe, 0 external CDN (ignore SVG XML namespace http://www.w3.org/2000/svg)
	cleaned := strings.ReplaceAll(htmlOut, "http://www.w3.org/2000/svg", "")
	if strings.Contains(cleaned, "https://") || strings.Contains(cleaned, "http://") {
		t.Errorf("map.html must remain zero-CDN static HTML")
	}
}
