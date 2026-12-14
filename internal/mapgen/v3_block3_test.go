package mapgen

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
)

func TestV3Block3StudioFeaturesAndSecurityInvariants(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644)

	baseFiles := []*astcore.FileFacts{
		{
			Path:      "internal/core/model.go",
			Lang:      astcore.LangGo,
			LineCount: 80,
			Symbols:   []astcore.SymbolDecl{{Name: "Order", Kind: "type", Exported: true, StartLine: 5}},
		},
		{
			Path:      "internal/api/http.go",
			Lang:      astcore.LangGo,
			LineCount: 140,
			Imports:   []astcore.ImportSpec{{Target: "example.com/demo/internal/core"}},
			Routes:    []astcore.RouteDecl{{Method: "POST", Path: "/v1/orders", Line: 10}},
			Symbols:   []astcore.SymbolDecl{{Name: "HandleOrder", Kind: "func", Exported: true, StartLine: 12, CognitiveComplexity: 18, MaxNesting: 4}},
		},
		{
			Path:      "internal/legacy/old.go",
			Lang:      astcore.LangGo,
			LineCount: 50,
			Imports:   []astcore.ImportSpec{{Target: "example.com/demo/internal/core"}},
		},
	}
	headFiles := []*astcore.FileFacts{
		baseFiles[0],
		{
			Path:      "internal/api/http.go",
			Lang:      astcore.LangGo,
			LineCount: 150,
			Imports: []astcore.ImportSpec{
				{Target: "example.com/demo/internal/core"},
				{Target: "example.com/demo/internal/billing"},
			},
			Routes:  []astcore.RouteDecl{{Method: "POST", Path: "/v1/orders", Line: 10}},
			Symbols: []astcore.SymbolDecl{{Name: "HandleOrder", Kind: "func", Exported: true, StartLine: 12, CognitiveComplexity: 20, MaxNesting: 4}},
		},
		{
			Path:      "internal/billing/charge.go",
			Lang:      astcore.LangGo,
			LineCount: 95,
			Imports:   []astcore.ImportSpec{{Target: "example.com/demo/internal/core"}},
			Symbols:   []astcore.SymbolDecl{{Name: "Charge", Kind: "func", Exported: true, StartLine: 8}},
		},
		{
			Path:      "internal/legacy/old.go",
			Lang:      astcore.LangGo,
			LineCount: 40,
		},
	}
	baseG := graph.Build(dir, baseFiles)
	headG := graph.Build(dir, headFiles)

	ir := BuildIR(Input{
		RepoName:      "demo",
		RepoRoot:      dir,
		IDE:           "cursor",
		Graph:         headG,
		BaseGraph:     baseG,
		Files:         headFiles,
		Config:        config.Default(),
		ChangedFiles:  []string{"internal/api/http.go", "internal/billing/charge.go"},
		ImpactedTests: []string{"internal/api/http_test.go"},
	})

	if ir.RepoRoot == "" || ir.IDE != "cursor" {
		t.Fatalf("expected repo_root and cursor IDE, got root=%q ide=%q", ir.RepoRoot, ir.IDE)
	}
	if len(ir.DiffAddedEdges) == 0 {
		t.Fatalf("expected +NEW diff edge internal/api -> internal/billing")
	}
	if len(ir.DiffRemovedEdges) == 0 {
		t.Fatalf("expected -REMOVED diff edge internal/legacy -> internal/core")
	}
	if len(ir.ImpactedTests) != 1 {
		t.Fatalf("expected impacted tests to propagate, got %v", ir.ImpactedTests)
	}
	if len(ir.Flows) == 0 || len(ir.Flows[0].Steps) == 0 {
		t.Fatalf("expected ordered FlowStepEdge steps on indexed route flow, got %+v", ir.Flows)
	}
	allCards := append(append([]DomainCard{}, ir.CompositionRoots...), ir.Nodes...)
	allCards = append(allCards, ir.SharedFoundations...)
	foundHealth := false
	for _, c := range allCards {
		if c.ID == "internal/api" && c.CodeHealth > 0 && c.CodeHealth < 10.0 {
			foundHealth = true
		}
	}
	if !foundHealth {
		t.Fatalf("expected domain CodeHealth computed from Layer-2 astcore.ComputeFileHealth")
	}

	// Verify --no-abs-paths suppresses RepoRoot completely
	noAbsIR := BuildIR(Input{
		RepoName:   "demo",
		RepoRoot:   dir,
		NoAbsPaths: true,
		IDE:        "javascript:alert(1)", // adversarial scheme must normalize to vscode
		Graph:      headG,
		Files:      headFiles,
		Config:     config.Default(),
	})
	if noAbsIR.RepoRoot != "" {
		t.Fatalf("NoAbsPaths must omit RepoRoot, got %q", noAbsIR.RepoRoot)
	}
	if noAbsIR.IDE != "vscode" {
		t.Fatalf("adversarial IDE scheme must normalize to vscode, got %q", noAbsIR.IDE)
	}

	htmlOut, err := RenderHTML(ir)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	if strings.Count(strings.ToLower(htmlOut), "</script>") != 2 {
		t.Fatalf("expected exact 2 </script> tags, got %d", strings.Count(strings.ToLower(htmlOut), "</script>"))
	}
	if strings.Contains(htmlOut, "innerHTML") || strings.Contains(htmlOut, "foreignObject") {
		t.Fatalf("rendered studio HTML must never contain innerHTML or foreignObject")
	}
	for _, needle := range []string{"squarifyLayout", "buildRoundedOrthoPath", "buildIDELink", "paletteMask", "minimapWrap"} {
		if !strings.Contains(htmlOut, needle) {
			t.Fatalf("expected v3 studio feature %q in rendered HTML", needle)
		}
	}
}

func TestV3Block3CapMapIRSizeProgressiveShedding(t *testing.T) {
	// Synthesize an intentionally huge MapIR exceeding a tight 16 KiB test cap and assert valid capped JSON.
	var symEdges []SymbolEdgeIR
	for i := range 250 {
		symEdges = append(symEdges, SymbolEdgeIR{
			FromFile: "internal/big/file.go",
			FromSym:  "CallerFuncWithLongName",
			ToFile:   "internal/big/other.go",
			ToSym:    "TargetFuncWithLongName_" + string(rune('A'+(i%26))),
			Kind:     "calls",
		})
	}
	var files []FileCard
	for i := range 40 {
		files = append(files, FileCard{
			Path:       "internal/big/f" + string(rune('a'+(i%26))) + ".go",
			Lang:       "go",
			LOC:        200,
			TopSymbols: []string{"Alpha", "Beta", "Gamma", "Delta", "Epsilon", "Zeta"},
		})
	}
	ir := MapIR{
		RepoName: "huge-repo",
		Nodes: []DomainCard{{
			ID:          "internal/big",
			Label:       "internal/big",
			Files:       files,
			SymbolEdges: symEdges,
		}},
	}
	capped, err := capMapIRSize(ir, 8192)
	if err != nil {
		t.Fatalf("capMapIRSize: %v", err)
	}
	if len(capped) > 8192 {
		t.Fatalf("expected capped JSON <= 8192 bytes, got %d", len(capped))
	}
	var parsed MapIR
	if err := json.Unmarshal(capped, &parsed); err != nil {
		t.Fatalf("capped JSON is invalid: %v", err)
	}
}

func TestV3Block3RedTeamCapMapIRSizeExtremeDenseGraph(t *testing.T) {
	// Stage 4-6 regression: dense AllEdges + Health + Flows must STILL satisfy <= maxBytes!
	var nodes []DomainCard
	for i := range 8 {
		nodes = append(nodes, DomainCard{ID: "internal/d" + string(rune('a'+i)), Label: "d"})
	}
	var allEdges []layout.LayoutEdge
	for i := range 8 {
		for j := range 8 {
			if i == j {
				continue
			}
			allEdges = append(allEdges, layout.LayoutEdge{
				From:   nodes[i].ID,
				To:     nodes[j].ID,
				Weight: 2,
				Points: [][2]float64{{10, 20}, {10, 40}, {80, 40}, {80, 60}},
			})
		}
	}
	ir := MapIR{
		RepoName: "dense",
		Nodes:    nodes,
		Edges:    allEdges[:4],
		AllEdges: allEdges,
		Health:   &StudioHealth{TotalSessions: 99, FirstGreenRate: 0.9},
	}
	capped, err := capMapIRSize(ir, 2048)
	if err != nil {
		t.Fatalf("capMapIRSize dense failed: %v", err)
	}
	if len(capped) > 2048 {
		t.Fatalf("expected capped JSON <= 2048 bytes, got %d", len(capped))
	}
}
