package mapgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave11CLIFlowsMetricsAndDrillDownInspector(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o644)
	files := []*astcore.FileFacts{
		{
			Path:      "cmd/app/main.go",
			Lang:      astcore.LangGo,
			LineCount: 80,
			Imports:   []astcore.ImportSpec{{Target: "example.com/app/internal/core"}},
			Symbols:   []astcore.SymbolDecl{{Name: "Run", Kind: "func", Exported: true, CognitiveComplexity: 12, MaxNesting: 4}},
		},
		{
			Path:      "internal/core/engine.go",
			Lang:      astcore.LangGo,
			LineCount: 150,
			Symbols:   []astcore.SymbolDecl{{Name: "Execute", Kind: "func", Exported: true, CognitiveComplexity: 5, MaxNesting: 2}},
		},
		{
			Path:      "internal/core/engine_test.go",
			Lang:      astcore.LangGo,
			LineCount: 40,
		},
	}
	g := graph.Build(dir, files)

	ir := BuildIR(Input{
		RepoName: "cli-demo",
		Graph:    g,
		Files:    files,
	})
	if len(ir.Flows) == 0 {
		t.Fatalf("expected CLI/entrypoint fallback flow for non-HTTP repo, got 0 flows")
	}

	foundCore := false
	for _, n := range append(ir.Nodes, ir.SharedFoundations...) {
		if n.ID == "internal/core" {
			foundCore = true
			if n.TestCount != 1 || n.MaxComplexity != 5 {
				t.Fatalf("expected TestCount=1 MaxComplexity=5 on internal/core, got %+v", n)
			}
			if len(n.Files) != 1 || len(n.Files[0].TopSymbols) != 1 || n.Files[0].TopSymbols[0] != "Execute" {
				t.Fatalf("expected FileCard TopSymbols=[Execute], got %+v", n.Files)
			}
		}
	}
	if !foundCore {
		t.Fatalf("internal/core domain missing from MapIR")
	}

	htmlOut, err := RenderHTML(ir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"File Inspector", "Top Exported Symbols", "Copy loup ctx", "truncated_files"} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("map.html missing expected Wave 11 drill-down/inspector feature %q", want)
		}
	}
}
