package view

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave38PlainASCIIAndCycleParticipants(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644)
	files := []*astcore.FileFacts{
		{Path: "pkg/a/a.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/demo/pkg/b"}}},
		{Path: "pkg/b/b.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/demo/pkg/a"}}},
		{Path: "pkg/c/c.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/demo/pkg/a"}}},
	}
	g := graph.Build(dir, files)
	out := Render(g, Options{Format: "ascii", Plain: true})
	for _, r := range out {
		if r > 127 {
			t.Fatalf("expected strictly 7-bit ASCII when Plain=true, found rune %q (%U) in:\n%s", r, r, out)
		}
	}
	if !strings.Contains(out, "pkg/a <-> pkg/b") {
		t.Errorf("expected cycle participants listed in ASCII footer, got:\n%s", out)
	}
}

func TestWave38DepsOfReachesAndPathQueries(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.24\n"), 0o644)
	files := []*astcore.FileFacts{
		{Path: "internal/app/main.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/demo/internal/svc"}}},
		{Path: "internal/svc/svc.go", Lang: astcore.LangGo, Imports: []astcore.ImportSpec{{Target: "example.com/demo/internal/db"}}},
		{Path: "internal/db/db.go", Lang: astcore.LangGo},
	}
	g := graph.Build(dir, files)

	// 1. --deps-of <file> must run transitive BFS (finding hop 1 svc.go AND hop 2 db.go)
	deps := RenderDepsOfWithOpts(g, "internal/app/main.go", "ascii", true)
	if !strings.Contains(deps, "[hop 1] internal/svc/svc.go") || !strings.Contains(deps, "[hop 2] internal/db/db.go") {
		t.Errorf("expected transitive file deps with hop depths, got:\n%s", deps)
	}
	// Existing leaf file with 0 dependencies must report honestly (never "no domain or file matched")!
	leafDeps := RenderDepsOfWithOpts(g, "internal/db/db.go", "ascii", true)
	if !strings.Contains(leafDeps, "0 dependencies") {
		t.Errorf("expected honest `0 dependencies` for existing leaf file, got:\n%s", leafDeps)
	}

	// 2. --reaches <file> must preserve real hop depths and NOT fabricate direct main.go -> db.go edges!
	reaches := RenderReachesWithOpts(g, "internal/db/db.go", "ascii", true)
	if !strings.Contains(reaches, "[hop 1] internal/svc/svc.go") || !strings.Contains(reaches, "[hop 2] internal/app/main.go") {
		t.Errorf("expected real hop 1 & hop 2 callers in --reaches, got:\n%s", reaches)
	}
	reachesMmd := RenderReachesWithOpts(g, "internal/db/db.go", "mermaid", true)
	if strings.Contains(reachesMmd, "main.go\"] --> ") && strings.Contains(reachesMmd, "db.go") {
		// Verify main.go connects to svc.go, not directly to db.go.
		lines := strings.Split(reachesMmd, "\n")
		var mainID, dbID string
		for _, ln := range lines {
			if strings.Contains(ln, `"internal/app/main.go"`) {
				mainID = strings.Fields(ln)[0]
				mainID = strings.Split(mainID, "[")[0]
			}
			if strings.Contains(ln, `"internal/db/db.go"`) {
				dbID = strings.Fields(ln)[0]
				dbID = strings.Split(dbID, "[")[0]
			}
		}
		if mainID != "" && dbID != "" && strings.Contains(reachesMmd, mainID+" --> "+dbID) {
			t.Errorf("Mermaid --reaches fabricated direct edge %s --> %s:\n%s", mainID, dbID, reachesMmd)
		}
	}

	// 3. --path short domain suffix resolution + disconnected notice
	shortPath := RenderShortestPathWithOpts(g, "app", "db", "ascii", true)
	if !strings.Contains(shortPath, "internal/app --> internal/svc --> internal/db") {
		t.Errorf("expected short domain names to resolve in --path, got:\n%s", shortPath)
	}
	disconn := RenderShortestPathWithOpts(g, "db", "app", "ascii", true)
	if !strings.Contains(disconn, "disconnected") {
		t.Errorf("expected disconnected notice, got:\n%s", disconn)
	}
}

func TestWave38MermaidQueryNodeCapAndFlowTableReserve(t *testing.T) {
	// >40 edges in Mermaid query must be capped at maxMermaidQueryNodes with explicit omitted note.
	var edges [][2]string
	for i := range 50 {
		edges = append(edges, [2]string{fmt.Sprintf("mod/a%02d", i), "mod/target"})
	}
	mmd := renderMermaidEdgeList(edges, nil)
	if !strings.Contains(mmd, "_Omitted") {
		t.Errorf("expected Mermaid query node cap notice, got:\n%s", mmd)
	}

	// Flow with SQL table must reserve table slot inside 10-node Mermaid budget.
	files := []*astcore.FileFacts{
		{
			Path:    "api/orders.go",
			Lang:    astcore.LangGo,
			Routes:  []astcore.RouteDecl{{Method: "POST", Path: "/orders", Line: 1}},
			Tables:  []astcore.TableDecl{{Name: "orders", Line: 2}},
			Imports: []astcore.ImportSpec{{Target: "svc/pay.go"}},
		},
		{Path: "svc/pay.go", Lang: astcore.LangGo, Tables: []astcore.TableDecl{{Name: "payments", Line: 1}}},
	}
	g := graph.Build("", files)
	flowMmd := RenderFlow(g, "/orders", "mermaid")
	if !strings.Contains(flowMmd, `("orders")`) {
		t.Errorf("expected SQL table node in Mermaid flow output, got:\n%s", flowMmd)
	}
}
