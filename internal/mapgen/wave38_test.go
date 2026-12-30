package mapgen

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave38EdgeEvidenceDegradedNoticeAndStudioV4UI(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/repo\n\ngo 1.24\n"), 0o644)
	p := astcore.NewParser()
	fA, _ := p.ParseFile("cmd/app/main.go", []byte("package main\nimport \"example.com/repo/internal/billing\"\nfunc main() { billing.Charge() }\n"))
	fB, _ := p.ParseFile("internal/billing/charge.go", []byte("package billing\nfunc Charge() {}\n"))
	files := []*astcore.FileFacts{fA, fB}
	g := graph.Build(dir, files)

	ir := BuildIR(Input{
		RepoName:          "demo",
		RepoRoot:          "/Users/dev/demo",
		IDE:               "vscode",
		Graph:             g,
		Files:             files,
		MetricsCachedFrom: "cached from abc1234, 2 commit(s) ago",
	})
	if len(ir.EdgeEvidence) == 0 {
		t.Fatalf("expected EdgeEvidence to be populated for cross-domain edge, got empty")
	}
	if ir.MetricsCachedFrom != "cached from abc1234, 2 commit(s) ago" {
		t.Fatalf("expected MetricsCachedFrom preserved in IR, got %q", ir.MetricsCachedFrom)
	}

	page, err := RenderHTML(ir)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if len(page) > maxMapHTMLBytes {
		t.Fatalf("map.html exceeded 1.50 MiB cap: %d bytes", len(page))
	}
	for _, needle := range []string{
		`id="btnMermaid"`,
		`id="searchCount"`,
		`Edge Evidence`,
		`Cycle Explorer`,
		`metrics-full`,
		`exportMermaidText`,
		`edge_evidence`,
		`metrics_cached_from`,
	} {
		if !strings.Contains(page, needle) {
			t.Errorf("map.html missing Wave 38 Studio v4 feature %q", needle)
		}
	}

	// Verify incremental capMapIRSize sets explicit DegradedNotice when tight budget sheds detail!
	bigIR := ir
	for i := range 80 {
		bigIR.Nodes = append(bigIR.Nodes, DomainCard{
			ID:        fmt.Sprintf("internal/mod%02d", i),
			Label:     fmt.Sprintf("internal/mod%02d", i),
			FileCount: 20,
			TotalLOC:  1000,
			SymbolEdges: []SymbolEdgeIR{
				{FromFile: "a.go", FromSym: "Foo", ToFile: "b.go", ToSym: "Bar", Kind: "calls"},
			},
		})
	}
	raw, err := capMapIRSize(bigIR, 20000)
	if err != nil {
		t.Fatalf("capMapIRSize tight budget: %v", err)
	}
	if len(raw) > 20000 {
		t.Fatalf("expected capped IR <= 20000 bytes, got %d", len(raw))
	}
	if !strings.Contains(string(raw), `"degraded_notice"`) {
		t.Errorf("expected explicit degraded_notice when capMapIRSize sheds detail")
	}
}

func TestWave38AdaptiveSubpackageExpansion(t *testing.T) {
	// 12 files across src/myapp/{auth,billing,orders} -> must NOT collapse into a single `src/myapp` box!
	var files []*astcore.FileFacts
	for _, sub := range []string{"auth", "billing", "orders"} {
		for i := range 4 {
			files = append(files, &astcore.FileFacts{
				Path:      fmt.Sprintf("src/myapp/%s/file%d.py", sub, i),
				Lang:      astcore.LangPython,
				LineCount: 40,
			})
		}
	}
	g := graph.Build("", files)
	domains, _ := g.DomainEdges()
	if len(domains) < 3 {
		t.Fatalf("expected src/myapp/* with 12 files across 3 subpackages to expand into >=3 domains, got %v", domains)
	}
}
