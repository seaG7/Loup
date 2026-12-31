package mapgen

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestWave47_C3_MapInsightsCutEdgesHotspotsOrphans(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/repo\ngo 1.24\n"), 0o644)
	p := astcore.NewParser()
	fA, _ := p.ParseFile("internal/alpha/a.go", []byte("package alpha\nimport \"example.com/repo/internal/beta\"\nfunc A() { beta.B() }\n"))
	fB, _ := p.ParseFile("internal/beta/b.go", []byte("package beta\nimport \"example.com/repo/internal/alpha\"\nfunc B() { alpha.A() }\n"))
	fOrphan, _ := p.ParseFile("internal/orphan/lonely.go", []byte("package orphan\n"+strings.Repeat("// line\n", 25)+"func Lonely() {}\n"))
	files := []*astcore.FileFacts{fA, fB, fOrphan}
	g := graph.Build(dir, files)

	ir := BuildIR(Input{
		RepoName:    "testrepo",
		Graph:       g,
		Files:       files,
		ChurnByFile: map[string]int{"internal/alpha/a.go": 8},
	})
	if len(ir.CheapestCutEdges) == 0 {
		t.Fatalf("expected cheapest cut edge for alpha<->beta cycle, got none (cycles=%v)", ir.Cycles)
	}
	if !slices.Contains(ir.UntestedHotspots, "internal/alpha/a.go") {
		t.Fatalf("expected internal/alpha/a.go in UntestedHotspots, got %v", ir.UntestedHotspots)
	}
	if !slices.Contains(ir.OrphanFiles, "internal/orphan/lonely.go") {
		t.Fatalf("expected internal/orphan/lonely.go in OrphanFiles, got %v", ir.OrphanFiles)
	}
}
