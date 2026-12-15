package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
)

func TestSpec14B_WriteJITIndexLinearScale2000Files(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const total = 2000
	files := make([]*astcore.FileFacts, 0, total)
	working := make([]string, 0, total)
	files = append(files, &astcore.FileFacts{
		Path:      "pkg/hub/hub.go",
		Lang:      astcore.LangGo,
		Package:   "hub",
		LineCount: 450,
		Symbols:   []astcore.SymbolDecl{{Name: "CoreHub", Kind: "func", Exported: true, StartLine: 1}},
	})
	working = append(working, "pkg/hub/hub.go", "pkg/hub/hub_test.go")
	files = append(files, &astcore.FileFacts{
		Path:    "pkg/hub/hub_test.go",
		Lang:    astcore.LangGo,
		Package: "hub",
	})
	for i := range 999 {
		src := fmt.Sprintf("pkg/m%03d/mod_%03d.go", i%50, i)
		tst := fmt.Sprintf("pkg/m%03d/mod_%03d_test.go", i%50, i)
		ff := &astcore.FileFacts{
			Path:      src,
			Lang:      astcore.LangGo,
			LineCount: 320,
		}
		if i%10 == 0 {
			ff.Imports = []astcore.ImportSpec{{Target: "example.com/app/pkg/hub"}}
			ff.Refs = []astcore.SymbolRef{{Name: "CoreHub", Qualifier: "hub", Kind: "call", Line: 5}}
		}
		files = append(files, ff, &astcore.FileFacts{Path: tst, Lang: astcore.LangGo})
		working = append(working, src, tst)
	}
	g := graph.Build(dir, files)
	cacheDir := t.TempDir()

	start := time.Now()
	if err := WriteJITIndex(cacheDir, g, files, working); err != nil {
		t.Fatalf("WriteJITIndex: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("WriteJITIndex took too long on 2000 files: %v (suspected O(N^2))", elapsed)
	}
	ent, ok := LookupJITIndex(cacheDir, "pkg/hub/hub.go")
	if !ok {
		t.Fatalf("expected hub entry in jit-index.json")
	}
	if len(ent.PairedTests) == 0 || ent.PairedTests[0] != "pkg/hub/hub_test.go" {
		t.Fatalf("expected paired hub_test.go in O(N) JIT index, got %+v", ent)
	}
}
