package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestBuildExportOnlyCSRAndBlastRadius(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/seaG7/Loup\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	files := []*astcore.FileFacts{
		{
			Path: "internal/model/model.go",
			Lang: astcore.LangGo,
			Symbols: []astcore.SymbolDecl{
				{Name: "Node", Kind: "type", Exported: true},
				{Name: "privateHelper", Kind: "func", Exported: false},
			},
		},
		{
			Path:    "internal/verify/check.go",
			Lang:    astcore.LangGo,
			Imports: []astcore.ImportSpec{{Target: "github.com/seaG7/Loup/internal/model"}},
		},
		{
			Path:    "cmd/loup/main.go",
			Lang:    astcore.LangGo,
			Imports: []astcore.ImportSpec{{Target: "github.com/seaG7/Loup/internal/verify"}},
		},
	}

	g := Build(dir, files)

	// Private symbol must NEVER leak into NodeExportedSymbol, and must be isolated as NodeInternalSymbol
	foundInternal := false
	for _, n := range g.Nodes {
		if n.Name == "privateHelper" {
			if n.Kind == model.NodeExportedSymbol {
				t.Fatalf("private symbol leaked into NodeExportedSymbol")
			}
			if n.Kind == model.NodeInternalSymbol {
				foundInternal = true
			}
		}
	}
	if !foundInternal {
		t.Fatalf("expected privateHelper to be indexed as NodeInternalSymbol for intra-file refs/trace")
	}

	br1 := g.BlastRadius([]string{"internal/model/model.go"}, 1)
	if len(br1) != 1 || br1[0] != "internal/verify/check.go" {
		t.Errorf("1-hop blast radius = %v, want [internal/verify/check.go]", br1)
	}
	br2 := g.BlastRadius([]string{"internal/model/model.go"}, 2)
	if len(br2) != 2 {
		t.Errorf("2-hop blast radius = %v, want 2 files", br2)
	}
}

func TestFactsCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c := LoadFactsCache(dir)
	k := CacheKey("a.go", []byte("package a\n"))
	c.ByContentKey[k] = &astcore.FileFacts{Path: "a.go", Lang: astcore.LangGo, LineCount: 42}
	if err := c.Save(dir); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded := LoadFactsCache(dir)
	got := loaded.ByContentKey[k]
	if got == nil || got.LineCount != 42 {
		t.Fatalf("expected cached FileFacts with LineCount=42, got %+v", got)
	}
	loaded.Prune(map[string]bool{})
	if len(loaded.ByContentKey) != 0 {
		t.Fatalf("expected Prune to clear stale entries")
	}
}
