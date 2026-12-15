package graph

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestSpec13B_DeltaJournalReplayTornTailAndCompaction(t *testing.T) {
	cacheDir := t.TempDir()
	c := &FactsCache{
		SchemaVersion: model.CacheSchemaVersion,
		LangSpecHash:  "spec-v1",
		ByContentKey: map[string]*astcore.FileFacts{
			"k1": {Path: "a.go", Lang: "go"},
		},
	}
	if err := c.Save(cacheDir); err != nil {
		t.Fatalf("Save base: %v", err)
	}

	// Append a delta frame (<1ms)
	if err := c.AppendDelta(cacheDir, map[string]*astcore.FileFacts{
		"k2": {Path: "b.go", Lang: "go"},
	}); err != nil {
		t.Fatalf("AppendDelta: %v", err)
	}

	// Simulate a torn/truncated tail frame at the end of facts-delta.cbor -> MUST replay k2 cleanly!
	deltaPath := filepath.Join(cacheDir, FactsDeltaFileName)
	f, err := os.OpenFile(deltaPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02})
	_ = f.Close()

	loaded := LoadFactsCacheWithSpec(cacheDir, "spec-v1")
	if loaded.ByContentKey["k1"] == nil || loaded.ByContentKey["k2"] == nil {
		t.Fatalf("expected both base k1 and delta k2 loaded despite torn tail, got keys=%d", len(loaded.ByContentKey))
	}

	// Full compaction Save MUST unlink facts-delta.cbor cleanly!
	loaded.ByContentKey["k3"] = &astcore.FileFacts{Path: "c.go", Lang: "go"}
	if err := loaded.Save(cacheDir); err != nil {
		t.Fatalf("compaction Save: %v", err)
	}
	if _, err := os.Stat(deltaPath); !os.IsNotExist(err) {
		t.Fatalf("expected facts-delta.cbor unlinked after compaction Save")
	}
}

func TestSpec13B_StandaloneTarjanSCC(t *testing.T) {
	nodes := []string{"a", "b", "c", "d"}
	edges := [][2]string{{"a", "b"}, {"b", "a"}, {"b", "c"}, {"c", "d"}}
	sccs := TarjanSCC(nodes, edges)
	if len(sccs) != 1 || len(sccs[0]) != 2 || sccs[0][0] != "a" || sccs[0][1] != "b" {
		t.Fatalf("expected single SCC [a b], got %v", sccs)
	}
}

func TestSpec13B_SCIPStalenessDowngradesModifiedFileOnly(t *testing.T) {
	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package p\nfunc Foo() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "b.go"), []byte("package p\nfunc Bar() { Foo() }\n"), 0o644)

	// Build minimal graph with a.go & b.go
	files := []*astcore.FileFacts{
		{Path: "a.go", Lang: "go", Symbols: []astcore.SymbolDecl{{Name: "Foo", Kind: "func", Exported: true, StartLine: 2, EndLine: 2}}},
		{Path: "b.go", Lang: "go", Symbols: []astcore.SymbolDecl{{Name: "Bar", Kind: "func", Exported: true, StartLine: 2, EndLine: 2}}},
	}
	g := Build(repoDir, files)

	// Construct a tiny valid SCIP index linking b.go -> a.go (Foo)
	raw := encodeTestSCIPIndex([]scipDoc{
		{relPath: "a.go", occurrences: []scipOccurrence{{symbol: "scip-go gomod p Foo().", symbolRoles: scipRoleDefinition, startLine: 2}}},
		{relPath: "b.go", occurrences: []scipOccurrence{{symbol: "scip-go gomod p Foo().", symbolRoles: 0, startLine: 2}}},
	})

	// Set scipMtime BEFORE b.go mtime -> b.go is stale -> edge must downgrade to ConfAST!
	past := time.Now().Add(-10 * time.Second)
	g.overlaySCIPBytesWithStaleness(raw, repoDir, past, false)
	for _, e := range g.Edges {
		if e.Kind == model.EdgeCalls && e.Confidence == model.ConfCompiler {
			t.Fatalf("expected stale b.go SCIP edge downgraded from ConfCompiler to ConfAST, got %+v", e)
		}
	}

	// Set scipMtime AFTER both files -> fresh -> ConfCompiler!
	g2 := Build(repoDir, files)
	future := time.Now().Add(10 * time.Second)
	g2.overlaySCIPBytesWithStaleness(raw, repoDir, future, false)
	sawCompiler := false
	for _, e := range g2.Edges {
		if e.Kind == model.EdgeCalls && e.Confidence == model.ConfCompiler {
			sawCompiler = true
		}
	}
	if !sawCompiler {
		t.Fatalf("expected fresh SCIP edge to carry ConfCompiler")
	}
}

func encodeTestSCIPIndex(docs []scipDoc) []byte {
	var out []byte
	for _, d := range docs {
		var db []byte
		// field 1 (string): relative_path
		db = appendProtoString(db, 1, d.relPath)
		for _, occ := range d.occurrences {
			var ob []byte
			// field 1 (packed repeated int32): range [startLine-1, 0, 5] (0-based in SCIP!)
			var rb []byte
			rb = appendProtoVarint(rb, uint64(occ.startLine-1))
			rb = appendProtoVarint(rb, 0)
			rb = appendProtoVarint(rb, 5)
			ob = appendProtoBytes(ob, 1, rb)
			// field 2 (string): symbol
			ob = appendProtoString(ob, 2, occ.symbol)
			// field 3 (int32): symbol_roles
			if occ.symbolRoles != 0 {
				ob = appendProtoVarintField(ob, 3, uint64(occ.symbolRoles))
			}
			db = appendProtoBytes(db, 2, ob)
		}
		out = appendProtoBytes(out, 2, db)
	}
	return out
}

func appendProtoVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendProtoVarintField(b []byte, field uint64, v uint64) []byte {
	b = appendProtoVarint(b, (field<<3)|0)
	return appendProtoVarint(b, v)
}

func appendProtoBytes(b []byte, field uint64, data []byte) []byte {
	b = appendProtoVarint(b, (field<<3)|2)
	b = appendProtoVarint(b, uint64(len(data)))
	return append(b, data...)
}

func appendProtoString(b []byte, field uint64, s string) []byte {
	return appendProtoBytes(b, field, []byte(s))
}
