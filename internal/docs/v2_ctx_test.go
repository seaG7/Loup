package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestV2CtxKBCsrPrefixAndBM25CodeSearch(t *testing.T) {
	dir := t.TempDir()
	// Write a Go file with an explicit `// loup:invariant:` comment!
	code := `package cache

// loup:invariant: Cache writes must use atomic rename to prevent truncated reads.
func WriteAtomicCache(key string, val []byte) error {
	return nil
}
`
	p := astcore.NewParser()
	ff, err := p.ParseFile("internal/cache/store.go", []byte(code))
	if err != nil {
		t.Fatal(err)
	}
	if len(ff.Invariants) != 1 || !strings.Contains(ff.Invariants[0].Text, "atomic rename") {
		t.Fatalf("expected 1 code invariant extracted, got: %+v", ff.Invariants)
	}

	g := graph.Build(dir, []*astcore.FileFacts{ff})
	kbNote := model.KBNote{
		ID:           "kb-cache-invalidation",
		Title:        "Cache Invalidation Policy",
		Status:       "active",
		File:         "docs/kb/cache.md",
		Body:         "Always bump CacheSchemaVersion when changing FileFacts fields.",
		Summary:      "Bump CacheSchemaVersion on FileFacts changes.",
		AppliesPaths: []string{"internal/cache/**"},
	}
	// AttachDocs creates node with CanonicalID = "kb:docs/kb/cache.md" (A1 regression test!).
	g.AttachDocs(nil, []model.KBNote{kbNote})

	// Test 1: Direct file query resolves KB note via CSR EdgeDocuments ("kb:" prefix stripped!) + Invariants + ActiveRules + Hotspots!
	out := ContextSliceMulti(dir, g, []*astcore.FileFacts{ff}, []string{"internal/cache/store.go"}, ContextOptions{
		BudgetTokens:  1200,
		Targets:       []string{"internal/cache/store.go"},
		Notes:         []model.KBNote{kbNote},
		DocsPreloaded: true,
		ActiveRules: []model.RuleSpec{
			{ID: "NO_CACHE_CYCLE", Scope: []string{"internal/cache/**"}, Message: "Keep cache acyclic"},
		},
		MemoryNotes: []MemoryEntry{
			{Scope: "internal/cache/**", Text: "Prefer zstd level 1 for facts cache"},
		},
		Hotspots: []string{"internal/cache (14d rework 25%)"},
	})
	for _, want := range []string{
		"Cache Invalidation Policy",
		"[Active Rules]",
		"NO_CACHE_CYCLE",
		"[Invariants & Memory]",
		"atomic rename",
		"Prefer zstd level 1",
		"[Hotspots & Co-Change]",
		"14d rework 25%",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in loup ctx output:\n%s", want, out)
		}
	}

	// Test 2: Scoped institutional memory query resolves target file without needing KB notes!
	memOut := ContextSliceMulti(dir, g, []*astcore.FileFacts{ff}, []string{"internal/cache/store.go"}, ContextOptions{
		BudgetTokens:  400,
		Targets:       []string{"atomic cache write"},
		DocsPreloaded: true,
		MemoryRecords: []model.MemoryRecord{
			{ID: "m-cache", Kind: "invariant", Scope: "internal/cache/store.go", Text: "Use atomic cache write rename"},
		},
	})
	if !strings.Contains(memOut, "internal/cache/store.go") || !strings.Contains(memOut, "WriteAtomicCache") {
		t.Fatalf("expected memory-anchored concept query to locate internal/cache/store.go, got:\n%s", memOut)
	}

	// Test 3: LoadMemoryNotes reads `.loup/memory.md`
	memPath := filepath.Join(dir, ".loup", "memory.md")
	_ = os.MkdirAll(filepath.Dir(memPath), 0o755)
	_ = os.WriteFile(memPath, []byte("# Loup Project Memory\n\n- [internal/cache/**] Never bypass BaseRef *(2026-12-14)*\n"), 0o644)
	loaded := LoadMemoryNotes(dir)
	if len(loaded) != 1 || loaded[0].Scope != "internal/cache/**" || !strings.Contains(loaded[0].Text, "Never bypass BaseRef") {
		t.Fatalf("unexpected LoadMemoryNotes result: %+v", loaded)
	}
}
