package docindex

import (
	"slices"
	"sync"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave37_BM25SilentECyrillicAndFullIdentifier(t *testing.T) {
	// 1. Silent-e canonicalization: cache / cached / caching / caches all map to the exact same stem!
	stems := []string{
		stemToken("cache"),
		stemToken("cached"),
		stemToken("caching"),
		stemToken("caches"),
	}
	for i := 1; i < len(stems); i++ {
		if stems[i] != stems[0] {
			t.Fatalf("silent-e stem mismatch: cache=%q vs form[%d]=%q", stems[0], i, stems[i])
		}
	}
	// Verify BM25 finds a note containing "caching" when searching "cache"
	notes := []model.KBNote{
		{ID: "cache-note", File: "docs/kb/cache.md", Title: "Caching Layer", Status: "active", Body: "Always invalidate cached entries via SymbolBlastRadius."},
		{ID: "ru-note", File: "docs/kb/ru.md", Title: "Кэш токенов", Status: "active", Body: "Используйте быстрый кэш для проверки прав."},
	}
	hitsCache := SearchBM25("cache", notes, nil, 5)
	if len(hitsCache) == 0 || hitsCache[0].Note.ID != "cache-note" {
		t.Fatalf("expected BM25 'cache' to hit 'Caching Layer', got %+v", hitsCache)
	}

	// 2. Cyrillic / Unicode rune-length preservation (3-rune word "кэш" must not be stripped/corrupted!)
	ruToks := tokenizeBM25("быстрый кэш прав")
	if !slices.Contains(ruToks, "кэш") {
		t.Fatalf("expected Cyrillic token 'кэш' preserved in tokenizeBM25, got %v", ruToks)
	}
	hitsRu := SearchBM25("кэш", notes, nil, 5)
	if len(hitsRu) == 0 || hitsRu[0].Note.ID != "ru-note" {
		t.Fatalf("expected BM25 Cyrillic 'кэш' to hit ru-note, got %+v", hitsRu)
	}

	// 3. Whole-identifier indexing: `SymbolBlastRadius` indexes subtokens AND `symbolblastradius`!
	idToks := tokenizeBM25("SymbolBlastRadius")
	if !slices.Contains(idToks, "symbolblastradius") || !slices.Contains(idToks, "symbol") || !slices.Contains(idToks, "blast") {
		t.Fatalf("expected both split subtokens and full joined identifier, got %v", idToks)
	}
	hitsIdent := SearchBM25("symbolblastradius", notes, nil, 5)
	if len(hitsIdent) == 0 || hitsIdent[0].Note.ID != "cache-note" {
		t.Fatalf("expected exact identifier query 'symbolblastradius' to match SymbolBlastRadius, got %+v", hitsIdent)
	}
}

func TestWave37_StringAwareNormalizeSignatureAndDuplicateKBIDs(t *testing.T) {
	// String-aware comment stripping & findMatchingParen: defaults with `#`, `//`, and `)` MUST NOT break!
	sigA := `def format_line(items: list[str], sep: str = ")", prefix: str = "#", url: str = "https://example.com") -> str:`
	sigB := `def format_line(vals: list[str], delim: str = ")", head: str = "#", endpoint: str = "https://example.com") -> str: # trailing comment`
	normA := NormalizeTypeOnlySignature(sigA)
	normB := NormalizeTypeOnlySignature(sigB)
	if normA != normB {
		t.Fatalf("expected identical normalized signatures across param renames with string defaults:\n  A=%q\n  B=%q", normA, normB)
	}
	if !slices.Contains([]string{normA}, `def format_line(list[str], str, str, str) -> str:`) {
		t.Fatalf("unexpected normalized signature (string default corrupted paren/comment parsing): %q", normA)
	}

	// MF-5: Stemmed whole-identifier token (`GraphCache` -> `graphcach`) matches lowercase query `"graphcache"`!
	notesComp := []model.KBNote{
		{ID: "gc", File: "docs/kb/gc.md", Title: "GraphCache design", Status: "active", Body: "GraphCache invalidation."},
	}
	if h := SearchBM25("graphcache", notesComp, nil, 5); len(h) == 0 || h[0].Note.ID != "gc" {
		t.Fatalf("expected lowercase 'graphcache' to hit GraphCache via stemmed compound token, got %+v", h)
	}

	// MF-6: TS/JS `#private` methods & Python triple-quoted strings with embedded quotes/parens/hashes!
	tsPriv := NormalizeTypeOnlySignature(`async #fetchUser(id: string): Promise<User>`)
	if !slices.Contains([]string{tsPriv}, `async #fetchUser(string): Promise<User>`) {
		t.Fatalf("TS #private method wiped by comment stripper: %q", tsPriv)
	}
	pyTriple := NormalizeTypeOnlySignature(`def greet(msg: str = """say "hi" ) # x""") -> str:`)
	if pyTriple != `def greet(str) -> str:` {
		t.Fatalf("Python triple-quoted default corrupted NormalizeTypeOnlySignature: %q", pyTriple)
	}

	// Duplicate KB IDs diagnostic
	dups := FindDuplicateKBIDs([]model.KBNote{
		{ID: "Auth-Rules", File: "docs/kb/a.md"},
		{ID: "auth-rules", File: "docs/kb/b.md"},
		{ID: "unique-id", File: "docs/kb/c.md"},
	})
	if len(dups) != 1 || len(dups["auth-rules"]) != 2 {
		t.Fatalf("expected duplicate id 'auth-rules' across 2 files, got %+v", dups)
	}

	// Concurrent AppendMemoryRecord safety via Layer-0 WithFileLock
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, _ = AppendMemoryRecord(dir, model.MemoryRecord{
				Kind:  "invariant",
				Scope: "pkg/a/**",
				Text:  "Concurrent memory invariant #" + string(rune('A'+idx)),
			})
		}(i)
	}
	wg.Wait()
	recs := LoadMemoryRecords(dir)
	if len(recs) != 8 {
		t.Fatalf("expected all 8 concurrent memory appends preserved cleanly, got %d", len(recs))
	}
}
