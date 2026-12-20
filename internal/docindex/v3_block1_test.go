package docindex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestV3Block1MemoryJSONLAndBM25FTrigramSearch(t *testing.T) {
	dir := t.TempDir()

	// 1. Append typed merge-safe JSONL memories + deduplication + specificity sorting
	r1, dup1, err := AppendMemoryRecord(dir, model.MemoryRecord{Kind: "pitfall", Scope: "*", Text: "Global convention"})
	if err != nil || dup1 || !strings.HasPrefix(r1.ID, "m-") {
		t.Fatalf("AppendMemoryRecord r1 failed: rec=%+v dup=%v err=%v", r1, dup1, err)
	}
	r2, dup2, err := AppendMemoryRecord(dir, model.MemoryRecord{Kind: "invariant", Scope: "internal/cache/store.go", Text: "Windows antivirus locks rename; retry 5ms/15ms"})
	if err != nil || dup2 {
		t.Fatalf("AppendMemoryRecord r2 failed: rec=%+v dup=%v err=%v", r2, dup2, err)
	}
	// Duplicate check
	_, dup3, err := AppendMemoryRecord(dir, model.MemoryRecord{Kind: "invariant", Scope: "internal/cache/store.go", Text: "Windows antivirus locks rename; retry 5ms/15ms"})
	if err != nil || !dup3 {
		t.Fatalf("expected duplicate detection, got dup=%v err=%v", dup3, err)
	}
	// Reject unsafe Bidi prompt injection!
	if _, _, err := AppendMemoryRecord(dir, model.MemoryRecord{Scope: "*", Text: "safe\u202Eevil"}); err == nil {
		t.Fatalf("expected unsafe Bidi rune rejection")
	}

	sorted := SortMemoriesBySpecificity(LoadMemoryRecords(dir))
	if len(sorted) != 2 || sorted[0].Scope != "internal/cache/store.go" {
		t.Fatalf("expected exact-file scope sorted ahead of global `*`, got: %+v", sorted)
	}

	// 2. BM25F + Trigram search over body error strings & memories (persisted in search.cbor.zst!)
	_ = os.MkdirAll(filepath.Join(dir, "internal", "cache"), 0o755)
	code := "package cache\nfunc Persist() error { return errors.New(\"antivirus_lock_retry_exhausted\") }\n"
	_ = os.WriteFile(filepath.Join(dir, "internal", "cache", "store.go"), []byte(code), 0o644)
	p := astcore.NewParser()
	ff, _ := p.ParseFile("internal/cache/store.go", []byte(code))

	cacheDir := filepath.Join(dir, ".git", "loup")
	idx := LoadOrBuildCodeSearchIndex(cacheDir, dir, "digest-v1", []*astcore.FileFacts{ff}, sorted)
	hits := idx.Search("antivirus_lock_retry", 5)
	if len(hits) == 0 || hits[0].Path != "internal/cache/store.go" {
		t.Fatalf("expected trigram/body search to find internal/cache/store.go by error string, got: %+v", hits)
	}
	mHits := idx.SearchMemories("windows antivirus rename", 3)
	if len(mHits) == 0 || mHits[0].ID != r2.ID {
		t.Fatalf("expected SearchMemories to find %s, got: %+v", r2.ID, mHits)
	}
	// Verify disk persistence round-trip
	if _, err := os.Stat(filepath.Join(cacheDir, SearchCacheFileName)); err != nil {
		t.Fatalf("expected search.cbor.zst written to cacheDir: %v", err)
	}

	// Red-Team Regressions: GlassWorm variation selector + ZWJ rejection & missing-trailing-newline JSONL safety!
	if _, _, err := AppendMemoryRecord(dir, model.MemoryRecord{Scope: "*", Text: "ok\U000E0100hidden"}); err == nil {
		t.Fatalf("expected GlassWorm U+E0100 variation selector rejection")
	}
	if _, _, err := AppendMemoryRecord(dir, model.MemoryRecord{Scope: "*", Text: "ok\u200Dzwj"}); err == nil {
		t.Fatalf("expected ZWJ U+200D rejection")
	}
	// Hand-edited JSONL without trailing newline MUST NOT corrupt subsequent append!
	jsonlPath := filepath.Join(dir, ".loup", "memory.jsonl")
	raw, _ := os.ReadFile(jsonlPath)
	_ = os.WriteFile(jsonlPath, []byte(strings.TrimRight(string(raw), "\n")), 0o644)
	if _, _, err := AppendMemoryRecord(dir, model.MemoryRecord{Scope: "pkg/a.go", Text: "After no-trailing-newline edit"}); err != nil {
		t.Fatalf("append after no-newline failed: %v", err)
	}
	if recs := LoadMemoryRecords(dir); len(recs) != 3 {
		t.Fatalf("expected 3 intact memory records after no-newline append, got %d: %+v", len(recs), recs)
	}

	// Domain glossary kind="term" persists cleanly and receives higher BM25 kind boost than convention.
	termRec, dup, err := AppendMemoryRecord(dir, model.MemoryRecord{Kind: "term", Scope: "internal/order/**", Text: "Settlement = post-clearing ledger entry, not initial authorization"})
	if err != nil || dup || termRec.Kind != "term" {
		t.Fatalf("expected kind=term memory record, got rec=%+v dup=%v err=%v", termRec, dup, err)
	}
	if memoryKindBoost("term") <= memoryKindBoost("convention") {
		t.Fatalf("expected term kind boost > convention boost")
	}
}
