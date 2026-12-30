package docindex

import (
	"slices"
	"testing"
)

func TestWave30_P1A2_SafeStemmerAndUnifiedTokenizer(t *testing.T) {
	pairs := [][2]string{
		{"routes", "route"},
		{"types", "type"},
		{"files", "file"},
		{"rules", "rule"},
		{"caches", "cache"},
		{"nodes", "node"},
		{"edges", "edge"},
		{"matches", "match"},
		{"classes", "class"},
		{"validation", "validate"},
		{"validates", "validate"},
		{"creates", "create"},
		{"updates", "update"},
		{"validating", "validate"},
		{"validated", "validate"},
	}
	for _, pair := range pairs {
		a := stemToken(pair[0])
		b := stemToken(pair[1])
		if a != b {
			t.Fatalf("stemToken mismatch: %q->%q vs %q->%q", pair[0], a, pair[1], b)
		}
	}

	// Unified BM25 tokenizer splits acronyms (`HTTPServer`), stems consistently (incl. silent-e `routes`->`rout`), AND keeps KB technical terms (`go`, `struct`)!
	toks := tokenizeBM25("HTTPServer go struct routes validation")
	for _, want := range []string{"http", "server", "go", "struct", "rout", "validat"} {
		if !slices.Contains(toks, want) {
			t.Fatalf("expected %q in tokenizeBM25 output, got %v", want, toks)
		}
	}
}
