package docindex

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

func TestSpec13E_BatchedOllamaEmbedAndDeadHashPruning(t *testing.T) {
	var batchCalls atomic.Int32
	var totalCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalCalls.Add(1)
		var body struct {
			Input any `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch v := body.Input.(type) {
		case []any:
			batchCalls.Add(1)
			vecs := make([][]float32, len(v))
			for i := range v {
				vecs[i] = []float32{1, 0, 0}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"embeddings": vecs})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"embeddings": [][]float32{{1, 0, 0}}})
		}
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	// Pre-seed cache with a dead hash (999999) that is NOT in idx.Docs -> MUST be pruned!
	_ = saveEmbeddingCache(cacheDir, embeddingCache{
		Model: "nomic-embed-text",
		Vectors: map[uint64][]float32{
			999999: {0.5, 0.5, 0},
		},
	})

	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package p\nfunc Alpha() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "b.go"), []byte("package p\nfunc Beta() {}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repoDir, "c.go"), []byte("package p\nfunc Gamma() {}\n"), 0o644)
	files := []*astcore.FileFacts{
		{Path: "a.go", Lang: "go", Symbols: []astcore.SymbolDecl{{Name: "Alpha", Exported: true}}},
		{Path: "b.go", Lang: "go", Symbols: []astcore.SymbolDecl{{Name: "Beta", Exported: true}}},
		{Path: "c.go", Lang: "go", Symbols: []astcore.SymbolDecl{{Name: "Gamma", Exported: true}}},
	}
	idx := BuildCodeSearchIndex(repoDir, files, nil, true)
	cfg := config.Default()
	cfg.Search.EmbedURL = srv.URL + "/api/embed"
	cfg.Search.EmbedModel = "nomic-embed-text"

	hits := RankByLocalEmbeddings(t.Context(), cfg, cacheDir, idx, files, "alpha", 5)
	if len(hits) != 3 {
		t.Fatalf("expected 3 ranked hits, got %v", hits)
	}
	if batchCalls.Load() != 1 || totalCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 HTTP calls (1 query + 1 batched docs), got total=%d batch=%d", totalCalls.Load(), batchCalls.Load())
	}
	reloaded := loadEmbeddingCache(cacheDir, "nomic-embed-text")
	if _, stillDead := reloaded.Vectors[999999]; stillDead {
		t.Fatalf("expected dead ContentHash 999999 pruned from embeddings cache")
	}
	if len(reloaded.Vectors) != 3 {
		t.Fatalf("expected 3 live vectors persisted, got %d", len(reloaded.Vectors))
	}
}
