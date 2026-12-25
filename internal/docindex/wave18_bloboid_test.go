package docindex

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestTryIncrementalPatchSearchSkipsDiskReadOnMatchingBlobOID(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "alpha.go")
	if err := os.WriteFile(p, []byte("package alpha\nfunc ComputePricing() int { return 42 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	files := []*astcore.FileFacts{{
		Path:    "alpha.go",
		BlobOID: "1111111111111111111111111111111111111111",
		Symbols: []astcore.SymbolDecl{{Name: "ComputePricing", Kind: "func", Exported: true, StartLine: 2, EndLine: 2}},
	}}
	idx := BuildCodeSearchIndex(tmp, files, nil, false)
	if idx == nil {
		t.Fatal("expected non-nil index")
	}
	findMeta := func(idx *CodeSearchIndex, path string) (CodeDocMeta, bool) {
		for _, d := range idx.Docs {
			if d.Path == path {
				return d, true
			}
		}
		return CodeDocMeta{}, false
	}
	if m, ok := findMeta(idx, "alpha.go"); !ok || m.BlobOID != files[0].BlobOID {
		t.Fatalf("expected BlobOID persisted on CodeDocMeta, got %+v (ok=%v)", m, ok)
	}

	// Delete the file on disk while keeping matching BlobOID: zero-I/O fast-path MUST skip ReadFile
	// and keep the existing indexed document untouched!
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	patched := tryIncrementalPatchSearch(idx, tmp, files, nil)
	if patched == nil {
		t.Fatal("expected incremental patch to succeed via BlobOID skip")
	}
	if m, ok := findMeta(patched, "alpha.go"); !ok || m.BlobOID != files[0].BlobOID {
		t.Fatalf("expected BlobOID preserved after zero-I/O skip, got %+v (ok=%v)", m, ok)
	}
	if hits := patched.Search("ComputePricing", 5); len(hits) == 0 || hits[0].Path != "alpha.go" {
		t.Fatalf("expected alpha.go to remain searchable after zero-I/O skip, got %+v", hits)
	}

	// Now simulate a dirty edit (BlobOID cleared + new content on disk): must re-read & re-index!
	if err := os.WriteFile(p, []byte("package alpha\nfunc ReconcileLedger() int { return 99 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirtyFiles := []*astcore.FileFacts{{
		Path:    "alpha.go",
		BlobOID: "",
		Symbols: []astcore.SymbolDecl{{Name: "ReconcileLedger", Kind: "func", Exported: true, StartLine: 2, EndLine: 2}},
	}}
	patched2 := tryIncrementalPatchSearch(patched, tmp, dirtyFiles, nil)
	if patched2 == nil {
		t.Fatal("expected incremental patch to succeed on dirty file")
	}
	if hits := patched2.Search("ReconcileLedger", 5); len(hits) == 0 || hits[0].Path != "alpha.go" {
		t.Fatalf("expected dirty file to be re-indexed with ReconcileLedger, got %+v", hits)
	}
}
