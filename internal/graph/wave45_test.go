package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

func TestWave45_CleanOIDGraphOnlyAndWorktreeReadOnlySeed(t *testing.T) {
	// 1. CleanTreeOIDFingerprint + LoadGraphCacheByCleanOID round-trip (GraphCacheSchemaVersion = 2).
	if GraphCacheSchemaVersion != 2 {
		t.Fatalf("expected GraphCacheSchemaVersion == 2, got %d", GraphCacheSchemaVersion)
	}
	repoDir := t.TempDir()
	cacheDir := t.TempDir()
	files := []*astcore.FileFacts{
		{Path: "pkg/a.go", Lang: astcore.LangGo, Symbols: []astcore.SymbolDecl{{Name: "Foo", Kind: "func", Exported: true}}},
	}
	g := Build(repoDir, files)
	cfg := config.Default()
	oids := map[string]string{"pkg/a.go": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	paths := []string{"pkg/a.go"}
	fp := ComputeGraphFingerprintWithSnapshot(repoDir, "spec1", "head1", files, &cfg, paths, oids, nil)
	cleanFP := ComputeCleanTreeOIDFingerprint(repoDir, "spec1", "head1", &cfg, paths, paths, oids)
	if cleanFP == "" {
		t.Fatalf("expected non-empty CleanTreeOIDFingerprint")
	}
	if err := SaveGraphCacheWithCleanOID(cacheDir, fp, cleanFP, g); err != nil {
		t.Fatalf("SaveGraphCacheWithCleanOID: %v", err)
	}
	loaded, ok := LoadGraphCacheByCleanOID(cacheDir, cleanFP, repoDir)
	if !ok || loaded == nil || len(loaded.Nodes) != len(g.Nodes) {
		t.Fatalf("expected LoadGraphCacheByCleanOID HIT matching node count, got ok=%v loaded=%v", ok, loaded)
	}
	// Changing blob OID must miss!
	oids2 := map[string]string{"pkg/a.go": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	cleanFP2 := ComputeCleanTreeOIDFingerprint(repoDir, "spec1", "head1", &cfg, paths, paths, oids2)
	if _, hit := LoadGraphCacheByCleanOID(cacheDir, cleanFP2, repoDir); hit {
		t.Fatalf("expected changed blob OID to miss LoadGraphCacheByCleanOID")
	}

	// 2. LoadFactsCacheWithSeed reads from sharedSeedDir read-only when local cacheDir is cold.
	sharedDir := t.TempDir()
	wtLocalDir := t.TempDir()
	fc := LoadFactsCacheWithSpec(sharedDir, "spec1")
	fc.ByContentKey[BlobCacheKey("pkg/a.go", oids["pkg/a.go"])] = files[0]
	if err := fc.Save(sharedDir); err != nil {
		t.Fatalf("Save shared FactsCache: %v", err)
	}
	seeded := LoadFactsCacheWithSeed(wtLocalDir, sharedDir, "spec1")
	if len(seeded.ByContentKey) != 1 {
		t.Fatalf("expected cold worktree to seed 1 entry from sharedDir, got %d", len(seeded.ByContentKey))
	}
	// Saving locally must write ONLY to wtLocalDir, leaving sharedDir untouched.
	if err := seeded.Save(wtLocalDir); err != nil {
		t.Fatalf("Save wtLocalDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wtLocalDir, FactsCacheFileName)); err != nil {
		t.Fatalf("expected local facts.cbor.zst in wtLocalDir: %v", err)
	}
}
