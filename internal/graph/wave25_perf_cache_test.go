package graph

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

func TestWave25_PruneHysteresisRetainsPriorOIDsWithoutThrash(t *testing.T) {
	c := &FactsCache{ByContentKey: make(map[string]*astcore.FileFacts)}
	active := make(map[string]bool)
	for i := range 200 {
		k := "oid:src/f" + strconv.Itoa(i) + ".go:aaaa" + strconv.Itoa(i)
		c.ByContentKey[k] = &astcore.FileFacts{Path: "src/f" + strconv.Itoa(i) + ".go"}
		active[k] = true
	}
	// Add 150 inactive prior-gen OID entries + 200 inactive dirty SHA-256 entries -> total 550 > 200+256=456
	for i := range 150 {
		k := "oid:src/old" + strconv.Itoa(i) + ".go:bbbb" + strconv.Itoa(i)
		c.ByContentKey[k] = &astcore.FileFacts{Path: "src/old" + strconv.Itoa(i) + ".go"}
	}
	for i := range 200 {
		k := "src/dirty" + strconv.Itoa(i) + ".go:deadbeef" + strconv.Itoa(i)
		c.ByContentKey[k] = &astcore.FileFacts{Path: "src/dirty" + strconv.Itoa(i) + ".go"}
	}

	c.PruneHysteresis(active)

	// Target low-water is 200 + 256/2 = 328: all 200 active + ~128 prior OIDs kept, ALL 200 dirty keys evicted first!
	if len(c.ByContentKey) > 328 {
		t.Fatalf("expected PruneHysteresis to trim to lowWater <= 328, got %d", len(c.ByContentKey))
	}
	for k := range active {
		if _, ok := c.ByContentKey[k]; !ok {
			t.Fatalf("active key %s unexpectedly evicted", k)
		}
	}
	priorOIDsKept := 0
	for k := range c.ByContentKey {
		if !active[k] {
			if len(k) < 4 || k[:4] != "oid:" {
				t.Fatalf("expected dirty non-oid key %s to be evicted before oid keys", k)
			}
			priorOIDsKept++
		}
	}
	if priorOIDsKept < 100 {
		t.Fatalf("expected >=100 prior-gen OID entries retained for HEAD~1 hits, got %d", priorOIDsKept)
	}
}

func TestWave25_GraphFingerprintSnapshotAndGitignoredGoWork(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	files := []*astcore.FileFacts{{Path: "main.go", Lang: astcore.LangGo, Package: "main"}}
	working := []string{"go.mod", "main.go"}
	oids := map[string]string{"go.mod": "1111111111111111111111111111111111111111"}
	dirty := map[string]bool{}

	// 1. Without SCIP files, changing HEAD SHA MUST NOT invalidate graph fingerprint!
	fp1 := ComputeGraphFingerprintWithSnapshot(dir, "spec1", "aaaa1111aaaa1111", files, &cfg, working, oids, dirty)
	fp2 := ComputeGraphFingerprintWithSnapshot(dir, "spec1", "bbbb2222bbbb2222", files, &cfg, working, oids, dirty)
	if fp1 != fp2 {
		t.Fatalf("expected graph fingerprint without SCIP to stay stable across HEAD SHA changes (%s != %s)", fp1, fp2)
	}

	// 2. Adding an untracked/gitignored root `go.work` MUST invalidate the snapshot fingerprint!
	if err := os.WriteFile(filepath.Join(dir, "go.work"), []byte("go 1.24\nuse .\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp3 := ComputeGraphFingerprintWithSnapshot(dir, "spec1", "bbbb2222bbbb2222", files, &cfg, working, oids, dirty)
	if fp3 == fp2 {
		t.Fatalf("expected gitignored root go.work creation to invalidate graph fingerprint")
	}
}

func TestWave25_WalkManifestDirsBFSNoStarvation(t *testing.T) {
	dir := t.TempDir()
	// Create 600 deep directories under `a_deep/` and one sibling workspace `z_pkg/tsconfig.json` at depth 1.
	for i := range 600 {
		sub := filepath.Join(dir, "a_deep", "d"+strconv.Itoa(i), "leaf")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "z_pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	foundZ := false
	walkManifestDirs(dir, 6, func(relDir string) {
		if relDir == "z_pkg" {
			foundZ = true
		}
	})
	if !foundZ {
		t.Fatalf("expected BFS walkManifestDirs to visit sibling depth-1 `z_pkg` without starvation by `a_deep`")
	}
}
