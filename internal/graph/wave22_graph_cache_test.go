package graph

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
)

func TestWave22_GraphCacheGoldenEquivalenceAndInvalidation(t *testing.T) {
	repoDir := t.TempDir()
	cacheDir := filepath.Join(repoDir, ".git", "loup")
	_ = os.MkdirAll(filepath.Join(repoDir, "pkg", "core"), 0o755)
	_ = os.MkdirAll(filepath.Join(repoDir, "pkg", "api"), 0o755)
	_ = os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/cachetest\n\ngo 1.24\n"), 0o644)

	coreSrc := []byte("package core\n\nfunc Compute(x int) int { return x + 1 }\n")
	apiSrc := []byte("package api\n\nimport \"example.com/cachetest/pkg/core\"\n\nfunc Handle(x int) int { return core.Compute(x) }\n")
	testSrc := []byte("package api\n\nimport \"testing\"\n\nfunc TestHandle(t *testing.T) { _ = Handle(1) }\n")

	p := astcore.NewParser()
	fCore, _ := p.ParseFile("pkg/core/core.go", coreSrc)
	fAPI, _ := p.ParseFile("pkg/api/api.go", apiSrc)
	fTest, _ := p.ParseFile("pkg/api/api_test.go", testSrc)
	files := []*astcore.FileFacts{fCore, fAPI, fTest}

	cfg := config.Default()
	fp := ComputeGraphFingerprint(repoDir, "spec1", "deadbeef", files, &cfg)
	fresh := Build(repoDir, files)
	if err := SaveGraphCache(cacheDir, fp, fresh); err != nil {
		t.Fatalf("SaveGraphCache failed: %v", err)
	}

	loaded, ok := LoadGraphCache(cacheDir, fp, repoDir, files)
	if !ok || loaded == nil {
		t.Fatalf("expected cache hit for matching fingerprint %s", fp)
	}

	// Golden equivalence checks across CSR, symbol edges, test callers, domains, and lazy resolver!
	if !slices.Equal(fresh.BlastRadius([]string{"pkg/core/core.go"}, 2), loaded.BlastRadius([]string{"pkg/core/core.go"}, 2)) {
		t.Fatalf("BlastRadius mismatch: fresh=%v loaded=%v", fresh.BlastRadius([]string{"pkg/core/core.go"}, 2), loaded.BlastRadius([]string{"pkg/core/core.go"}, 2))
	}
	if !slices.Equal(fresh.SymbolBlastRadius([]string{"pkg/core/core.go"}, 2), loaded.SymbolBlastRadius([]string{"pkg/core/core.go"}, 2)) {
		t.Fatalf("SymbolBlastRadius mismatch: fresh=%v loaded=%v", fresh.SymbolBlastRadius([]string{"pkg/core/core.go"}, 2), loaded.SymbolBlastRadius([]string{"pkg/core/core.go"}, 2))
	}
	if !slices.Equal(fresh.SymbolTestDependents("pkg/api/api.go"), loaded.SymbolTestDependents("pkg/api/api.go")) {
		t.Fatalf("SymbolTestDependents mismatch: fresh=%v loaded=%v", fresh.SymbolTestDependents("pkg/api/api.go"), loaded.SymbolTestDependents("pkg/api/api.go"))
	}
	if !slices.Equal(fresh.ResolveImportFiles("pkg/api/api.go", astcore.LangGo, "example.com/cachetest/pkg/core"), loaded.ResolveImportFiles("pkg/api/api.go", astcore.LangGo, "example.com/cachetest/pkg/core")) {
		t.Fatalf("ResolveImportFiles mismatch on cached graph")
	}

	// Manifest edit (go.mod) MUST invalidate fingerprint!
	_ = os.WriteFile(filepath.Join(repoDir, "go.mod"), []byte("module example.com/renamed\n\ngo 1.24\n"), 0o644)
	fpAfterManifest := ComputeGraphFingerprint(repoDir, "spec1", "deadbeef", files, &cfg)
	if fpAfterManifest == fp {
		t.Fatalf("expected go.mod edit to invalidate GraphFingerprint")
	}
	if _, hit := LoadGraphCache(cacheDir, fpAfterManifest, repoDir, files); hit {
		t.Fatalf("expected cache miss after go.mod manifest edit")
	}
}
