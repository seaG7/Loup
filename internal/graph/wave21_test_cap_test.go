package graph

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestWave21_PytestTargetedCapPreservesRelevance(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("version = 1\n"), 0o644)

	// 25 paired pytest files (previously dropped to bare `uv run pytest` at >24!) must stay targeted.
	tests25 := make([]string, 0, 25)
	for i := 0; i < 25; i++ {
		tests25 = append(tests25, fmt.Sprintf("tests/test_mod_%02d.py", 25-i))
	}
	specs := InferTestCommandSpecs(dir, tests25)
	if len(specs) != 1 || specs[0].Bin != "uv" {
		t.Fatalf("expected 1 uv pytest spec, got %+v", specs)
	}
	// Args = ["run", "pytest", ...25 files]
	if len(specs[0].Args) != 2+25 {
		t.Fatalf("expected 25 explicit pytest files (not full-suite fallback), got %d args: %v", len(specs[0].Args), specs[0].Args)
	}

	// 50 paired files: must keep top 40 in relevance order (the first 40 passed in), NOT alphabetically dropping high-relevance `test_z_priority.py`!
	tests50 := make([]string, 0, 50)
	tests50 = append(tests50, "tests/test_z_priority.py")
	for i := 0; i < 49; i++ {
		tests50 = append(tests50, fmt.Sprintf("tests/test_a_%02d.py", i))
	}
	specs50 := InferTestCommandSpecs(dir, tests50)
	if len(specs50) != 1 || len(specs50[0].Args) != 2+40 {
		t.Fatalf("expected capped top-40 explicit pytest files, got %d args", len(specs50[0].Args))
	}
	foundPriority := false
	for _, a := range specs50[0].Args {
		if a == "tests/test_z_priority.py" {
			foundPriority = true
		}
	}
	if !foundPriority {
		t.Fatalf("expected highest-relevance test_z_priority.py to survive top-40 cap before alphabetical sort")
	}

	// 90 paired files (> 2*40): falls back to full package suite (`uv run pytest`).
	tests90 := make([]string, 0, 90)
	for i := 0; i < 90; i++ {
		tests90 = append(tests90, fmt.Sprintf("tests/test_big_%03d.py", i))
	}
	specs90 := InferTestCommandSpecs(dir, tests90)
	if len(specs90) != 1 || len(specs90[0].Args) != 2 {
		t.Fatalf("expected >80 paired files to fall back to bare `uv run pytest`, got %v", specs90[0].Args)
	}
}
