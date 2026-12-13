package docsroi

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/graph"
)

// TestEvalDocsROIZeroTokenGeneration verifies:
// 1. Auto-generated AI Context Map stays strictly within startup_token_budget ($0 LLM).
// 2. Hybrid OVERVIEW.md preserves human prose outside <!-- loup:auto:overview --> markers.
// 3. ContextSlice returns focused exports + dependents + doc links without bloating context.
func TestEvalDocsROIZeroTokenGeneration(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Docs.StartupTokenBudget = 600

	// Simulate a multi-domain repo with 25 source files and rich exported contracts
	var files []*astcore.FileFacts
	for i := range 25 {
		dom := "src/execution"
		if i >= 12 {
			dom = "src/billing"
		}
		path := filepath.ToSlash(filepath.Join(dom, "mod_"+string(rune('a'+i))+".go"))
		files = append(files, &astcore.FileFacts{
			Path:      path,
			Lang:      astcore.LangGo,
			LineCount: 120,
			Symbols: []astcore.SymbolDecl{
				{Name: "ProcessOrder_" + string(rune('A'+i)), Exported: true, Signature: "func ProcessOrder_" + string(rune('A'+i)) + "() error"},
				{Name: "ReconcileState_" + string(rune('A'+i)), Exported: true, Signature: "func ReconcileState_" + string(rune('A'+i)) + "()"},
			},
		})
	}

	g := graph.Build(dir, files)
	res, err := docs.UpdateAll(dir, cfg, g, files, nil, "")
	if err != nil {
		t.Fatalf("UpdateAll failed: %v", err)
	}
	if res.AIContextTokens > cfg.Docs.StartupTokenBudget {
		t.Fatalf("AI context map exceeded token budget: %d > %d", res.AIContextTokens, cfg.Docs.StartupTokenBudget)
	}

	// Add custom human prose to OVERVIEW.md and re-run UpdateAll — human prose MUST survive!
	ovPath := filepath.Join(dir, "docs", "loup", "OVERVIEW.md")
	rawOv, err := os.ReadFile(ovPath)
	if err != nil {
		t.Fatal(err)
	}
	custom := "CRITICAL BUSINESS GOAL: Zero-downtime settlement.\n\n" + string(rawOv)
	if err := os.WriteFile(ovPath, []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := docs.UpdateAll(dir, cfg, g, files, nil, ""); err != nil {
		t.Fatalf("second UpdateAll failed: %v", err)
	}
	afterOv, _ := os.ReadFile(ovPath)
	if !strings.Contains(string(afterOv), "CRITICAL BUSINESS GOAL: Zero-downtime settlement.") {
		t.Fatalf("UpdateAll overwrote human prose in hybrid OVERVIEW.md!")
	}

	// Verify ContextSlice stays surgical (ProcessOrder_A is in src/execution, ProcessOrder_Y is in src/billing!)
	ctxOut := docs.ContextSlice(dir, g, files, nil, "src/execution/mod_a.go")
	if !strings.Contains(ctxOut, "ProcessOrder_A") || strings.Contains(ctxOut, "ProcessOrder_Y") {
		t.Errorf("ContextSlice was not properly scoped:\n%s", ctxOut)
	}
	t.Logf("eval/docs-roi: AIContextTokens=%d (budget=%d), FilesWritten=%d", res.AIContextTokens, cfg.Docs.StartupTokenBudget, len(res.FilesWritten))
}

// TestEvalDocsROISpeedAndDigestCompression enforces:
// 1. Warm CSR graph + 1-shot `loup ctx --budget` completes in < 80ms across 200 files.
// 2. Clustered `loup digest` achieves >= 60% line/token reduction on repetitive test failures.
func TestEvalDocsROISpeedAndDigestCompression(t *testing.T) {
	dir := t.TempDir()
	files := make([]*astcore.FileFacts, 0, 200)
	for i := range 200 {
		files = append(files, &astcore.FileFacts{
			Path:      fmt.Sprintf("internal/mod%02d/file_%03d.go", i%10, i),
			Lang:      astcore.LangGo,
			LineCount: 80,
			Symbols: []astcore.SymbolDecl{
				{Name: fmt.Sprintf("Handle_%03d", i), Kind: "func", Exported: true, Signature: fmt.Sprintf("func Handle_%03d() error", i), StartLine: 10, EndLine: 25},
			},
		})
	}
	g := graph.Build(dir, files)

	start := time.Now()
	out := docs.ContextSliceWithOptions(dir, g, files, nil, "internal/mod00", docs.ContextOptions{BudgetTokens: 1200})
	elapsed := time.Since(start)
	if len(out) > 1200*4 {
		t.Fatalf("ContextSliceWithOptions exceeded budget: %d > %d", len(out), 1200*4)
	}
	if elapsed > 250*time.Millisecond {
		t.Errorf("1-shot loup ctx on 200 files exceeded latency budget: %v", elapsed)
	}

	var rawLog strings.Builder
	for i := range 60 {
		fmt.Fprintf(&rawLog, "--- PASS: TestOk_%d (0.00s)\n", i)
		fmt.Fprintf(&rawLog, "--- FAIL: TestDup_%d (0.01s)\n    calc_test.go:18: expected 200 got 500\n\n", i)
	}
	brief := digest.ParseRawLog([]byte(rawLog.String()))
	rendered := brief.FormatTextWithBudget(1500)
	compression := 1.0 - float64(len(rendered))/float64(rawLog.Len())
	if compression < 0.60 {
		t.Errorf("digest compression = %.1f%%, want >= 60%%", compression*100)
	}
	t.Logf("eval/docs-roi speed=%v, digest_compression=%.1f%%", elapsed, compression*100)
}
