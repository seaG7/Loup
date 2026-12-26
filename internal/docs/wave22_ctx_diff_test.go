package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave22_CtxDiffHunkScopedAndDeduplicated(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("version = 1\n"), 0o644)

	ff := &astcore.FileFacts{
		Path:      "src/billing.py",
		Lang:      astcore.LangPython,
		LineCount: 2350,
		Symbols: []astcore.SymbolDecl{
			{Name: "UntouchedHeaderClass", Kind: "class", Exported: true, StartLine: 10, EndLine: 80, Signature: "class UntouchedHeaderClass:"},
			{Name: "untouched_helper", Kind: "function", Exported: true, StartLine: 100, EndLine: 200, Signature: "def untouched_helper():"},
			{Name: "process_invoice_batch", Kind: "function", Exported: true, StartLine: 1800, EndLine: 1850, Signature: "def process_invoice_batch(cfg):"},
		},
	}
	testFF := &astcore.FileFacts{
		Path:      "tests/test_billing.py",
		Lang:      astcore.LangPython,
		LineCount: 40,
		Imports:   []astcore.ImportSpec{{Target: "src.billing", Line: 1}},
	}
	files := []*astcore.FileFacts{ff, testFF}
	g := graph.Build(dir, files)

	notes := []model.KBNote{
		{
			File:         ".claude/rules/01-style.md",
			Title:        "Always-loaded Claude Rule",
			Status:       "active",
			Summary:      "Should NEVER be re-injected inline into ctx",
			Body:         "Should NEVER be re-injected inline into ctx",
			AppliesPaths: []string{"src/billing.py"},
		},
		{
			File:         "docs/kb/billing-rounding.md",
			Title:        "Billing Rounding",
			Status:       "active",
			Summary:      "Invoice batch processing must preserve exact currency rounding across ledger entries",
			Body:         "Invoice batch processing must preserve exact currency rounding across ledger entries and refunds.",
			AppliesPaths: []string{"src/billing.py"},
		},
	}

	out := ContextSliceMulti(dir, g, files, []string{"src/billing.py", "tests/test_billing.py"}, ContextOptions{
		BudgetTokens:  1200,
		Targets:       []string{"src/billing.py"},
		DiffMode:      true,
		ChangedLines:  map[string]map[int]bool{"src/billing.py": {1820: true}},
		Notes:         notes,
		DocsPreloaded: true,
	})

	// 1. Hunk-scoped rendering surfaces process_invoice_batch and omits untouched top-of-file symbols!
	if !strings.Contains(out, "process_invoice_batch") {
		t.Fatalf("expected hunk-scoped ctx --diff to include modified symbol process_invoice_batch:\n%s", out)
	}
	if strings.Contains(out, "UntouchedHeaderClass") {
		t.Fatalf("expected hunk-scoped ctx --diff to omit untouched top-of-file UntouchedHeaderClass:\n%s", out)
	}
	// 2. Always-loaded `.claude/rules/*` must NOT be re-injected as `[KB Note]`!
	if strings.Contains(out, "Always-loaded Claude Rule") {
		t.Fatalf("always-loaded .claude/rules/*.md must NOT be re-injected into [KB Note]:\n%s", out)
	}
	// 3. Duplicate `Summary:` prefix matching body must be omitted!
	if strings.Contains(out, "Summary: Invoice batch processing") {
		t.Fatalf("expected duplicate Summary line to be suppressed when body begins with same text:\n%s", out)
	}
	// 4. `[Paired Tests]` must NOT duplicate files already listed in `[Run Tests]`!
	if strings.Contains(out, "[Paired Tests]") && strings.Contains(out, "[Run Tests]") {
		t.Fatalf("expected [Paired Tests] to be deduplicated when [Run Tests] already names the exact test file:\n%s", out)
	}

	// 5. Fallback when diff only touches imports (line 2) must emit exactly ONE `[File]` header!
	outFallback := ContextSliceMulti(dir, g, files, []string{"src/billing.py", "tests/test_billing.py"}, ContextOptions{
		BudgetTokens:  1200,
		Targets:       []string{"src/billing.py"},
		DiffMode:      true,
		ChangedLines:  map[string]map[int]bool{"src/billing.py": {2: true}},
		DocsPreloaded: true,
	})
	if strings.Count(outFallback, "[File] src/billing.py") != 1 {
		t.Fatalf("expected exactly 1 [File] header on hunk-scoped fallback, got:\n%s", outFallback)
	}
}
