package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave27_LeanCtxAndMemoryBodyHashParity(t *testing.T) {
	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, "src", "billing"), 0o755)

	tsClass := `export class PaymentProcessor {
  private readonly apiKey: string;
  charge(cents: number): boolean {
    return cents > 0;
  }
}
`
	_ = os.WriteFile(filepath.Join(tmp, "src", "billing", "processor.ts"), []byte(tsClass), 0o644)
	helperSrc := `export function unrelatedAlpha(): number { return 1; }
`
	_ = os.WriteFile(filepath.Join(tmp, "src", "billing", "other.ts"), []byte(helperSrc), 0o644)

	p := astcore.NewParser()
	fProc, _ := p.ParseFile("src/billing/processor.ts", []byte(tsClass))
	fOther, _ := p.ParseFile("src/billing/other.ts", []byte(helperSrc))
	files := []*astcore.FileFacts{fProc, fOther}
	g := graph.Build(tmp, files)

	// 1. Skeleton must NOT duplicate method `charge(...)` inside lazy class members when methodsByParent already prints it!
	out := ContextSliceWithOptions(tmp, g, files, []string{"src/billing/processor.ts", "src/billing/other.ts"}, "src/billing/processor.ts", ContextOptions{
		BudgetTokens: 2000,
		DocsPreloaded: true,
	})
	if strings.Count(out, "charge(cents: number)") > 1 {
		t.Fatalf("expected method charge() NOT to be duplicated in lazy class members + methodsByParent:\n%s", out)
	}
	if !strings.Contains(out, "private readonly apiKey: string;") {
		t.Fatalf("expected class field apiKey to still appear in lazy class members:\n%s", out)
	}
	// Sibling helper in same directory with 0 symbol/signature overlap must NOT self-match on directory path "billing"!
	if strings.Contains(out, "unrelatedAlpha") {
		t.Fatalf("expected unrelatedAlpha NOT to match purely via directory path 'billing':\n%s", out)
	}

	// 2. `--diff` mode must omit [Reusable Domain Helpers] when --task is empty!
	diffOut := ContextSliceWithOptions(tmp, g, files, []string{"src/billing/processor.ts", "src/billing/other.ts"}, "src/billing/processor.ts", ContextOptions{
		BudgetTokens:  2000,
		DiffMode:      true,
		DocsPreloaded: true,
	})
	if strings.Contains(diffOut, "[Reusable Domain Helpers]") {
		t.Fatalf("expected [Reusable Domain Helpers] omitted in --diff mode without --task:\n%s", diffOut)
	}

	// 3. Memory body-hash drift parity, fresh-before-stale ordering, rename hint, and duplicate anchor merge!
	goV1 := "package billing\nfunc CalcTax(v int) int { return v * 10 }\nfunc KeepOk() int { return 1 }\n"
	goPath := filepath.Join(tmp, "internal", "billing", "tax.go")
	_ = os.MkdirAll(filepath.Dir(goPath), 0o755)
	_ = os.WriteFile(goPath, []byte(goV1), 0o644)
	ffV1, _ := p.ParseFile("internal/billing/tax.go", []byte(goV1))
	rawFn := func(rel string) []byte {
		b, _ := os.ReadFile(filepath.Join(tmp, filepath.FromSlash(rel)))
		return b
	}
	sigH, _ := docindex.ComputeAnchorHashes([]string{"internal/billing/tax.go#CalcTax", "internal/billing/tax.go#KeepOk"}, []*astcore.FileFacts{ffV1})
	bodyH := docindex.ComputeAnchorBodyHashes([]string{"internal/billing/tax.go#CalcTax", "internal/billing/tax.go#KeepOk"}, []*astcore.FileFacts{ffV1}, rawFn)

	// Duplicate AppendMemoryRecord must merge new anchor!
	r1, dup1, err := docindex.AppendMemoryRecord(tmp, model.MemoryRecord{
		Kind:         "invariant",
		Scope:        "internal/billing/tax.go",
		Text:         "Tax rate must stay deterministic",
		Anchors:      []string{"internal/billing/tax.go#CalcTax"},
		AnchorHashes: map[string]string{"internal/billing/tax.go#CalcTax": sigH["internal/billing/tax.go#CalcTax"]},
	})
	if err != nil || dup1 {
		t.Fatalf("first append failed: rec=%+v dup=%v err=%v", r1, dup1, err)
	}
	r2, dup2, err := docindex.AppendMemoryRecord(tmp, model.MemoryRecord{
		Kind:             "invariant",
		Scope:            "internal/billing/tax.go",
		Text:             "Tax rate must stay deterministic",
		Anchors:          []string{"internal/billing/tax.go#KeepOk"},
		AnchorHashes:     map[string]string{"internal/billing/tax.go#KeepOk": sigH["internal/billing/tax.go#KeepOk"]},
		AnchorBodyHashes: map[string]string{"internal/billing/tax.go#KeepOk": bodyH["internal/billing/tax.go#KeepOk"]},
	})
	if err != nil || !dup2 || len(r2.Anchors) != 2 {
		t.Fatalf("expected duplicate AppendMemoryRecord to merge new anchor (2 total), got rec=%+v dup=%v err=%v", r2, dup2, err)
	}

	// Mutate CalcTax body (signature unchanged!) and rename OldTax -> CalcTaxV2 check:
	goV2 := "package billing\nfunc CalcTax(v int) int { return v * 20 }\nfunc KeepOk() int { return 1 }\n"
	_ = os.WriteFile(goPath, []byte(goV2), 0o644)
	ffV2, _ := p.ParseFile("internal/billing/tax.go", []byte(goV2))
	staleRec := model.MemoryRecord{
		ID:               "m-stale",
		Kind:             "invariant",
		Scope:            "internal/billing/tax.go",
		Text:             "Stale body invariant",
		Anchors:          []string{"internal/billing/tax.go#CalcTax"},
		AnchorHashes:     map[string]string{"internal/billing/tax.go#CalcTax": sigH["internal/billing/tax.go#CalcTax"]},
		AnchorBodyHashes: map[string]string{"internal/billing/tax.go#CalcTax": bodyH["internal/billing/tax.go#CalcTax"]},
	}
	freshRec := model.MemoryRecord{
		ID:               "m-fresh",
		Kind:             "invariant",
		Scope:            "internal/billing/tax.go",
		Text:             "Fresh invariant stays first",
		Anchors:          []string{"internal/billing/tax.go#KeepOk"},
		AnchorHashes:     map[string]string{"internal/billing/tax.go#KeepOk": sigH["internal/billing/tax.go#KeepOk"]},
		AnchorBodyHashes: map[string]string{"internal/billing/tax.go#KeepOk": bodyH["internal/billing/tax.go#KeepOk"]},
	}
	ctxMem := ContextSliceWithOptions(tmp, nil, []*astcore.FileFacts{ffV2}, []string{"internal/billing/tax.go"}, "internal/billing/tax.go", ContextOptions{
		BudgetTokens:  2000,
		DocsPreloaded: true,
		MemoryRecords: []model.MemoryRecord{staleRec, freshRec},
	})
	freshPos := strings.Index(ctxMem, "Fresh invariant stays first")
	stalePos := strings.Index(ctxMem, "Stale body invariant")
	if freshPos < 0 || stalePos < 0 || freshPos > stalePos {
		t.Fatalf("expected fresh memory sorted BEFORE stale body-drifted memory:\n%s", ctxMem)
	}
	if !strings.Contains(ctxMem, "implementation changed (signature unchanged)") {
		t.Fatalf("expected explicit body-drift reason in ctx output:\n%s", ctxMem)
	}

	// Missing symbol with identical body hash -> possible rename hint!
	goV3 := "package billing\nfunc CalcTaxRenamed(v int) int { return v * 10 }\n"
	_ = os.WriteFile(goPath, []byte(goV3), 0o644)
	ffV3, _ := p.ParseFile("internal/billing/tax.go", []byte(goV3))
	isStale, reason := docindex.MemoryAnchorDriftStatusWithRaw(staleRec, map[string]*astcore.FileFacts{"internal/billing/tax.go": ffV3}, rawFn)
	if !isStale || !strings.Contains(reason, "possible rename: internal/billing/tax.go#CalcTaxRenamed") {
		t.Fatalf("expected possible rename hint for renamed symbol, got stale=%v reason=%q", isStale, reason)
	}
}
