package docs

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave16CtxSignalPriorityCollapseAndBranchHandoff(t *testing.T) {
	p := astcore.NewParser()
	mainFF, _ := p.ParseFile("internal/billing/charge.go", []byte(`package billing
// loup:invariant: Always verify idempotency key before charging.
func ChargeCard(customerID string, cents int64) error { return nil }
`))
	// Add 4 sibling helpers in same domain: `aaaUnrelated` alphabetically first, `VerifyIdempotencyKey` semantically relevant!
	unrelFF, _ := p.ParseFile("internal/billing/aaa_format.go", []byte(`package billing
func FormatReceiptBanner(title string) string { return title }
`))
	relFF, _ := p.ParseFile("internal/billing/zz_charge_guard.go", []byte(`package billing
func ValidateChargeAmount(customerID string, cents int64) bool { return cents > 0 }
`))
	// 4 files in internal/astcore imported by charge.go to verify Go package fan-out collapsing!
	dep1, _ := p.ParseFile("internal/astcore/a.go", []byte("package astcore\nfunc A() {}\n"))
	dep2, _ := p.ParseFile("internal/astcore/b.go", []byte("package astcore\nfunc B() {}\n"))
	dep3, _ := p.ParseFile("internal/astcore/c.go", []byte("package astcore\nfunc C() {}\n"))
	dep4, _ := p.ParseFile("internal/astcore/d.go", []byte("package astcore\nfunc D() {}\n"))
	mainFF.Imports = []astcore.ImportSpec{{Target: "github.com/seaG7/Loup/internal/astcore"}}

	allFiles := []*astcore.FileFacts{mainFF, unrelFF, relFF, dep1, dep2, dep3, dep4}
	g := graph.Build("", allFiles)

	out := ContextSliceMulti("", g, allFiles, nil, ContextOptions{
		BudgetTokens:  1200,
		Targets:       []string{"internal/billing/charge.go"},
		DocsPreloaded: true,
		ActiveRules: []model.RuleSpec{
			{ID: "NO_UI_IN_BILLING", Scope: []string{"internal/billing/**"}, Kind: "boundary_deny", Message: "Keep billing pure"},
		},
		BranchHandoff: []string{
			"Branch `feat/idempotency` vs `main` (2 changed file(s))",
			"Contract `internal/billing/charge.go`: ChargeCard(string) -> ChargeCard(string, int64)",
		},
	})

	// 1. Signal priority: Constraints & Branch Handoff MUST appear BEFORE [File] contracts!
	idxRules := strings.Index(out, "[Active Rules]")
	idxInv := strings.Index(out, "[Invariants & Memory]")
	idxHandoff := strings.Index(out, "[Branch Handoff]")
	idxFile := strings.Index(out, "[File] internal/billing/charge.go")
	if idxRules < 0 || idxInv < 0 || idxHandoff < 0 || idxFile < 0 {
		t.Fatalf("missing expected sections in ctx output:\n%s", out)
	}
	if !(idxRules < idxFile && idxInv < idxFile && idxHandoff < idxFile) {
		t.Fatalf("expected Constraints and Branch Handoff BEFORE [File] contracts (rules=%d inv=%d handoff=%d file=%d):\n%s",
			idxRules, idxInv, idxHandoff, idxFile, out)
	}

	// 2. BM25-ranked Reusable Domain Helpers: ValidateChargeAmount MUST rank before alphabetically earlier FormatReceiptBanner!
	idxGoodHelper := strings.Index(out, "ValidateChargeAmount")
	idxOtherHelper := strings.Index(out, "FormatReceiptBanner")
	if idxGoodHelper < 0 || (idxOtherHelper >= 0 && idxGoodHelper > idxOtherHelper) {
		t.Fatalf("expected BM25 to rank ValidateChargeAmount ahead of FormatReceiptBanner:\n%s", out)
	}

	// 3. Go package fan-out collapsing: internal/astcore/ (4 files)
	collapsed := collapseGoPackageDeps([]string{
		"internal/astcore/a.go", "internal/astcore/b.go", "internal/astcore/c.go", "internal/astcore/d.go",
		"internal/model/model.go",
	})
	joined := strings.Join(collapsed, ", ")
	if !strings.Contains(joined, "internal/astcore/ (4 files)") || !strings.Contains(joined, "internal/model/model.go") {
		t.Fatalf("expected collapsed Go package dep, got: %s", joined)
	}
}
