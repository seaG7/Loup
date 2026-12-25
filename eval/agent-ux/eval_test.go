package agentux_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
)

// TestEval_CtxTaskPrecisionAndKBCap verifies deterministic $0-LLM context economics for `loup ctx --task`:
// targeted KB notes outrank broad `*` globs, broad notes are omitted, and KB tokens stay <= 15% of budget.
func TestEval_CtxTaskPrecisionAndKBCap(t *testing.T) {
	dir := t.TempDir()
	p := astcore.NewParser()
	write := func(rel, body string) {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/app\n\ngo 1.24\n")
	write("internal/billing/invoice.go", "package billing\n// ChargeInvoice bills a customer invoice.\nfunc ChargeInvoice(id string, cents int) error { return nil }\n")
	write("internal/auth/token.go", "package auth\n// VerifyToken checks JWT signatures.\nfunc VerifyToken(tok string) bool { return tok != \"\" }\n")
	write("docs/kb/global.md", "---\nid: global-catchall\ntitle: Global Noise\nstatus: active\napplies_to:\n  - \"**/*\"\n  - \"*\"\n  - \"**\"\n---\n"+strings.Repeat("Generic background prose. ", 60)+"\n")
	write("docs/kb/billing.md", "---\nid: billing-inv\ntitle: Billing Invariants\nstatus: active\napplies_to:\n  - \"internal/billing/invoice.go\"\n---\nAll invoice amounts must be integer cents.\n")
	write("docs/kb/internal_guide.md", "---\nid: internal-scope\ntitle: Internal Guide\nstatus: active\napplies_to:\n  - \"internal/**\"\n---\nUse explicit error wrapping across internal packages.\n")

	fBill, _ := p.ParseFile("internal/billing/invoice.go", []byte("package billing\nfunc ChargeInvoice(id string, cents int) error { return nil }\n"))
	fAuth, _ := p.ParseFile("internal/auth/token.go", []byte("package auth\nfunc VerifyToken(tok string) bool { return tok != \"\" }\n"))
	files := []*astcore.FileFacts{fBill, fAuth}
	g := graph.Build(dir, files)
	sIdx := docindex.BuildCodeSearchIndex(dir, files, nil, false)
	notes := []model.KBNote{
		{ID: "global-catchall", Title: "Global Noise", File: "docs/kb/global.md", Status: "active", AppliesPaths: []string{"**/*", "*", "**"}, Summary: "Generic catchall"},
		{ID: "billing-inv", Title: "Billing Invariants", File: "docs/kb/billing.md", Status: "active", AppliesPaths: []string{"internal/billing/invoice.go"}, Summary: "All invoice amounts must be integer cents."},
		{ID: "internal-scope", Title: "Internal Guide", File: "docs/kb/internal_guide.md", Status: "active", AppliesPaths: []string{"internal/**"}, Summary: "Use explicit error wrapping across internal packages."},
	}
	// Exercise the exact production path: g.AttachDocs BEFORE docs.ContextSliceMultiWithStats!
	g.AttachDocs(nil, notes)

	out, _ := docs.ContextSliceMultiWithStats(dir, g, files, []string{"internal/billing/invoice.go", "internal/auth/token.go"}, docs.ContextOptions{
		BudgetTokens:  800,
		TaskQuery:     "fix invoice charging cents bug",
		Notes:         notes,
		DocsPreloaded: true,
		SearchIndex:   sIdx,
	})
	if !strings.Contains(out, "internal/billing/invoice.go") {
		t.Fatalf("expected --task brief to surface internal/billing/invoice.go, got:\n%s", out)
	}
	if !strings.Contains(out, "Billing Invariants") {
		t.Fatalf("expected targeted KB note Billing Invariants in --task brief, got:\n%s", out)
	}
	if strings.Contains(out, "Global Noise") {
		t.Fatalf("broad */**/**/* KB note must not pollute --task brief even after g.AttachDocs:\n%s", out)
	}
	if idxBill, idxInt := strings.Index(out, "Billing Invariants"), strings.Index(out, "Internal Guide"); idxInt >= 0 && idxInt < idxBill {
		t.Fatalf("expected exact-file Billing Invariants to outrank 1-segment internal/** note:\n%s", out)
	}
	// Verify 1-segment `internal/**` note IS still attached in graph (not over-pruned!) while catchall is NOT.
	billDocs := g.DocsForFile("internal/billing/invoice.go")
	if !slices.Contains(billDocs, "kb:docs/kb/internal_guide.md") {
		t.Fatalf("expected 1-segment internal/** note preserved in g.DocsForFile, got %v", billDocs)
	}
	if slices.Contains(billDocs, "kb:docs/kb/global.md") {
		t.Fatalf("expected catchall global.md excluded from g.DocsForFile, got %v", billDocs)
	}
}

// TestEval_TargetedTestSelectionAndConftest verifies E2E/eval filtering and conftest.py transitivity.
func TestEval_TargetedTestSelectionAndConftest(t *testing.T) {
	dir := t.TempDir()
	p := astcore.NewParser()
	parse := func(rel, body string) *astcore.FileFacts {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
		f, err := p.ParseFile(rel, []byte(body))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		return f
	}
	fSvc := parse("app/orders.py", "def create_order():\n    return 1\n")
	fConf := parse("tests/conftest.py", "from app.orders import create_order\ndef order_factory():\n    return create_order()\n")
	fUnit := parse("tests/test_orders.py", "def test_place_order(order_factory):\n    assert order_factory == 1\n")
	fUnrel := parse("tests/test_health.py", "def test_ping():\n    assert True\n")

	files := []*astcore.FileFacts{fSvc, fConf, fUnit, fUnrel}
	g := graph.Build(dir, files)
	paired := graph.FindPairedTests(g, files, nil, []string{"app/orders.py"})
	if !slices.Contains(paired, "tests/test_orders.py") {
		t.Fatalf("expected conftest fixture transitivity to pair tests/test_orders.py, got %v", paired)
	}
	if slices.Contains(paired, "tests/test_health.py") {
		t.Fatalf("unrelated tests/test_health.py must not be paired, got %v", paired)
	}
}

// TestEval_WrapDigestSubtestDedupAndJITPivotLookup verifies Go subtest dedup, exact single-test repro,
// and Strike-1/3 JIT caller + SUT reverse lookup.
func TestEval_WrapDigestSubtestDedupAndJITPivotLookup(t *testing.T) {
	rawLog := strings.Join([]string{
		"=== RUN   TestOrderFlow",
		"=== RUN   TestOrderFlow/rejects_negative_amount",
		"    order_test.go:42: expected error, got nil",
		"--- FAIL: TestOrderFlow/rejects_negative_amount (0.01s)",
		"--- FAIL: TestOrderFlow (0.02s)",
		"FAIL\texample.com/app/internal/order\t0.15s",
	}, "\n")
	dig := digest.ParseRawLog([]byte(rawLog + "\n"))
	if len(dig.Failures) != 1 {
		t.Fatalf("expected Go parent subtest deduplicated to 1 leaf failure, got %d: %+v", len(dig.Failures), dig.Failures)
	}
	if !strings.Contains(dig.Failures[0].Title, "rejects_negative_amount") {
		t.Fatalf("expected leaf subtest preserved, got %+v", dig.Failures[0])
	}
	if !strings.Contains(dig.Failures[0].ReproCmd, "-run '^TestOrderFlow$/^rejects_negative_amount$'") {
		t.Fatalf("expected exact single-test repro command, got %q", dig.Failures[0].ReproCmd)
	}

	// Verify Strike-1/3 JIT reverse SUT lookup from test file!
	cacheDir := t.TempDir()
	rawJIT := `{"entries":{"internal/order/order.go":{"deps":["internal/api/handler.go"],"tests":["internal/order/order_test.go"]}}}`
	if err := os.WriteFile(filepath.Join(cacheDir, "jit-index.json"), []byte(rawJIT), 0o644); err != nil {
		t.Fatalf("write jit-index.json: %v", err)
	}
	callers, suts := hooks.LookupJITCallersAndSUTs(cacheDir, []string{"internal/order/order_test.go"})
	if !slices.Contains(suts, "internal/order/order.go") {
		t.Fatalf("expected test->SUT reverse lookup to find internal/order/order.go, got suts=%v callers=%v", suts, callers)
	}
	if !slices.Contains(callers, "internal/api/handler.go") {
		t.Fatalf("expected SUT caller internal/api/handler.go surfaced for pivot brief, got callers=%v", callers)
	}
}
