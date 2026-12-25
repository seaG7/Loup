package verify

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

func TestWave11KBExactLinesSuggestionsAndAnchors(t *testing.T) {
	noteBody := "---\nid: billing-inv\nstatus: active\napplies_to:\n  paths:\n    - internal/old/billing.go\n  symbols:\n    - internal/billing/pay.go#ChargeUserx\n  routes:\n    - POST /v1/chargx\n  tables:\n    - invoicex\n  env:\n    - STRIPE_KEZ\n---\n# Billing\nSee [[auth-notex]].\n"
	notes := []model.KBNote{
		{
			ID:              "billing-inv",
			File:            "docs/kb/billing.md",
			Status:          "active",
			ExplicitApplies: true,
			AppliesPaths:    []string{"internal/old/billing.go"},
			AppliesSyms:     []string{"internal/billing/pay.go#ChargeUserx"},
			AppliesRoutes:   []string{"POST /v1/chargx"},
			AppliesTables:   []string{"invoicex"},
			AppliesEnv:      []string{"STRIPE_KEZ"},
			Links:           []string{"auth-notex"},
			Body:            noteBody,
		},
		{
			ID:     "auth-note",
			File:   "docs/kb/auth.md",
			Status: "active",
		},
	}
	files := []*astcore.FileFacts{
		{
			Path: "internal/billing/billing.go",
			Lang: astcore.LangGo,
		},
		{
			Path:    "internal/billing/pay.go",
			Lang:    astcore.LangGo,
			Symbols: []astcore.SymbolDecl{{Name: "ChargeUser", Kind: "func", Exported: true}},
			Routes:  []astcore.RouteDecl{{Method: "POST", Path: "/v1/charge"}},
			Tables:  []astcore.TableDecl{{Name: "invoices"}},
			EnvKeys: []string{"STRIPE_KEY"},
		},
	}

	fs := CheckKBIntegrity(notes, files, []string{"internal/billing/billing.go", "internal/billing/pay.go"}, nil)
	byRule := make(map[string]model.Finding)
	for _, f := range fs {
		byRule[f.RuleID] = f
	}

	if f, ok := byRule["KB_BROKEN_PATH_LINK"]; !ok || f.Line != 6 || !strings.Contains(f.FixHint, "internal/billing/billing.go") {
		t.Fatalf("expected KB_BROKEN_PATH_LINK at line 6 with basename suggestion, got %+v", f)
	}
	if f, ok := byRule["KB_BROKEN_SYMBOL_LINK"]; !ok || f.Line != 8 || !strings.Contains(f.FixHint, "ChargeUser") {
		t.Fatalf("expected KB_BROKEN_SYMBOL_LINK at line 8 with closest symbol suggestion, got %+v", f)
	}
	if f, ok := byRule["KB_BROKEN_ROUTE_LINK"]; !ok || f.Line != 10 || !strings.Contains(f.FixHint, "/v1/charge") {
		t.Fatalf("expected KB_BROKEN_ROUTE_LINK at line 10 with suggestion, got %+v", f)
	}
	if f, ok := byRule["KB_BROKEN_TABLE_LINK"]; !ok || f.Line != 12 || !strings.Contains(f.FixHint, "invoices") {
		t.Fatalf("expected KB_BROKEN_TABLE_LINK at line 12 with suggestion, got %+v", f)
	}
	if f, ok := byRule["KB_BROKEN_ENV_LINK"]; !ok || f.Line != 14 || !strings.Contains(f.FixHint, "STRIPE_KEY") {
		t.Fatalf("expected KB_BROKEN_ENV_LINK at line 14 with suggestion, got %+v", f)
	}
	if f, ok := byRule["KB_BROKEN_WIKILINK"]; !ok || f.Line != 17 || !strings.Contains(f.FixHint, "auth-note") {
		t.Fatalf("expected KB_BROKEN_WIKILINK at line 17 with closest wikilink suggestion, got %+v", f)
	}
}

func TestWave11AstGrepDiffScopingAndPolyglotTestCommands(t *testing.T) {
	raw := []model.Finding{
		{RuleID: "ASTGREP:no-eval", File: "src/app.ts", Line: 5},
		{RuleID: "ASTGREP:no-eval", File: "src/app.ts", Line: 42},
		{RuleID: "AST_GREP_MISSING", File: ".loup/sg-rules", Line: 1},
	}
	filtered := rules.FilterFindingsByLines(raw, map[string]map[int]bool{
		"src/app.ts": {42: true},
	})
	if len(filtered) != 2 || filtered[0].Line != 42 || filtered[1].RuleID != "AST_GREP_MISSING" {
		t.Fatalf("expected only line 42 + AST_GREP_MISSING kept, got %+v", filtered)
	}

	cmds := graph.InferTestCommands("", []string{
		"src/test/java/com/acme/OrderTest.java",
		"Tests/BillingTests.cs",
		"spec/auth_spec.rb",
		"tests/PaymentTest.php",
	})
	joined := strings.Join(cmds, "\n")
	for _, want := range []string{"mvn test -Dtest=OrderTest", "dotnet test --filter"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected polyglot test command %q in:\n%s", want, joined)
		}
	}
	for _, cut := range []string{"rspec", "phpunit"} {
		if strings.Contains(joined, cut) {
			t.Errorf("Tier-3 runner %q should not be emitted after Wave 4 slim cuts:\n%s", cut, joined)
		}
	}
}
