package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestV3Block2ArchRulesAndTransitiveWitness(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o644)

	p := astcore.NewParser()
	// A (domain) -> B (mid) -> C (infra). ONLY B changed in this commit!
	aFF, _ := p.ParseFile("internal/domain/order.go", []byte("package domain\nimport \"example.com/app/internal/mid\"\nfunc Order() { mid.Run() }\n"))
	bFF, _ := p.ParseFile("internal/mid/mid.go", []byte("package mid\nimport \"example.com/app/internal/infra\"\nfunc Run() { infra.Save() }\n"))
	cFF, _ := p.ParseFile("internal/infra/db.go", []byte("package infra\nfunc Save() {}\n"))
	deepFF, _ := p.ParseFile("internal/api/handler.go", []byte("package api\nimport \"example.com/app/internal/billing/priv\"\nfunc H() { priv.Secret() }\n"))
	privFF, _ := p.ParseFile("internal/billing/priv/secret.go", []byte("package priv\nfunc Secret() {}\n"))

	all := []*astcore.FileFacts{aFF, bFF, cFF, deepFF, privFF}
	g := graph.Build(dir, all)

	specs := []model.RuleSpec{
		{
			ID:          "no-domain-to-infra",
			Kind:        model.RuleBoundaryDeny,
			Scope:       []string{"internal/domain/**"},
			DenyTargets: []string{"internal/infra/**"},
			MaxHops:     2,
			Severity:    model.SevBlocker,
		},
		{
			ID:       "layered-arch",
			Kind:     model.RuleLayers,
			Layers:   [][]string{{"internal/api/**"}, {"internal/mid/**"}, {"internal/infra/**"}},
			MaxHops:  1,
			Severity: model.SevBlocker,
		},
		{
			ID:       "indep-mods",
			Kind:     model.RuleIndependence,
			Modules:  []string{"internal/domain/**", "internal/mid/**"},
			Severity: model.SevBlocker,
		},
		{
			ID:          "billing-public-api",
			Kind:        model.RulePublicInterface,
			Scope:       []string{"internal/billing/**"},
			Entrypoints: []string{"internal/billing/api.go"},
			Severity:    model.SevBlocker,
		},
	}

	// Only `internal/mid/mid.go` and `internal/api/handler.go` changed!
	// Transitive `no-domain-to-infra` MUST STILL fire on `internal/domain/order.go` with witness chain A -> B -> C!
	findings := Evaluate(specs, EvalContext{
		Graph:        g,
		RepoFiles:    all,
		ChangedFiles: []string{"internal/mid/mid.go", "internal/api/handler.go"},
	})
	var sawTransitive, sawPublic bool
	for _, f := range findings {
		if f.RuleID == "CUSTOM:no-domain-to-infra" && f.File == "internal/domain/order.go" && strings.Contains(f.Evidence, "internal/mid/mid.go") && strings.Contains(f.Evidence, "internal/infra/db.go") && f.Line == 2 {
			sawTransitive = true
		}
		if f.RuleID == "CUSTOM:billing-public-api" && f.File == "internal/api/handler.go" && f.Line == 2 {
			sawPublic = true
		}
	}
	if !sawTransitive {
		t.Fatalf("expected transitive boundary_deny witness A -> B -> C at line 2, got: %+v", findings)
	}
	if !sawPublic {
		t.Fatalf("expected public_interface violation on deep import, got: %+v", findings)
	}
}

func TestV3Block2NativeStructuralEngineAndFailClosed(t *testing.T) {
	// 1. Fail-closed on syntax error pattern!
	badSpec := model.RuleSpec{
		ID:       "bad-pat",
		Kind:     model.RuleASTPattern,
		Lang:     "go",
		Pattern:  "func ((( broken",
		Severity: model.SevBlocker,
	}
	if err := Validate(badSpec); err == nil {
		t.Fatalf("expected Validate to fail closed on invalid CST pattern")
	}

	// 2. Native gotreesitter match with $VAR + $$$ARGS + `fix` -> model.TextEdit (0 external binaries!)
	spec := model.RuleSpec{
		ID:       "no-fmt-print",
		Kind:     model.RuleASTPattern,
		Lang:     "go",
		Scope:    []string{"pkg/**"},
		Pattern:  "fmt.Println($$$ARGS)",
		Fix:      "slog.Info($$$ARGS)",
		Severity: model.SevAdvisory,
		Message:  "Use structured slog instead of fmt.Println",
	}
	if err := Validate(spec); err != nil {
		t.Fatalf("Validate valid ast_pattern failed: %v", err)
	}
	src := []byte("package p\nimport \"fmt\"\nfunc Run() {\n\tfmt.Println(\"hello\", 42)\n}\n")
	findings := Evaluate([]model.RuleSpec{spec}, EvalContext{
		ChangedFiles: []string{"pkg/app.go"},
		RawByPath:    map[string][]byte{"pkg/app.go": src},
	})
	if len(findings) != 1 || findings[0].Fix == nil {
		t.Fatalf("expected 1 structural finding with TextEdit fix, got: %+v", findings)
	}
	if findings[0].Fix.Replacement != `slog.Info("hello", 42)` {
		t.Fatalf("unexpected fix replacement: %q", findings[0].Fix.Replacement)
	}

	// 3. P0-3 Red-Team Regression: anonymous CST operator tokens (`==` vs `!=` vs `+`) MUST be compared verbatim!
	eqSpec := model.RuleSpec{
		ID:       "eq-check",
		Kind:     model.RuleASTPattern,
		Lang:     "go",
		Pattern:  "$A == $B",
		Severity: model.SevAdvisory,
	}
	neqSrc := []byte("package p\nfunc F(a, b int) bool { return a != b }\n")
	if ms, err := MatchStructuralSource(eqSpec, "p.go", neqSrc); err != nil || len(ms) != 0 {
		t.Fatalf("P0-3 regression: `$A == $B` falsely matched `a != b`: ms=%+v err=%v", ms, err)
	}
	eqSrc := []byte("package p\nfunc F(a, b int) bool { return a == b }\n")
	if ms, err := MatchStructuralSource(eqSpec, "p.go", eqSrc); err != nil || len(ms) != 1 {
		t.Fatalf("expected `$A == $B` to match `a == b`, got ms=%+v err=%v", ms, err)
	}
}
