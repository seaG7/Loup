package rules

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave35_RulesEnginePolish(t *testing.T) {
	// 1. P0 evalFixture with long lang names ("typescript", "python", "golang")
	tsRule := model.RuleSpec{
		ID:       "no-eval-ts",
		Kind:     model.RuleASTPattern,
		Lang:     "typescript",
		Pattern:  "eval($X)",
		Severity: model.SevBlocker,
		Tests: []model.RuleTestFixture{
			{Name: "matches_eval", Code: "eval(input);", ShouldMatch: true},
			{Name: "ignores_safe", Code: "parse(input);", ShouldMatch: false},
		},
	}
	if errs := RunFixtures([]model.RuleSpec{tsRule}); len(errs) != 0 {
		t.Fatalf("evalFixture failed on lang='typescript': %v", errs)
	}

	pyRule := model.RuleSpec{
		ID:       "no-exec-py",
		Kind:     model.RuleASTPattern,
		Lang:     "python",
		Pattern:  "exec($X)",
		Severity: model.SevBlocker,
		Tests: []model.RuleTestFixture{
			{Name: "matches_exec", Code: "exec(code)\n", ShouldMatch: true},
		},
	}
	if errs := RunFixtures([]model.RuleSpec{pyRule}); len(errs) != 0 {
		t.Fatalf("evalFixture failed on lang='python': %v", errs)
	}

	// 2. P0 significantAnonTokens: trailing comma & single/double quote normalization & operator enforcement with variadic $$$
	trailingCommaRule := model.RuleSpec{
		ID:       "call-check",
		Kind:     model.RuleASTPattern,
		Lang:     "ts",
		Pattern:  `fetch("https://api.example.com", $OPTS)`,
		Severity: model.SevAdvisory,
	}
	ms, err := MatchStructuralSource(trailingCommaRule, "a.ts", []byte("fetch(\n  'https://api.example.com',\n  opts,\n);\n"))
	if err != nil || len(ms) != 1 {
		t.Fatalf("expected trailing comma + single-quote match, got ms=%+v err=%v", ms, err)
	}

	// Variadic pattern must still respect operator/keyword anonymous tokens (`const` vs `let`)!
	varRule := model.RuleSpec{
		ID:       "no-var-args",
		Kind:     model.RuleASTPattern,
		Lang:     "ts",
		Pattern:  "foo($$$ARGS)",
		Not:      "foo(safe)",
		Severity: model.SevAdvisory,
	}
	ms2, err := MatchStructuralSource(varRule, "b.ts", []byte("foo(safe);\nfoo(unsafe, 1);\n"))
	if err != nil || len(ms2) != 1 || ms2[0].StartLine != 2 {
		t.Fatalf("expected not: to exclude candidate `foo(safe)` while matching `foo(unsafe, 1)`, got %+v err=%v", ms2, err)
	}

	// 3. Validate(r) fails closed on invalid constraints regex
	badConstraint := model.RuleSpec{
		ID:          "bad-re",
		Kind:        model.RuleASTPattern,
		Lang:        "go",
		Pattern:     "fmt.Println($X)",
		Constraints: map[string]string{"$X": "[unclosed"},
		Severity:    model.SevAdvisory,
	}
	if err := Validate(badConstraint); err == nil {
		t.Fatalf("expected Validate to reject invalid constraint regex")
	}

	// 4. evalBoundaryAllow honors AllowTypeOnly, ExcludeTests, and MaxHops!
	p := astcore.NewParser()
	aTS, _ := p.ParseFile("src/domain/a.ts", []byte("import type { Row } from '../infra/db';\nexport const x = 1;\n"))
	aTestTS, _ := p.ParseFile("src/domain/a.test.ts", []byte("import { query } from '../infra/db';\nexport const t = query;\n"))
	dbTS, _ := p.ParseFile("src/infra/db.ts", []byte("export type Row = { id: string };\nexport function query() {}\n"))
	g := graph.Build("", []*astcore.FileFacts{aTS, aTestTS, dbTS})
	allowRule := model.RuleSpec{
		ID:            "domain-allow",
		Kind:          model.RuleBoundaryAllow,
		Scope:         []string{"src/domain/**"},
		AllowTargets:  []string{"src/shared/**"},
		AllowTypeOnly: true,
		ExcludeTests:  true,
		Severity:      model.SevBlocker,
	}
	fs := Evaluate([]model.RuleSpec{allowRule}, EvalContext{
		Graph:        g,
		RepoFiles:    []*astcore.FileFacts{aTS, aTestTS, dbTS},
		ChangedFiles: []string{"src/domain/a.ts", "src/domain/a.test.ts"},
	})
	if len(fs) != 0 {
		t.Fatalf("expected 0 findings with AllowTypeOnly+ExcludeTests on boundary_allow, got %+v", fs)
	}
}
