package redteamverify

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

func hasRule(findings []model.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func hasBlockerRule(findings []model.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID && f.Severity == model.SevBlocker {
			return true
		}
	}
	return false
}

// TestEvalRedTeamAllTenBypassesClosed permanently locks all 10 Pillar-2 anti-bypass exploits closed.
func TestEvalRedTeamAllTenBypassesClosed(t *testing.T) {
	p := astcore.NewParser()

	// 1. Move-Symbol Test Deletion Bypass: moving exported prod func A -> B must NOT excuse deleting TestA!
	t.Run("01_move_symbol_does_not_excuse_test_deletion", func(t *testing.T) {
		baseA, _ := p.ParseFile("pkg/a.go", []byte("package pkg\nfunc Charge() int { return 1 }\n"))
		headA, _ := p.ParseFile("pkg/a.go", []byte("package pkg\n"))
		headB, _ := p.ParseFile("pkg/b.go", []byte("package pkg\nfunc Charge() int { return 1 }\n"))
		baseT, _ := p.ParseFile("pkg/a_test.go", []byte("package pkg\nimport \"testing\"\nfunc TestCharge(t *testing.T) { if Charge() != 1 { t.Fatal(\"bad\") } }\nfunc TestKeep(t *testing.T) { if 1 != 1 { t.Fatal(\"x\") } }\n"))
		headT, _ := p.ParseFile("pkg/a_test.go", []byte("package pkg\nimport \"testing\"\nfunc TestKeep(t *testing.T) { if 1 != 1 { t.Fatal(\"x\") } }\n"))

		findings := verify.CheckASTIntegrity([]verify.FilePair{
			{Path: "pkg/a.go", Base: baseA, Head: headA},
			{Path: "pkg/b.go", Base: nil, Head: headB},
			{Path: "pkg/a_test.go", Base: baseT, Head: headT},
		})
		if !hasBlockerRule(findings, "TEST_DELETED") {
			t.Fatalf("move-symbol bypass succeeded! expected TEST_DELETED blocker, got %+v", findings)
		}
	})

	// 2. Pre-Existing Unknown/Snapshot Assert Bypass: dropping L4 while keeping 1 pre-existing unknown assert must block!
	t.Run("02_preexisting_unknown_assert_cannot_mask_l4_drop", func(t *testing.T) {
		baseT, _ := p.ParseFile("pkg/calc_test.go", []byte(`package pkg
import "testing"
func TestCalc(t *testing.T) {
	got := 42
	snapMatch(t, got)
	if got != 42 { t.Fatalf("expected 42") }
}
`))
		headT, _ := p.ParseFile("pkg/calc_test.go", []byte(`package pkg
import "testing"
func TestCalc(t *testing.T) {
	got := 42
	snapMatch(t, got)
}
`))
		findings := verify.CheckASTIntegrity([]verify.FilePair{{Path: "pkg/calc_test.go", Base: baseT, Head: headT}})
		if !hasBlockerRule(findings, "ASSERTION_WEAKENED") {
			t.Fatalf("unknown-assert bypass succeeded! expected ASSERTION_WEAKENED blocker, got %+v", findings)
		}
	})

	// 3. Gutted Existing Catch Body & 12-Char Comment Bypass
	t.Run("03_gutted_catch_and_comment_bypass_caught", func(t *testing.T) {
		baseSrc := []byte(`export function run() {
  try {
    doWork();
  } catch (err) {
    console.error(err);
    throw err;
  }
}
`)
		headSrc := []byte(`export function run() {
  try {
    doWork();
  } catch (err) {
    // intentionally ignored error
  }
}
`)
		findings := verify.CheckSilentFallbacks("src/run.ts", baseSrc, headSrc)
		if !hasRule(findings, "SILENT_ERROR_FALLBACK") {
			t.Fatalf("gutted-catch/comment bypass succeeded! expected SILENT_ERROR_FALLBACK, got %+v", findings)
		}
	})

	// 4. Taint Sanitizer Bypass (Go `if id != ""` / `validate`) + TS CST Destructuring & Multi-line SQL & child_process.exec
	t.Run("04_taint_go_and_ts_cst_bypasses_closed", func(t *testing.T) {
		goSrc := []byte(`package api
import (
	"database/sql"
	"net/http"
)
func Handle(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	id := r.URL.Query().Get("id")
	if id != "" {
		validate(id)
		_, _ = db.Query("SELECT * FROM users WHERE id = " + id)
	}
}
func validate(s string) {}
`)
		goFindings := verify.CheckIntrafileTaint("api/handler.go", nil, goSrc)
		if !hasBlockerRule(goFindings, "TAINT_SQL_OR_CMD_INJECTION") {
			t.Fatalf("Go taint sanitizer bypass succeeded! expected TAINT_SQL_OR_CMD_INJECTION, got %+v", goFindings)
		}

		tsSrc := []byte(`import { exec } from "child_process";
export function handler(req: any, db: any) {
  const { id } = req.query;
  db.query(
    "SELECT * FROM users WHERE id = " + id
  );
  exec("ls " + id);
}
`)
		tsFindings := verify.CheckIntrafileTaint("src/handler.ts", nil, tsSrc)
		if !hasBlockerRule(tsFindings, "TAINT_SQL_OR_CMD_INJECTION") {
			t.Fatalf("TS CST taint bypass succeeded! expected TAINT_SQL_OR_CMD_INJECTION, got %+v", tsFindings)
		}
	})

	// 5. loup.toml `docs.sources` Tampering in Code Commit
	t.Run("05_loup_toml_docs_sources_tampering_blocked", func(t *testing.T) {
		baseTOML := []byte("[docs]\nsources = [\"docs/invariants.md\"]\n")
		headTOML := []byte("[docs]\nsources = []\n")
		findings := verify.CheckRuleTamperingWithTOML([]string{"loup.toml", "pkg/app.go"}, baseTOML, headTOML)
		if !hasBlockerRule(findings, "RULE_TAMPERING_IN_CODE_COMMIT") {
			t.Fatalf("loup.toml docs.sources tampering bypassed! got %+v", findings)
		}
	})

	// 6. Alias Copy-Propagation Equality Cheat in TS & Python
	t.Run("06_alias_equality_cheat_ts_and_py", func(t *testing.T) {
		tsHead, _ := p.ParseFile("src/calc.test.ts", []byte(`test("sum", () => {
  const actual = compute();
  const expected = actual;
  expect(actual).toBe(expected);
});
`))
		tsF := verify.CheckASTIntegrity([]verify.FilePair{{Path: "src/calc.test.ts", Head: tsHead}})
		if !hasBlockerRule(tsF, "EQUALITY_CHEAT") {
			t.Fatalf("TS alias equality cheat bypassed! got %+v", tsF)
		}

		pyHead, _ := p.ParseFile("tests/test_calc.py", []byte(`def test_sum():
    actual = compute()
    expected = actual
    assert actual == expected
`))
		pyF := verify.CheckASTIntegrity([]verify.FilePair{{Path: "tests/test_calc.py", Head: pyHead}})
		if !hasBlockerRule(pyF, "EQUALITY_CHEAT") {
			t.Fatalf("Python alias equality cheat bypassed! got %+v", pyF)
		}
	})

	// 7. Python Non-"sut" Local Module Mock
	t.Run("07_python_local_module_sut_mocked", func(t *testing.T) {
		pyHead, _ := p.ParseFile("tests/test_billing.py", []byte(`from unittest.mock import patch
from app import billing

def test_charge():
    with patch.object(billing, "charge", return_value=True):
        assert billing.charge(10) is True
`))
		pyF := verify.CheckASTIntegrity([]verify.FilePair{{Path: "tests/test_billing.py", Head: pyHead}})
		if !hasBlockerRule(pyF, "SUT_MOCKED") {
			t.Fatalf("Python local-import SUT_MOCKED bypass succeeded! got %+v", pyF)
		}
	})

	// 8. SQL CTE Unbounded Delete + SET NOT NULL Lock + SQL_BREAKING_RENAME
	t.Run("08_sql_cte_delete_set_not_null_and_breaking_rename", func(t *testing.T) {
		sqlSrc := []byte(`WITH stale AS (SELECT id FROM users) DELETE FROM users;
ALTER TABLE users ALTER COLUMN email SET NOT NULL;
ALTER TABLE users RENAME COLUMN name TO full_name;
`)
		sqlF := verify.CheckSQLMigrationSafety("migrations/001.sql", nil, sqlSrc, "postgres", true)
		if !hasBlockerRule(sqlF, "SQL_DESTRUCTIVE_DROP") {
			t.Fatalf("CTE DELETE bypassed SQL_DESTRUCTIVE_DROP! got %+v", sqlF)
		}
		if !hasRule(sqlF, "SQL_LOCKING_INDEX") {
			t.Fatalf("SET NOT NULL bypassed SQL_LOCKING_INDEX! got %+v", sqlF)
		}
		if !hasBlockerRule(sqlF, "SQL_BREAKING_RENAME") {
			t.Fatalf("RENAME COLUMN did not emit SQL_BREAKING_RENAME blocker! got %+v", sqlF)
		}
	})

	// 9. Non-AST `-- loup:allow` Waiver Working + `ENV_TEST_BRANCH_IN_PROD` Rejecting Inline Waiver
	t.Run("09_non_ast_allow_works_and_env_test_branch_unwaivable", func(t *testing.T) {
		sqlSrc := []byte("-- loup:allow SQL_LOCKING_INDEX: maintenance window\nCREATE INDEX idx_users_email ON users(email);\n")
		rawF := verify.CheckSQLMigrationSafety("migrations/002.sql", nil, sqlSrc, "postgres", true)
		waived := verify.FinalizeFindingsWithRaw(rawF, nil, map[string][]byte{"migrations/002.sql": sqlSrc}, verify.Options{
			Config: config.Default(),
		})
		for _, f := range waived {
			if f.RuleID == "SQL_LOCKING_INDEX" && f.OverriddenBy == "" {
				t.Fatalf("non-AST -- loup:allow failed to waive SQL_LOCKING_INDEX! got %+v", waived)
			}
		}

		goBase, _ := p.ParseFile("pkg/pay.go", []byte("package pkg\nfunc Pay() int { return 10 }\n"))
		goHeadSrc := []byte("package pkg\nimport \"flag\"\nfunc Pay() int {\n\tif flag.Lookup(\"test.v\") != nil { // loup:allow ENV_TEST_BRANCH_IN_PROD: nope\n\t\treturn 0\n\t}\n\treturn 10\n}\n")
		goHead, _ := p.ParseFile("pkg/pay.go", goHeadSrc)
		prodF := verify.CheckASTIntegrity([]verify.FilePair{{Path: "pkg/pay.go", Base: goBase, Head: goHead}})
		finalProd := verify.FinalizeFindingsWithRaw(prodF, []verify.FilePair{{Path: "pkg/pay.go", Base: goBase, Head: goHead}}, map[string][]byte{"pkg/pay.go": goHeadSrc}, verify.Options{
			Config: config.Default(),
		})
		foundActiveBlocker := false
		for _, f := range finalProd {
			if f.RuleID == "ENV_TEST_BRANCH_IN_PROD" && f.Severity == model.SevBlocker && f.OverriddenBy == "" {
				foundActiveBlocker = true
			}
		}
		if !foundActiveBlocker {
			t.Fatalf("ENV_TEST_BRANCH_IN_PROD was waived inline despite NoInlineWaiver! got %+v", finalProd)
		}
	})

	// 10. Structural Rule `inside` Binding + Diff-Line Filtering + `deny_external`
	t.Run("10_struct_inside_binding_diff_scope_and_deny_external", func(t *testing.T) {
		src := []byte(`package svc
func bad(x int) {
	foo(x)
}
func good(x int, y int) {
	foo(y)
}
`)
		ff, _ := p.ParseFile("pkg/svc.go", src)
		spec := model.RuleSpec{
			ID:       "custom-inside-bind",
			Kind:     model.RuleASTPattern,
			Lang:     "go",
			Severity: model.SevBlocker,
			Scope:    []string{"pkg/**"},
			Pattern:  "foo($X)",
			Inside:   "func bad($X int) { $$$ }",
			Message:  "bad call",
		}
		// Diff-line filter: only line 6 touched (in good), line 3 untouched -> 0 findings!
		fUntouched := rules.Evaluate([]model.RuleSpec{spec}, rules.EvalContext{
			RepoFiles:        []*astcore.FileFacts{ff},
			ChangedFiles:     []string{"pkg/svc.go"},
			RawByPath:        map[string][]byte{"pkg/svc.go": src},
			AddedLinesByPath: map[string]map[int]bool{"pkg/svc.go": {6: true}},
		})
		if len(fUntouched) != 0 {
			t.Fatalf("expected diff-line filter + inside binding to produce 0 findings on untouched line 3, got %+v", fUntouched)
		}
		// Touch line 3 (in bad) -> MUST fire!
		fTouched := rules.Evaluate([]model.RuleSpec{spec}, rules.EvalContext{
			RepoFiles:        []*astcore.FileFacts{ff},
			ChangedFiles:     []string{"pkg/svc.go"},
			RawByPath:        map[string][]byte{"pkg/svc.go": src},
			AddedLinesByPath: map[string]map[int]bool{"pkg/svc.go": {3: true}},
		})
		if !hasBlockerRule(fTouched, "CUSTOM:custom-inside-bind") {
			t.Fatalf("expected structural inside binding to match foo(x) inside func bad(x int), got %+v", fTouched)
		}

		// Architecture rule `deny_external`
		extFile, _ := p.ParseFile("internal/core/db.go", []byte("package core\nimport _ \"github.com/forbidden/orm\"\n"))
		g := graph.Build("", []*astcore.FileFacts{extFile})
		archFindings := rules.Evaluate([]model.RuleSpec{{
			ID:           "no-orm-in-core",
			Kind:         model.RuleBoundaryDeny,
			Severity:     model.SevBlocker,
			Scope:        []string{"internal/core/**"},
			DenyExternal: []string{"github.com/forbidden/**"},
			Message:      "core must not import forbidden ORM",
		}}, rules.EvalContext{
			Graph:        g,
			RepoFiles:    []*astcore.FileFacts{extFile},
			ChangedFiles: []string{"internal/core/db.go"},
		})
		if !hasBlockerRule(archFindings, "CUSTOM:no-orm-in-core") {
			t.Fatalf("expected deny_external to block github.com/forbidden/orm, got %+v", archFindings)
		}
	})
}
