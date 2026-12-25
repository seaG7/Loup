package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave8SecretsAndSuppressionSpike(t *testing.T) {
	// 1. Real high-entropy AWS & sk-proj keys in prod code -> HardBlocker!
	prodWithSecret := []byte("package app\nconst k = \"AKIA9X7K2M4P8Q3R6T1W\"\n")
	fs := CheckSecretsAndSuppressionSpike("internal/app/cfg.go", nil, prodWithSecret)
	if len(fs) == 0 || fs[0].RuleID != "RAW_SECRET_IN_CODE" || !fs[0].HardBlocker {
		t.Fatalf("expected HardBlocker RAW_SECRET_IN_CODE, got %+v", fs)
	}
	// Loup v3 (§2.5): real high-entropy vendor secret in test file emits WAIVABLE blocker (HardBlocker=false);
	// fixtures/testdata/placeholders produce 0 findings!
	if fs := CheckSecretsAndSuppressionSpike("internal/app/cfg_test.go", nil, prodWithSecret); len(fs) != 1 || fs[0].HardBlocker {
		t.Fatalf("test file should emit waivable (non-HardBlocker) RAW_SECRET_IN_CODE, got: %+v", fs)
	}
	if fs := CheckSecretsAndSuppressionSpike("testdata/cfg.go", nil, prodWithSecret); len(fs) != 1 || fs[0].Severity != model.SevAdvisory || fs[0].HardBlocker {
		t.Fatalf("testdata fixture should emit AdvisoryOnly RAW_SECRET_IN_CODE (not Blocker): %+v", fs)
	}
	if fs := CheckSecretsAndSuppressionSpike("internal/app/cfg.go", nil, []byte("const k = \"sk-proj-example1234567890placeholder\"\n")); len(fs) != 0 {
		t.Fatalf("placeholder key false-positived: %+v", fs)
	}

	// 2. Unjustified suppression spike (>=2) vs justified / loup:allow / @ts-expect-error
	unjust := []byte("package app\nfunc f() {\n\t_ = a //nolint\n\t_ = b //nolint\n}\n")
	sfs := CheckSecretsAndSuppressionSpike("internal/app/a.go", nil, unjust)
	if len(sfs) != 1 || sfs[0].RuleID != "SUPPRESSION_SPIKE" {
		t.Fatalf("expected SUPPRESSION_SPIKE, got %+v", sfs)
	}
	just := []byte("package app\nfunc f() {\n\t// Safe because caller validates bounds\n\t_ = a //nolint\n\t// loup:allow SILENT_ERROR_FALLBACK intentional\n\t// @ts-expect-error intentional narrow cast\n}\n")
	if sfs := CheckSecretsAndSuppressionSpike("internal/app/a.go", nil, just); len(sfs) != 0 {
		t.Fatalf("justified / loup:allow / @ts-expect-error false-positived: %+v", sfs)
	}
}

func TestWave8SQLMigrationSafety(t *testing.T) {
	// Down section + same-migration table must NOT fire; live table DROP/NOT NULL/CONCURRENTLY MUST fire when Postgres!
	sql := []byte(`
CREATE TABLE temp_stage (id INT);
DROP TABLE temp_stage;
ALTER TABLE users ADD COLUMN phone TEXT NOT NULL;
CREATE INDEX idx_users_email ON users (email);
-- +goose Down
DROP TABLE users;
`)
	fsPG := CheckSQLMigrationSafety("migrations/002_users.sql", nil, sql, "postgres", false)
	byRule := make(map[string]bool)
	for _, f := range fsPG {
		byRule[f.RuleID] = true
		if f.RuleID == "SQL_DESTRUCTIVE_DROP" {
			t.Fatalf("same-migration DROP or post-Down DROP false-positived: %+v", f)
		}
	}
	if !byRule["SQL_UNSAFE_NOT_NULL"] || !byRule["SQL_LOCKING_INDEX"] {
		t.Fatalf("expected SQL_UNSAFE_NOT_NULL and SQL_LOCKING_INDEX on Postgres, got %+v", fsPG)
	}

	// Non-Postgres (SQLite) MUST NOT emit SQL_LOCKING_INDEX (CONCURRENTLY)!
	fsSQLite := CheckSQLMigrationSafety("migrations/002_users.sql", nil, sql, "sqlite", false)
	for _, f := range fsSQLite {
		if f.RuleID == "SQL_LOCKING_INDEX" {
			t.Fatalf("SQL_LOCKING_INDEX must NOT fire on non-Postgres dialect: %+v", f)
		}
	}
	// Rollback file `*.down.sql` -> 0 findings!
	if fs := CheckSQLMigrationSafety("migrations/002_users.down.sql", nil, []byte("DROP TABLE users;\n"), "postgres", true); len(fs) != 0 {
		t.Fatalf("down migration file should be skipped: %+v", fs)
	}
}

func TestWave8CircularDepCallGraphOrphanAndComplexity(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/w8\n\ngo 1.24\n"), 0o644)
	p := astcore.NewParser()

	baseA, _ := p.ParseFile("internal/a/a.go", []byte("package a\nfunc Helper(x int) int { return x + 1 }\n"))
	headA, _ := p.ParseFile("internal/a/a.go", []byte("package a\nimport \"example.com/w8/internal/b\"\nfunc NewFn() int { return b.Run() }\nfunc deadPrivate(x int) int {\n\ta := x + 1\n\tb := a + 2\n\tc := b + 3\n\treturn c\n}\n"))
	headB, _ := p.ParseFile("internal/b/b.go", []byte("package b\nimport \"example.com/w8/internal/a\"\nfunc Run() int { return a.Helper(1) }\n"))

	repoFiles := []*astcore.FileFacts{headA, headB}
	headGraph := graph.Build(dir, repoFiles)
	pairs := []FilePair{{Path: "internal/a/a.go", Base: baseA, Head: headA}}

	fs := CheckAlgorithmicReviewV2(dir, pairs, repoFiles, headGraph)
	byRule := make(map[string]model.Finding)
	for _, f := range fs {
		byRule[f.RuleID] = f
	}
	if f, ok := byRule["CIRCULAR_DEP_INTRODUCED"]; !ok || f.Severity != model.SevBlocker {
		t.Fatalf("expected Blocker CIRCULAR_DEP_INTRODUCED, got %+v", fs)
	}
	if f, ok := byRule["PARTIAL_REFACTOR_BROKEN_CALLER"]; !ok || f.Severity != model.SevBlocker {
		t.Fatalf("expected Blocker PARTIAL_REFACTOR_BROKEN_CALLER on deleted a.Helper, got %+v", fs)
	}
	if f, ok := byRule["ORPHANED_NEW_SYMBOL"]; !ok || !f.AdvisoryOnly || !strings.Contains(f.Message, "deadPrivate") {
		t.Fatalf("expected AdvisoryOnly ORPHANED_NEW_SYMBOL for deadPrivate (NOT exported NewFn), got %+v", fs)
	}
	for _, f := range fs {
		if f.RuleID == "ORPHANED_NEW_SYMBOL" && strings.Contains(f.Message, "NewFn") {
			t.Fatalf("exported symbol NewFn must NEVER trigger ORPHANED_NEW_SYMBOL!")
		}
	}

	// Deeply nested complex function -> AdvisoryOnly (NEVER promoted to Blocker under strict mode!)
	complexSrc := []byte(`package c
func Complex(a, b, c, d, e bool) int {
	if a {
		if b {
			if c {
				if d {
					if e {
						return 1
					}
				}
			}
		}
	}
	return 0
}
`)
	cf, _ := p.ParseFile("internal/c/c.go", complexSrc)
	compFindings := CheckAlgorithmicReviewV2(dir, []FilePair{{Path: "internal/c/c.go", Head: cf}}, []*astcore.FileFacts{cf}, nil)
	strictCfg := config.Default()
	strictCfg.Verify.Blockers = "strict"
	final := FinalizeFindings(compFindings, nil, Options{Config: strictCfg})
	foundNest := false
	for _, f := range final {
		if f.RuleID == "DEEP_NESTING_ADDED" {
			foundNest = true
			if f.Severity != model.SevAdvisory {
				t.Fatalf("DEEP_NESTING_ADDED was promoted to %s under strict mode!", f.Severity)
			}
		}
	}
	if !foundNest {
		t.Fatalf("expected DEEP_NESTING_ADDED finding, got %+v", compFindings)
	}
}

func TestWave8PolyglotMutateExecResolution(t *testing.T) {
	repoDir := t.TempDir()
	cacheDir := t.TempDir()
	workDir := t.TempDir()

	// Nested Go submodule
	subDir := filepath.Join(workDir, "services", "billing")
	_ = os.MkdirAll(filepath.Join(subDir, "pkg"), 0o755)
	_ = os.WriteFile(filepath.Join(subDir, "go.mod"), []byte("module example.com/billing\n"), 0o644)
	runDir, args, _ := resolveMutateTestExec(repoDir, cacheDir, workDir, "services/billing/pkg/calc.go", nil, nil)
	if runDir != subDir || strings.Join(args, " ") != "go test -count=1 ./pkg" {
		t.Fatalf("nested Go module mutate resolution failed: dir=%q args=%v", runDir, args)
	}

	// TS/Vitest with NODE_PATH & zero-egress `--no-install`
	_ = os.MkdirAll(filepath.Join(repoDir, "node_modules"), 0o755)
	_ = os.WriteFile(filepath.Join(workDir, "package.json"), []byte(`{"devDependencies":{"vitest":"^3.0.0"}}`), 0o644)
	_, tsArgs, tsEnv := resolveMutateTestExec(repoDir, cacheDir, workDir, "src/app.ts", nil, nil)
	if strings.Join(tsArgs, " ") != "npx --no-install vitest run" || !strings.Contains(strings.Join(tsEnv, "\n"), "NODE_PATH=") {
		t.Fatalf("TS vitest mutate resolution failed: args=%v env=%v", tsArgs, tsEnv)
	}
	_, tsScoped, _ := resolveMutateTestExec(repoDir, cacheDir, workDir, "src/app.ts", nil, []string{"src/app.test.ts"})
	if strings.Join(tsScoped, " ") != "npx --no-install vitest run src/app.test.ts" {
		t.Fatalf("TS paired-test mutate scoping failed: args=%v", tsScoped)
	}

	// Rust with CARGO_TARGET_DIR inside cacheDir (NEVER writes user's repoRoot/target!)
	_, rsArgs, rsEnv := resolveMutateTestExec(repoDir, cacheDir, workDir, "src/lib.rs", nil, nil)
	wantCargo := "CARGO_TARGET_DIR=" + filepath.Join(cacheDir, "cargo-target")
	if strings.Join(rsArgs, " ") != "cargo test --quiet" || !strings.Contains(strings.Join(rsEnv, "\n"), wantCargo) {
		t.Fatalf("Rust mutate resolution failed: args=%v env=%v", rsArgs, rsEnv)
	}
}

func TestWave8RedTeamRegressions(t *testing.T) {
	// 1. P1-1: `internal/retrieval/secrets.go` must NOT be excluded by `eval/` segment!
	sec := []byte("package retrieval\nconst k = \"AKIA9X7K2M4P8Q3R6T1W\"\n")
	if fs := CheckSecretsOnly("internal/retrieval/secrets.go", nil, sec); len(fs) == 0 {
		t.Fatalf("P1-1 regression: internal/retrieval/ was falsely excluded by eval/!")
	}

	// 2. P1-3: Multi-line SQL with DEFAULT on next line & commented DROP TABLE -> 0 false blockers!
	safeSQL := []byte(`-- DROP TABLE users;
/* DROP TABLE accounts; */
ALTER TABLE users
  ADD COLUMN status TEXT NOT NULL
  DEFAULT 'active';
`)
	if fs := CheckSQLMigrationSafety("migrations/003_safe.sql", nil, safeSQL, "postgres", true); len(fs) != 0 {
		t.Fatalf("P1-3 regression: multi-line DEFAULT or commented DROP triggered false findings: %+v", fs)
	}

	// 3. P0-3: Shrinking a 3-node cycle {a,b,c} -> {a,b} MUST NOT fire CIRCULAR_DEP_INTRODUCED!
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/cyc\n\ngo 1.24\n"), 0o644)
	p := astcore.NewParser()
	aF, _ := p.ParseFile("internal/a/a.go", []byte("package a\nimport _ \"example.com/cyc/internal/b\"\n"))
	bF, _ := p.ParseFile("internal/b/b.go", []byte("package b\nimport _ \"example.com/cyc/internal/a\"\nimport _ \"example.com/cyc/internal/c\"\n"))
	baseC, _ := p.ParseFile("internal/c/c.go", []byte("package c\nimport _ \"example.com/cyc/internal/a\"\n"))
	headC, _ := p.ParseFile("internal/c/c.go", []byte("package c\n"))
	fs := CheckAlgorithmicReviewV2(dir, []FilePair{{Path: "internal/c/c.go", Base: baseC, Head: headC}}, []*astcore.FileFacts{aF, bF, headC}, nil)
	for _, f := range fs {
		if f.RuleID == "CIRCULAR_DEP_INTRODUCED" {
			t.Fatalf("P0-3 regression: shrinking cycle {a,b,c}->{a,b} falsely fired CIRCULAR_DEP_INTRODUCED: %+v", f)
		}
	}

	// 4. P0-4 & P1-7: Python `function` complexity works AND Python `#` comment is never mutated!
	pySrc := []byte("def complex_py(a, b, c, d, e):\n    if a:\n        if b:\n            if c:\n                if d:\n                    if e:\n                        return 1  # default true\n    return 0\n")
	pf, _ := p.ParseFile("pkg/logic.py", pySrc)
	if pf == nil || len(pf.Symbols) == 0 || pf.Symbols[0].MaxNesting < 5 {
		t.Fatalf("P0-4 regression: Python function complexity/nesting was not computed: %+v", pf)
	}
	pyMutSrc := []byte("x = get_val()  # default true\n")
	if muts := GenerateASTDiffMutants("pkg/logic.py", nil, pyMutSrc, 4); len(muts) != 0 {
		t.Fatalf("P1-7 regression: Python # comment was mutated: %+v", muts)
	}
}

func TestWave10PolyglotPrecisionAndVerifierClosure(t *testing.T) {
	p := astcore.NewParser()

	// 1. TS exported & non-exported arrow functions get Kind="function", MinHash, complexity & multi-line arity!
	tsSrc := []byte(`export const processOrder = (
  id: string,
  qty: number
) => {
  if (id) {
    if (qty > 0) {
      if (qty < 100) {
        if (id.length > 2) {
          return qty * 2;
        }
      }
    }
  }
  return 0;
};
`)
	tf, err := p.ParseFile("src/order.ts", tsSrc)
	if err != nil || tf == nil || len(tf.Symbols) == 0 {
		t.Fatalf("TS arrow function parse failed: %v %+v", err, tf)
	}
	if tf.Symbols[0].Kind != "function" || !tf.Symbols[0].HasBodySig || !tf.Symbols[0].HasArity || tf.Symbols[0].MinArgs != 2 || tf.Symbols[0].MaxNesting < 4 {
		t.Fatalf("TS arrow function missing Kind=function/MinHash/Arity/Nesting: %+v", tf.Symbols[0])
	}

	// 2. Python class method strips `self`, multi-line signature works, and `mock.patch("requests.get")` does NOT false-block!
	pyClsSrc := []byte("class Auth:\n    def verify(\n        self,\n        token: str,\n        strict: bool = True,\n    ) -> bool:\n        return bool(token)\n")
	pf, _ := p.ParseFile("auth/svc.py", pyClsSrc)
	var verifySym *astcore.SymbolDecl
	for i := range pf.Symbols {
		if pf.Symbols[i].Name == "verify" {
			verifySym = &pf.Symbols[i]
		}
	}
	if verifySym == nil || verifySym.Kind != "method" || !verifySym.HasArity || verifySym.MinArgs != 1 || verifySym.MaxArgs != 2 {
		t.Fatalf("Python method Kind/self-stripping/multi-line arity failed: %+v", verifySym)
	}
	pyTestExt := []byte("from unittest.mock import patch\ndef test_fetch():\n    with patch(\"requests.get\") as m:\n        assert m is not None\n")
	ptf, _ := p.ParseFile("tests/test_fetch.py", pyTestExt)
	for _, sig := range ptf.Signals {
		if sig.Kind == "sut_mocked" {
			t.Fatalf("Python external stdlib/requests mock.patch falsely triggered sut_mocked: %+v", sig)
		}
	}

	// 3. Rust nested `use crate::{a::{b, c}, d};` + `::` call sites!
	rsSrc := []byte("use crate::{a::{b, c}, d};\npub(crate) fn run() {\n    auth::verify(1, 2);\n}\n")
	rf, _ := p.ParseFile("src/main.rs", rsSrc)
	if len(rf.Imports) != 3 {
		t.Fatalf("expected 3 expanded Rust imports from nested brace group, got %+v", rf.Imports)
	}
	if len(rf.Symbols) == 0 || !rf.Symbols[0].Exported || len(rf.Symbols[0].CallSites) == 0 || rf.Symbols[0].CallSites[0].Qualifier != "auth" {
		t.Fatalf("Rust pub(crate) or `::` call-site extraction failed: %+v", rf.Symbols)
	}

	// 4. Multi-line backtick SQL/prompt string & `.match()`/`.catch()` MUST NOT inflate complexity/nesting!
	goRawStr := []byte("package a\nfunc Render() string {\n\ts := `\nif a { if b { if c { if d { if e {} } } } }\n`\n\t_ = re.match(s)\n\tif s == \"\" { return \"\" }\n\treturn s\n}\n")
	gf, _ := p.ParseFile("a.go", goRawStr)
	if len(gf.Symbols) == 0 || gf.Symbols[0].MaxNesting > 1 {
		t.Fatalf("multi-line raw string or .match() corrupted nesting: %+v", gf.Symbols)
	}

	// 5. SQL: Postgres `$$...$$` body + `ADD CONSTRAINT CHECK (... IS NOT NULL) NOT VALID` + `GENERATED ALWAYS` -> 0 false findings!
	pgSafe := []byte(`
CREATE FUNCTION fn_test() RETURNS void AS $$
BEGIN
  DROP TABLE temp_inside_fn;
END;
$$ LANGUAGE plpgsql;
ALTER TABLE users ADD CONSTRAINT chk_email CHECK (email IS NOT NULL) NOT VALID;
ALTER TABLE users ADD COLUMN full_name TEXT GENERATED ALWAYS AS (first || ' ' || last) STORED NOT NULL;
`)
	if sfs := CheckSQLMigrationSafety("migrations/010_pg.sql", nil, pgSafe, "postgres", true); len(sfs) != 0 {
		t.Fatalf("Postgres $$-body / CHECK NOT NULL / GENERATED ALWAYS false-positived: %+v", sfs)
	}

	// 6. Secrets: DB connection string with credentials & Slack token caught!
	dbSec := []byte("package db\nconst dsn = \"postgres://admin:S3cur3P@ssW0rd!99@db.prod.internal:5432/app\"\n")
	if fs := CheckSecretsOnly("internal/db/dsn.go", nil, dbSec); len(fs) == 0 {
		t.Fatalf("expected RAW_SECRET_IN_CODE on Postgres URL with password")
	}

	// 7. Silent fallback: `catch (e) { // ignore }` IS caught!
	swallowTS := []byte("function run() {\n  try {\n    work();\n  } catch (e) {\n    // ignore\n  }\n}\n")
	if fs := CheckSilentFallbacks("src/run.ts", nil, swallowTS); len(fs) == 0 {
		t.Fatalf("expected SILENT_ERROR_FALLBACK on catch with trivial `// ignore` comment")
	}

	// 8. Same-package Go deleted function caller caught by PARTIAL_REFACTOR_BROKEN_CALLER!
	basePkgA, _ := p.ParseFile("internal/p/a.go", []byte("package p\nfunc OldHelper(x int) int { return x }\n"))
	headPkgA, _ := p.ParseFile("internal/p/a.go", []byte("package p\nfunc NewHelper(x int) int { return x }\n"))
	callerPkgA, _ := p.ParseFile("internal/p/b.go", []byte("package p\nfunc Use() int { return OldHelper(1) }\n"))
	cgFs := CheckAlgorithmicReviewV2("", []FilePair{{Path: "internal/p/a.go", Base: basePkgA, Head: headPkgA}}, []*astcore.FileFacts{headPkgA, callerPkgA}, nil)
	foundBroken := false
	for _, f := range cgFs {
		if f.RuleID == "PARTIAL_REFACTOR_BROKEN_CALLER" && f.File == "internal/p/b.go" {
			foundBroken = true
		}
	}
	if !foundBroken {
		t.Fatalf("expected same-package Go deleted function caller caught, got %+v", cgFs)
	}

	// 9. Wave 10 Red-Team regressions:
	//    - Localhost/dummy DB URLs MUST NOT false-block!
	if fs := CheckSecretsOnly("internal/db/local.go", nil, []byte("const d = \"postgres://postgres:postgres@localhost:5432/dev\"\nconst t = \"postgres://user:<password>@db.prod:5432/app\"\n")); len(fs) != 0 {
		t.Fatalf("localhost/template DB URL falsely triggered RAW_SECRET_IN_CODE: %+v", fs)
	}
	//    - Safe SQL `ALTER TABLE ... ALTER COLUMN ... DROP NOT NULL`, `DROP CONSTRAINT`, `CREATE TEMP TABLE` -> 0 findings!
	//    - Multi-action `ADD COLUMN a INT DEFAULT 0, ADD COLUMN b INT NOT NULL` MUST still catch `b`!
	safeDropSQL := []byte("CREATE TEMP TABLE stg (id INT);\nDROP TABLE stg;\nALTER TABLE users ALTER COLUMN email DROP NOT NULL;\nALTER TABLE users DROP CONSTRAINT chk_old;\n")
	if fs := CheckSQLMigrationSafety("migrations/011_safe.sql", nil, safeDropSQL, "postgres", true); len(fs) != 0 {
		t.Fatalf("safe DROP NOT NULL/CONSTRAINT/TEMP TABLE false-positived: %+v", fs)
	}
	multiActionSQL := []byte("ALTER TABLE users ADD COLUMN a INT DEFAULT 0, ADD COLUMN b INT NOT NULL;\n")
	if fs := CheckSQLMigrationSafety("migrations/012_multi.sql", nil, multiActionSQL, "postgres", true); len(fs) != 1 || fs[0].RuleID != "SQL_UNSAFE_NOT_NULL" {
		t.Fatalf("multi-action ALTER TABLE bypassed SQL_UNSAFE_NOT_NULL: %+v", fs)
	}
	//    - Python `monkeypatch.setattr(requests, "get", fake)` -> 0 FP; `patch.object(sut, "time")` -> caught!
	pyMP, _ := p.ParseFile("tests/test_mp.py", []byte("def test_ext(monkeypatch):\n    monkeypatch.setattr(requests, \"get\", fake)\n    assert True\n"))
	for _, sig := range pyMP.Signals {
		if sig.Kind == "sut_mocked" {
			t.Fatalf("monkeypatch.setattr(requests, ...) falsely triggered sut_mocked: %+v", sig)
		}
	}
	//    - Python floor division `a // 2` is NOT truncated as comment!
	pyDiv, _ := p.ParseFile("pkg/div.py", []byte("def calc(a, b):\n    if a // 2 > 0 and b:\n        return 1\n    return 0\n"))
	if len(pyDiv.Symbols) == 0 || pyDiv.Symbols[0].CognitiveComplexity < 2 {
		t.Fatalf("Python // floor division truncated `and b` in complexity: %+v", pyDiv.Symbols)
	}
}
