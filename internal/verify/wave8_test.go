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
	// Placeholder or test/fixture path -> 0 findings!
	if fs := CheckSecretsAndSuppressionSpike("internal/app/cfg_test.go", nil, prodWithSecret); len(fs) != 0 {
		t.Fatalf("test file should be excluded from RAW_SECRET_IN_CODE: %+v", fs)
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
	if f, ok := byRule["CIRCULAR_DEP_INTRODUCED"]; !ok || !f.HardBlocker {
		t.Fatalf("expected HardBlocker CIRCULAR_DEP_INTRODUCED, got %+v", fs)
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
	runDir, args, _ := resolveMutateTestExec(repoDir, cacheDir, workDir, "services/billing/pkg/calc.go", nil)
	if runDir != subDir || strings.Join(args, " ") != "go test -count=1 ./pkg" {
		t.Fatalf("nested Go module mutate resolution failed: dir=%q args=%v", runDir, args)
	}

	// TS/Vitest with NODE_PATH & zero-egress `--no-install`
	_ = os.MkdirAll(filepath.Join(repoDir, "node_modules"), 0o755)
	_ = os.WriteFile(filepath.Join(workDir, "package.json"), []byte(`{"devDependencies":{"vitest":"^3.0.0"}}`), 0o644)
	_, tsArgs, tsEnv := resolveMutateTestExec(repoDir, cacheDir, workDir, "src/app.ts", nil)
	if strings.Join(tsArgs, " ") != "npx --no-install vitest run" || !strings.Contains(strings.Join(tsEnv, "\n"), "NODE_PATH=") {
		t.Fatalf("TS vitest mutate resolution failed: args=%v env=%v", tsArgs, tsEnv)
	}

	// Rust with CARGO_TARGET_DIR inside cacheDir (NEVER writes user's repoRoot/target!)
	_, rsArgs, rsEnv := resolveMutateTestExec(repoDir, cacheDir, workDir, "src/lib.rs", nil)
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
	if muts := GenerateDiffMutants("pkg/logic.py", nil, pyMutSrc, 4); len(muts) != 0 {
		t.Fatalf("P1-7 regression: Python # comment was mutated: %+v", muts)
	}
}
