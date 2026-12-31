package verify

import (
	"context"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave42_B5_TSDynamicImportExcludedFromCycleSCC(t *testing.T) {
	p := astcore.NewParser()
	aFF, err := p.ParseFile("src/a/index.ts", []byte(`import { runB } from '../b/index'
export function runA() { return runB() }
`))
	if err != nil {
		t.Fatalf("parse a: %v", err)
	}
	bFF, err := p.ParseFile("src/b/index.ts", []byte(`export async function runB() {
  const mod = await import('../a/index')
  return mod.runA()
}
`))
	if err != nil {
		t.Fatalf("parse b: %v", err)
	}
	headGraph := graph.Build("", []*astcore.FileFacts{aFF, bFF})
	sccs := graphPkgDirSCCs(headGraph, []*astcore.FileFacts{aFF, bFF})
	if len(sccs) != 0 {
		t.Fatalf("expected 0 static SCCs when back-edge is deferred dynamic import(), got %+v", sccs)
	}
}

func TestWave42_B6_B7_TSMultilineImportAndModuleInitCall(t *testing.T) {
	p := astcore.NewParser()
	baseMod, _ := p.ParseFile("src/mod.ts", []byte(`export function keepA() {}
export function deletedFn(x: number) { return x }
export function initRoutes() {}
`))
	headMod, _ := p.ParseFile("src/mod.ts", []byte(`export function keepA() {}
`))
	// Prettier multi-line import + alias + top-level module-init call!
	callerFF, _ := p.ParseFile("src/entry.ts", []byte(`import {
  keepA,
  deletedFn as localDeleted,
  initRoutes,
} from './mod'

initRoutes()

export function boot() {
  keepA()
  return localDeleted(1)
}
`))
	// Unrelated alias `import { keepA as deletedFn }` must NOT false-positive!
	benignFF, _ := p.ParseFile("src/benign.ts", []byte(`import { keepA as deletedFn } from './mod'
export function ok() { return deletedFn() }
`))

	headGraph := graph.Build("", []*astcore.FileFacts{headMod, callerFF, benignFF})
	findings := checkPartialRefactorCallers(
		context.Background(), nil, "", "",
		[]FilePair{{Path: "src/mod.ts", Base: baseMod, Head: headMod}},
		[]*astcore.FileFacts{headMod, callerFF, benignFF},
		headGraph,
	)
	var hitDeleted, hitInit, hitBenign bool
	for _, f := range findings {
		if f.RuleID != "PARTIAL_REFACTOR_BROKEN_CALLER" {
			continue
		}
		if f.File == "src/entry.ts" && f.Line == 7 {
			hitInit = true
		}
		if f.File == "src/entry.ts" && f.Line == 11 {
			hitDeleted = true
		}
		if f.File == "src/benign.ts" {
			hitBenign = true
		}
	}
	if !hitInit {
		t.Fatalf("expected module-init call initRoutes() on line 7 to be flagged, findings: %+v", findings)
	}
	if !hitDeleted {
		t.Fatalf("expected multi-line aliased deletedFn on line 11 to be flagged, findings: %+v", findings)
	}
	if hitBenign {
		t.Fatalf("expected `import { keepA as deletedFn }` NOT to false-positive, findings: %+v", findings)
	}
}

func TestWave42_B9_ToolchainScopedOffAndPyprojectPackaging(t *testing.T) {
	cfg := config.Default()
	runOne := func(path string, base, head []byte) []model.Finding {
		return CheckToolchainConfigTampering(
			[]gitrepo.FileChange{{Path: path, Kind: gitrepo.ChangeModified}},
			map[string][]byte{path: base},
			map[string][]byte{path: head},
			cfg,
		)
	}

	// 1. Bare "off" in vitest.config.ts must NOT trigger TOOLCHAIN_CONFIG_TAMPERING.
	vitestBase := []byte("export default { test: { environment: 'node' } }\n")
	vitestHead := []byte("export default { test: { environment: 'node', poolMode: 'off', exclude: ['dist/**'] } }\n")
	if fs := runOne("vitest.config.ts", vitestBase, vitestHead); len(fs) != 0 {
		t.Fatalf("expected 0 findings for benign vitest.config.ts, got %+v", fs)
	}

	// 2. Real ESLint rule `"no-eval": "off"` MUST still trigger TOOLCHAIN_CONFIG_TAMPERING.
	eslintBase := []byte("export default [{ rules: { 'no-eval': 'error' } }]\n")
	eslintHead := []byte("export default [{ rules: { 'no-eval': 'off' } }]\n")
	if fs := runOne("eslint.config.js", eslintBase, eslintHead); len(fs) == 0 {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING for eslint rule set to 'off'")
	}

	// 3. pyproject.toml packaging section `[tool.setuptools.packages.find]` `exclude = ["tests*"]` must NOT trigger!
	pyBase := []byte("[project]\nname = \"demo\"\n")
	pyHead := []byte("[project]\nname = \"demo\"\n\n[tool.setuptools.packages.find]\nexclude = [\"tests*\", \"docs*\"]\n")
	if fs := runOne("pyproject.toml", pyBase, pyHead); len(fs) != 0 {
		t.Fatalf("expected 0 findings for pyproject.toml setuptools packaging exclude, got %+v", fs)
	}

	// 4. pyproject.toml `[tool.ruff]` `exclude = ["src"]` MUST still trigger TOOLCHAIN_CONFIG_TAMPERING!
	ruffHead := []byte("[project]\nname = \"demo\"\n\n[tool.ruff]\nexclude = [\"src\"]\n")
	if fs := runOne("pyproject.toml", pyBase, ruffHead); len(fs) == 0 {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING for pyproject.toml [tool.ruff] exclude")
	}

	// 5. Quoted TOML header `[tool."ruff"]` after `[build-system]` MUST NOT spoof packaging exemption!
	quotedRuffHead := []byte("[build-system]\nrequires = [\"setuptools\"]\n\n[tool.\"ruff\"]\nexclude = [\"src\"]\n")
	if fs := runOne("pyproject.toml", pyBase, quotedRuffHead); len(fs) == 0 {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING for quoted [tool.\"ruff\"] bypass attempt")
	}

	// 6. Multiline string containing `[tool.setuptools]` inside `[tool.ruff]` MUST NOT spoof packaging exemption!
	mlSpoofHead := []byte("[tool.ruff]\nnote = \"\"\"\n[tool.setuptools]\n\"\"\"\nexclude = [\"src\"]\n")
	if fs := runOne("pyproject.toml", pyBase, mlSpoofHead); len(fs) == 0 {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING for multiline-string [tool.setuptools] spoof attempt")
	}

	// 7. Prettier multiline ESLint rule array `[\n  "off",\n]` MUST trigger TOOLCHAIN_CONFIG_TAMPERING!
	eslintMLBase := []byte("export default [{ rules: { 'no-eval': ['error', { allowIndirect: false }] } }]\n")
	eslintMLHead := []byte("export default [{ rules: {\n  'no-eval': [\n    'off',\n    { allowIndirect: false }\n  ]\n} }]\n")
	if fs := runOne("eslint.config.js", eslintMLBase, eslintMLHead); len(fs) == 0 {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING for multiline eslint rule 'off'")
	}

	// 8. Multiline benign build-output exclude inside vitest.config.ts must NOT false-positive!
	vitestMLBase := []byte("export default { test: { coverage: { exclude: [\n  'dist/**',\n] } } }\n")
	vitestMLHead := []byte("export default { test: { coverage: { exclude: [\n  'dist/**',\n  'coverage/**',\n] } } }\n")
	if fs := runOne("vitest.config.ts", vitestMLBase, vitestMLHead); len(fs) != 0 {
		t.Fatalf("expected 0 findings for multiline benign coverage exclude in vitest.config.ts, got %+v", fs)
	}
}

func TestWave42_RedTeam_DottedTSFilenameAndBarePyDecoratorAndAutofixSkip(t *testing.T) {
	p := astcore.NewParser()

	// A. Dotted TS filename (`auth.service.ts` vs `auth.ts`) must NOT false-positive when `auth.ts` deletes `validate`!
	baseAuth, _ := p.ParseFile("src/auth.ts", []byte("export function validate() { return true }\n"))
	headAuth, _ := p.ParseFile("src/auth.ts", []byte("export function keep() { return true }\n"))
	authSvc, _ := p.ParseFile("src/auth.service.ts", []byte("export function validate() { return true }\n"))
	appTS, _ := p.ParseFile("src/app.ts", []byte("import { validate } from './auth.service'\nexport function run() { return validate() }\n"))
	gTS := graph.Build("", []*astcore.FileFacts{headAuth, authSvc, appTS})
	tsFindings := checkPartialRefactorCallers(
		context.Background(), nil, "", "",
		[]FilePair{{Path: "src/auth.ts", Base: baseAuth, Head: headAuth}},
		[]*astcore.FileFacts{headAuth, authSvc, appTS},
		gTS,
	)
	for _, f := range tsFindings {
		if f.File == "src/app.ts" {
			t.Fatalf("dotted filename `./auth.service` must NOT collide with `src/auth.ts`: %+v", tsFindings)
		}
	}

	// B. Bare Python `@decorator` implicitly passes 1 arg (decorated fn) -> NO false arity drift!
	baseDec, _ := p.ParseFile("app/auth.py", []byte("def require_auth(fn):\n    return fn\n"))
	headDec, _ := p.ParseFile("app/auth.py", []byte("def require_auth(fn, strict=True):\n    return fn\n"))
	pyCaller, _ := p.ParseFile("app/routes.py", []byte("from app.auth import require_auth\n\n@require_auth\ndef handle():\n    return 1\n"))
	gPy := graph.Build("", []*astcore.FileFacts{headDec, pyCaller})
	pyFindings := checkPartialRefactorCallers(
		context.Background(), nil, "", "",
		[]FilePair{{Path: "app/auth.py", Base: baseDec, Head: headDec}},
		[]*astcore.FileFacts{headDec, pyCaller},
		gPy,
	)
	for _, f := range pyFindings {
		if f.File == "app/routes.py" {
			t.Fatalf("bare Python @decorator must NOT trigger arity drift FP: %+v", pyFindings)
		}
	}

	// C. `ADD COLUMN serial TEXT NOT NULL` (column named `serial`, NOT type `SERIAL`) MUST still trigger SQL_UNSAFE_NOT_NULL!
	serialColSQL := []byte("ALTER TABLE devices ADD COLUMN serial TEXT NOT NULL;\n")
	foundNN := false
	for _, f := range CheckSQLMigrationSafety("migrations/003_serial_col.sql", nil, serialColSQL, "postgres", true) {
		if f.RuleID == "SQL_UNSAFE_NOT_NULL" {
			foundNN = true
		}
	}
	if !foundNN {
		t.Fatalf("expected SQL_UNSAFE_NOT_NULL for column named `serial` with TEXT NOT NULL (no default)")
	}

	// D. Standalone inside-body `test.skip()` autofix must remove the line (NOT corrupt to `test()`!).
	tsNorm := "test('gamma', () => {\n  const a = 1\n  test.skip()\n  expect(a).toBe(1)\n})\n"
	edit := buildRemoveTestSkipEdit("gamma.test.ts", tsNorm, 3)
	if edit == nil {
		t.Fatalf("expected non-nil TextEdit for standalone test.skip()")
	}
	patched := tsNorm[:edit.StartByte] + edit.Replacement + tsNorm[edit.EndByte:]
	if patched != "test('gamma', () => {\n  const a = 1\n  expect(a).toBe(1)\n})\n" {
		t.Fatalf("unexpected patched TS test after removing standalone test.skip():\n%s", patched)
	}

	// E. Go SkipLine priority: unconditional t.Skip on line 10 must win over conditional env skip on line 7!
	goBothSrc := []byte(`package foo

import (
	"os"
	"testing"
)

func TestBoth(t *testing.T) {
	if os.Getenv("CI") == "" {
		t.Skip("env")
	}
	t.Skip("unconditional")
}
`)
	goBothFF, _ := p.ParseFile("both_test.go", goBothSrc)
	if len(goBothFF.Tests) != 1 || goBothFF.Tests[0].SkipLine != 12 {
		t.Fatalf("expected unconditional t.Skip line 12 to beat cond env skip line 10, got %+v", goBothFF.Tests)
	}
}

func TestWave42_B10_TestSkipFindingReportsExactSkipLine(t *testing.T) {
	p := astcore.NewParser()
	baseSrc := []byte("package foo\n\nimport \"testing\"\n\nfunc TestWork(t *testing.T) {\n\tif 1 != 1 {\n\t\tt.Fatalf(\"bad\")\n\t}\n}\n")
	headSrc := []byte("package foo\n\nimport \"testing\"\n\nfunc TestWork(t *testing.T) {\n\tx := 1\n\t_ = x\n\tt.Skip(\"skip\")\n}\n")
	baseFF, _ := p.ParseFile("foo_test.go", baseSrc)
	headFF, _ := p.ParseFile("foo_test.go", headSrc)
	findings := CheckASTIntegrity([]FilePair{{Path: "foo_test.go", Base: baseFF, Head: headFF}})
	foundSkip := false
	for _, f := range findings {
		if f.RuleID == "TEST_SKIP_ADDED" {
			foundSkip = true
			if f.Line != 8 {
				t.Fatalf("expected TEST_SKIP_ADDED on exact skip line 8, got line %d", f.Line)
			}
		}
	}
	if !foundSkip {
		t.Fatalf("expected TEST_SKIP_ADDED finding, got %+v", findings)
	}
}

func TestWave42_B11_SQLSerialExemptAndMultilineCodeMigrationDrop(t *testing.T) {
	// 1. BIGSERIAL / SERIAL NOT NULL has an implicit sequence default -> NOT SQL_UNSAFE_NOT_NULL!
	sqlHead := []byte("ALTER TABLE orders ADD COLUMN seq BIGSERIAL NOT NULL;\n")
	for _, f := range CheckSQLMigrationSafety("migrations/002_seq.sql", nil, sqlHead, "postgres", true) {
		if f.RuleID == "SQL_UNSAFE_NOT_NULL" {
			t.Fatalf("BIGSERIAL NOT NULL must NOT trigger SQL_UNSAFE_NOT_NULL: %+v", f)
		}
	}

	// 2. Multi-line ALTER TABLE ... \n DROP COLUMN ... in code migration up() MUST trigger SQL_DESTRUCTIVE_DROP!
	tsMig := []byte(`export async function up(db: any) {
  await db.query(` + "`" + `
    ALTER TABLE users
      DROP COLUMN legacy_token;
  ` + "`" + `)
}
export async function down(db: any) {}
`)
	fs := CheckSQLMigrationSafety("migrations/20260101_drop.ts", nil, tsMig, "postgres", true)
	foundDrop := false
	for _, f := range fs {
		if f.RuleID == "SQL_DESTRUCTIVE_DROP" && f.Severity == model.SevBlocker {
			foundDrop = true
		}
	}
	if !foundDrop {
		t.Fatalf("expected SQL_DESTRUCTIVE_DROP on multi-line code migration ALTER TABLE DROP COLUMN, got %+v", fs)
	}
}
