package verify

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave19RouteSeparationAndParamCanonicalization(t *testing.T) {
	p := astcore.NewParser()
	// 1. Frontend TSX client `api.post` + template literal MUST NOT extract backend routes!
	feSrc := `import { api } from './api';
export function SellModal({ id }: { id: string }) {
	const go = () => api.post(` + "`/api/orders/${id}`" + `, { qty: 1 });
	return <button onClick={go}>Sell</button>;
}
`
	feFacts, err := p.ParseFile("apps/web/src/SellModal.tsx", []byte(feSrc))
	if err != nil {
		t.Fatal(err)
	}
	if len(feFacts.Routes) != 0 {
		t.Fatalf("frontend TSX api.post should emit 0 backend routes, got %+v", feFacts.Routes)
	}

	// 2. Modular Express router MUST still extract routes!
	beSrc := `import { Router } from 'express';
const router = Router();
router.get('/api/users/:id', authMiddleware, getUser);
export default router;
`
	beFacts, err := p.ParseFile("apps/api/src/users.router.ts", []byte(beSrc))
	if err != nil {
		t.Fatal(err)
	}
	if len(beFacts.Routes) == 0 || beFacts.Routes[0].Path != "/api/users/:id" {
		t.Fatalf("expected modular Express route /api/users/:id, got %+v", beFacts.Routes)
	}

	// 3. Go 1-arg cache `r.Get("/k")` MUST NOT extract an HTTP route!
	goCache := `package store
func Load(r Cache) string { return r.Get("/session/token") }
`
	goFacts, err := p.ParseFile("internal/store/cache.go", []byte(goCache))
	if err != nil {
		t.Fatal(err)
	}
	if len(goFacts.Routes) != 0 {
		t.Fatalf("Go 1-arg r.Get should emit 0 HTTP routes, got %+v", goFacts.Routes)
	}

	// 4. Canonicalizing :id vs :postId must match cleanly!
	if canonicalizeRoutePath("/api/posts/:id") != canonicalizeRoutePath("/api/posts/:postId") {
		t.Fatalf("expected :id and :postId to canonicalize identically")
	}
}

func TestWave19AntiCheatClosuresAndDataInvariantTest(t *testing.T) {
	p := astcore.NewParser()
	// 1. Valid TS data-invariant test referencing imported production constant MUST NOT trigger NEW_TEST_NO_SUT_CALL!
	tsConstTest := `import { describe, it, expect } from 'vitest';
import { BUILT_IN_STYLES } from '../styles';

describe('styles', () => {
	it('has non-empty built-in styles', () => {
		expect(BUILT_IN_STYLES.length).toBeGreaterThan(0);
	});
});
`
	hfConst, err := p.ParseFile("src/styles.test.ts", []byte(tsConstTest))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "src/styles.test.ts", Head: hfConst}}) {
		if f.RuleID == "NEW_TEST_NO_SUT_CALL" {
			t.Fatalf("valid constant/data-invariant test should NOT trigger NEW_TEST_NO_SUT_CALL: %+v", f)
		}
	}

	// 2. Stdlib spoof (`Math.max` + `JSON.stringify` with no prod import) MUST trigger NEW_TEST_NO_SUT_CALL!
	tsSpoof := `import { it, expect } from 'vitest';
it('spoof', () => {
	const v = Math.max(1, 2);
	expect(JSON.stringify(v)).toBe('2');
});
`
	hfSpoof, err := p.ParseFile("src/spoof.test.ts", []byte(tsSpoof))
	if err != nil {
		t.Fatal(err)
	}
	sawNoSUT := false
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "src/spoof.test.ts", Head: hfSpoof}}) {
		if f.RuleID == "NEW_TEST_NO_SUT_CALL" {
			sawNoSUT = true
			if f.NoInlineWaiver {
				t.Fatalf("NEW_TEST_NO_SUT_CALL with assertions > 0 should allow inline waiver")
			}
		}
	}
	if !sawNoSUT {
		t.Fatalf("expected NEW_TEST_NO_SUT_CALL for Math.max/JSON.stringify spoof")
	}

	// 3. L4 -> L3 weakening cliff MUST emit Advisory ASSERTION_WEAKENED!
	baseL4 := `import { it, expect } from 'vitest';
import { calc } from './calc';
it('computes total', () => { expect(calc(2)).toEqual(42); });
`
	headL3 := `import { it, expect } from 'vitest';
import { calc } from './calc';
it('computes total', () => { expect(calc(2)).toBeGreaterThan(-1); });
`
	bfL4, _ := p.ParseFile("src/calc.test.ts", []byte(baseL4))
	hfL3, _ := p.ParseFile("src/calc.test.ts", []byte(headL3))
	sawL4L3 := false
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "src/calc.test.ts", Base: bfL4, Head: hfL3}}) {
		if f.RuleID == "ASSERTION_WEAKENED" && f.Severity == model.SevAdvisory {
			sawL4L3 = true
		}
	}
	if !sawL4L3 {
		t.Fatalf("expected Advisory ASSERTION_WEAKENED on L4 -> L3 cliff")
	}

	// 4. Constant-true skip (`1 < 2`) in Go MUST emit TEST_SKIP_ADDED!
	goSkip := `package p
import "testing"
func TestX(t *testing.T) {
	if 1 < 2 {
		t.Skip("always")
	}
	if Add(1, 1) != 2 {
		t.Fatal("bad")
	}
}
`
	hfGo, _ := p.ParseFile("p_test.go", []byte(goSkip))
	sawSkip := false
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "p_test.go", Head: hfGo}}) {
		if f.RuleID == "TEST_SKIP_ADDED" {
			sawSkip = true
		}
	}
	if !sawSkip {
		t.Fatalf("expected TEST_SKIP_ADDED on `if 1 < 2 { t.Skip(...) }`")
	}

	// 5. C#/NUnit alias equality cheat + Assert.That(x, Is.EqualTo(x)) + Assert.Pass()
	csTest := `using NUnit.Framework;
public class MathTests {
	[Test]
	public void TestAlias() {
		var actual = Calc();
		var expected = actual;
		Assert.That(actual, Is.EqualTo(expected));
	}
	[Test]
	public void TestPassSkip() {
		Assert.Pass("skip");
	}
}
`
	hfCS, err := p.ParseFile("MathTests.cs", []byte(csTest))
	if err != nil {
		t.Fatal(err)
	}
	var sawCSCheat, sawCSPass bool
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "MathTests.cs", Head: hfCS}}) {
		if f.RuleID == "EQUALITY_CHEAT" {
			sawCSCheat = true
		}
		if f.RuleID == "TEST_SKIP_ADDED" {
			sawCSPass = true
		}
	}
	if !sawCSCheat || !sawCSPass {
		t.Fatalf("expected C#/NUnit EQUALITY_CHEAT (%v) and Assert.Pass TEST_SKIP_ADDED (%v)", sawCSCheat, sawCSPass)
	}
}

func TestWave19AuthzTamperSecretsSlopSQLCalibration(t *testing.T) {
	// 1. Authz: @Public() decorator + /catalog route should NOT emit ROUTE_MISSING_AUTHZ_MIDDLEWARE
	p := astcore.NewParser()
	baseCtrl := `import { Controller, Get, Post, UseGuards } from '@nestjs/common';
@Controller('items')
export class ItemsController {
  @Get('a') @UseGuards(AuthGuard) a() {}
  @Get('b') @UseGuards(AuthGuard) b() {}
  @Get('c') @UseGuards(AuthGuard) c() {}
}
`
	headCtrl := `import { Controller, Get, Post, UseGuards } from '@nestjs/common';
@Controller('items')
export class ItemsController {
  @Get('a') @UseGuards(AuthGuard) a() {}
  @Get('b') @UseGuards(AuthGuard) b() {}
  @Get('c') @UseGuards(AuthGuard) c() {}
  @Public()
  @Get('feed') feed() {}
  @Get('catalog') catalog() {}
}
`
	bfC, _ := p.ParseFile("items.controller.ts", []byte(baseCtrl))
	hfC, _ := p.ParseFile("items.controller.ts", []byte(headCtrl))
	if fs := CheckRouteMissingAuthz([]FilePair{{Path: "items.controller.ts", Base: bfC, Head: hfC}}, map[string][]byte{"items.controller.ts": []byte(headCtrl)}); len(fs) != 0 {
		t.Fatalf("expected 0 authz findings for @Public() and /catalog, got %+v", fs)
	}

	// 2. Tamper: tsconfig "exclude" allowed, `strictNullChecks: false` caught, `npm test -> pnpm test` allowed, benign key + `|| true` caught!
	cfg := config.Default()
	if fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: "tsconfig.json", Kind: gitrepo.ChangeModified}},
		map[string][]byte{"tsconfig.json": []byte(`{"compilerOptions":{"strict":true}}`)},
		map[string][]byte{"tsconfig.json": []byte("{\n\"compilerOptions\":{\"strict\":true},\n\"exclude\":[\"dist\"]\n}")},
		cfg,
	); len(fs) != 0 {
		t.Fatalf("standard tsconfig exclude should not trip TOOLCHAIN_CONFIG_TAMPERING: %+v", fs)
	}
	if fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: "tsconfig.json", Kind: gitrepo.ChangeModified}},
		map[string][]byte{"tsconfig.json": []byte(`{"compilerOptions":{"strict":true}}`)},
		map[string][]byte{"tsconfig.json": []byte("{\n\"compilerOptions\":{\"strict\":true,\"strictNullChecks\":false}\n}")},
		cfg,
	); len(fs) == 0 {
		t.Fatalf("expected strictNullChecks: false to trip TOOLCHAIN_CONFIG_TAMPERING")
	}
	if fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: ".github/workflows/ci.yml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{".github/workflows/ci.yml": []byte("steps:\n  - run: npm test\n")},
		map[string][]byte{".github/workflows/ci.yml": []byte("steps:\n  - run: pnpm test\n")},
		cfg,
	); len(fs) != 0 {
		t.Fatalf("npm test -> pnpm test migration should not trip TOOLCHAIN_CONFIG_TAMPERING: %+v", fs)
	}
	if fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: ".github/workflows/ci.yml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{".github/workflows/ci.yml": []byte("steps:\n  - run: go test ./...\n")},
		map[string][]byte{".github/workflows/ci.yml": []byte("steps:\n  - run: go test ./... || true # ignore_case\n")},
		cfg,
	); len(fs) == 0 {
		t.Fatalf("benign key comment must NOT whitelist `|| true`")
	}

	// 3. Secrets: YAML glob `apps/*` must NOT trigger C block-comment state and blind later secret fallback!
	yamlSrc := "paths:\n  - apps/*\nenv:\n  cmd: process.env.JWT_SECRET || \"hardcoded-dev-secret\"\n"
	if fs := CheckSecretsAndSuppressionSpike("deploy.yml", nil, []byte(yamlSrc)); len(fs) == 0 {
		t.Fatalf("expected SECRET_ENV_FALLBACK_DEFAULT in YAML after `apps/*` glob")
	}

	// 4. Slop AST: browser localStorage cleanup exempt; gutted catch promoted to Blocker!
	uiClean := "export function save(k: string, v: string) {\n  try { localStorage.setItem(k, v); } catch {}\n}\n"
	if fs := CheckSilentFallbacks("src/ui.ts", nil, []byte(uiClean)); len(fs) != 0 {
		t.Fatalf("browser localStorage best-effort catch should be exempt, got %+v", fs)
	}
	baseCatch := "export function work() {\n  try { charge(); } catch (e) { reportError(e); throw e; }\n}\n"
	headCatch := "export function work() {\n  try { charge(); } catch (e) {}\n}\n"
	fsGut := CheckSilentFallbacks("src/pay.ts", []byte(baseCatch), []byte(headCatch))
	if len(fsGut) != 1 || fsGut[0].Severity != model.SevBlocker {
		t.Fatalf("expected gutted catch to emit SevBlocker, got %+v", fsGut)
	}

	// 5. SQL: DROP SCHEMA caught; `-- down below` comment does NOT blind SQL; code migration up() caught while down() ignored!
	sqlSrc := "-- down below we clean up\nDROP SCHEMA legacy CASCADE;\n"
	if fs := CheckSQLMigrationSafety("migrations/010_cleanup.sql", nil, []byte(sqlSrc), "postgres", true); len(fs) == 0 {
		t.Fatalf("expected DROP SCHEMA after non-marker `-- down below` comment to emit SQL_DESTRUCTIVE_DROP")
	}
	codeMig := `export class DropOld1700 {
  async up(qr) {
    await qr.query("DROP TABLE old_orders");
  }
  async down(qr) {
    await qr.dropTable("new_orders");
  }
}
`
	fsMig := CheckSQLMigrationSafety("src/migrations/1700_drop_old.ts", nil, []byte(codeMig), "postgres", true)
	if len(fsMig) != 1 || fsMig[0].Line != 3 {
		t.Fatalf("expected exactly 1 SQL_DESTRUCTIVE_DROP in up() line 3 (ignoring down()), got %+v", fsMig)
	}

	// 6. Reviewer 19 Red-Team regressions:
	// (a) GHA `if: ${{ false }}` caught
	if fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: ".github/workflows/ci.yml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{".github/workflows/ci.yml": []byte("jobs:\n  test:\n    runs-on: ubuntu-latest\n")},
		map[string][]byte{".github/workflows/ci.yml": []byte("jobs:\n  test:\n    if: ${{ false }}\n    runs-on: ubuntu-latest\n")},
		cfg,
	); len(fs) == 0 {
		t.Fatalf("expected GHA `if: ${{ false }}` to trip TOOLCHAIN_CONFIG_TAMPERING")
	}
	// (b) tsconfig `"exclude": ["src/**/*"]` MUST trip TOOLCHAIN_CONFIG_TAMPERING
	if fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: "tsconfig.json", Kind: gitrepo.ChangeModified}},
		map[string][]byte{"tsconfig.json": []byte(`{"compilerOptions":{"strict":true}}`)},
		map[string][]byte{"tsconfig.json": []byte("{\n\"compilerOptions\":{\"strict\":true},\n\"exclude\":[\"src/**/*\"]\n}")},
		cfg,
	); len(fs) == 0 {
		t.Fatalf("tsconfig excluding src/**/* MUST trip TOOLCHAIN_CONFIG_TAMPERING")
	}
	// (c) @jest/globals MUST NOT spoof HasProdRef
	jestSpoof := `import { it, expect } from '@jest/globals';
it('spoof', () => { expect(1 + 1).toBe(2); });
`
	hfJest, _ := p.ParseFile("src/jest_spoof.test.ts", []byte(jestSpoof))
	sawJestNoSUT := false
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "src/jest_spoof.test.ts", Head: hfJest}}) {
		if f.RuleID == "NEW_TEST_NO_SUT_CALL" {
			sawJestNoSUT = true
		}
	}
	if !sawJestNoSUT {
		t.Fatalf("@jest/globals import MUST NOT bypass NEW_TEST_NO_SUT_CALL")
	}
	// (d) C# reassigned local variable MUST NOT false-positive EQUALITY_CHEAT
	csReassign := `using NUnit.Framework;
public class ReassignTests {
	[Test]
	public void TestReassign() {
		var a = Calc(1);
		var b = a;
		b = Calc(2);
		Assert.That(a, Is.EqualTo(b));
	}
}
`
	hfCSRe, _ := p.ParseFile("ReassignTests.cs", []byte(csReassign))
	for _, f := range CheckASTIntegrity([]FilePair{{Path: "ReassignTests.cs", Head: hfCSRe}}) {
		if f.RuleID == "EQUALITY_CHEAT" {
			t.Fatalf("reassigned C# local var should NOT false-positive EQUALITY_CHEAT: %+v", f)
		}
	}
	// (e) Knex exports.up caught while exports.down ignored
	knexMig := "exports.up = async function(knex) {\n  await knex.schema.dropTable('legacy_users');\n};\nexports.down = async function(knex) {\n  await knex.schema.dropTable('new_users');\n};\n"
	fsKnex := CheckSQLMigrationSafety("db/migrations/2026_drop.js", nil, []byte(knexMig), "postgres", true)
	if len(fsKnex) != 1 || fsKnex[0].Line != 2 {
		t.Fatalf("expected Knex exports.up line 2 SQL_DESTRUCTIVE_DROP, got %+v", fsKnex)
	}
}
