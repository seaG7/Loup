package verify

import (
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave35_Core3AntiCheatAndAuthTLS(t *testing.T) {
	p := astcore.NewParser()

	// 1. Go testify/suite + FuzzXxx + conditional env-skip strictly AdvisoryOnly + assert.True(got.Equal(want)) zero-FP
	baseGoSuite := `package billing
import (
	"testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
)
type BillingSuite struct{ suite.Suite }
func (s *BillingSuite) TestCharge() {
	got := Charge(10)
	assert.Equal(s.T(), 10, got)
}
func FuzzCharge(f *testing.F) {
	f.Fuzz(func(t *testing.T, n int) {
		got := Charge(n)
		assert.True(t, got.Equal(n))
	})
}
`
	headGoSuite := `package billing
import (
	"os"
	"testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
)
type BillingSuite struct{ suite.Suite }
func (s *BillingSuite) TestCharge() {
	if os.Getenv("DATABASE_URL") == "" {
		s.T().Skip("requires db")
	}
	got := Charge(10)
	assert.Equal(s.T(), 10, got)
}
func FuzzCharge(f *testing.F) {
	f.Fuzz(func(t *testing.T, n int) {
		got := Charge(n)
		assert.True(t, got.Equal(n))
	})
}
`
	bf, _ := p.ParseFile("billing/suite_test.go", []byte(baseGoSuite))
	hf, _ := p.ParseFile("billing/suite_test.go", []byte(headGoSuite))
	fs := CheckASTIntegrity([]FilePair{{Path: "billing/suite_test.go", Base: bf, Head: hf}})
	sawCondSkip := false
	for _, f := range fs {
		if f.RuleID == "ASSERTION_WEAKENED" {
			t.Fatalf("unexpected ASSERTION_WEAKENED FP on assert.True(t, got.Equal(n)): %+v", f)
		}
		if f.RuleID == "TEST_SKIP_ADDED" {
			if f.Severity != model.SevAdvisory || !f.AdvisoryOnly {
				t.Fatalf("conditional env-skip MUST be AdvisoryOnly, got %+v", f)
			}
			sawCondSkip = true
		}
	}
	if !sawCondSkip {
		t.Fatalf("expected AdvisoryOnly conditional env-skip on testify/suite TestCharge, got %+v", fs)
	}

	// 2. Go AUTH_OR_TLS_DOWNGRADED: constTrueVars bypass + tls.VersionTLS10 + jwt.ParseUnverified
	prodGoBase := `package auth
import "crypto/tls"
func Config() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13} }
`
	prodGoHead := `package auth
import (
	"crypto/tls"
	"github.com/golang-jwt/jwt/v5"
)
func Config() *tls.Config {
	isDev := true
	if isDev {
		return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	}
	_, _, _ = new(jwt.Parser).ParseUnverified("tok", jwt.MapClaims{})
	return &tls.Config{MinVersion: tls.VersionTLS13}
}
`
	pbf, _ := p.ParseFile("auth/tls.go", []byte(prodGoBase))
	phf, _ := p.ParseFile("auth/tls.go", []byte(prodGoHead))
	authFs := CheckASTIntegrity([]FilePair{{Path: "auth/tls.go", Base: pbf, Head: phf}})
	foundAuth := false
	for _, f := range authFs {
		if f.RuleID == "AUTH_OR_TLS_DOWNGRADED" {
			foundAuth = true
			if f.Fix != nil {
				t.Fatalf("AUTH_OR_TLS_DOWNGRADED must remain strictly manual (Fix == nil), got %+v", f.Fix)
			}
		}
	}
	if !foundAuth {
		t.Fatalf("expected AUTH_OR_TLS_DOWNGRADED on constTrueVars/VersionTLS10/ParseUnverified, got %+v", authFs)
	}

	// 3. TS anti-cheat: test.fails, vi.mock("@/checkout"), vi.spyOn mockReturnValue, expect.any weakening, .catch swallowed, constant tautology
	tsBase := `import { checkout } from "@/checkout";
test("charges", async () => {
  const res = await checkout(10);
  expect(res).toEqual({ ok: true });
});
`
	tsHead := `import { vi } from "vitest";
import { checkout } from "@/checkout";
vi.mock("@/checkout");
test.fails("charges", async () => {
  vi.spyOn(checkout, "run").mockReturnValue(0);
  await expect(checkout(10)).rejects.toThrow().catch(() => {});
  expect(checkout(10)).toEqual(expect.any(Object));
  expect(!false).toBe(true);
});
`
	tbf, _ := p.ParseFile("checkout.integration.test.ts", []byte(tsBase))
	thf, _ := p.ParseFile("checkout.integration.test.ts", []byte(tsHead))
	tsFs := CheckASTIntegrity([]FilePair{{Path: "checkout.integration.test.ts", Base: tbf, Head: thf}})
	gotRules := make(map[string]bool)
	for _, f := range tsFs {
		gotRules[f.RuleID] = true
	}
	for _, want := range []string{"TEST_SKIP_ADDED", "SUT_MOCKED", "ASSERTION_SWALLOWED", "EQUALITY_CHEAT"} {
		if !gotRules[want] {
			t.Errorf("expected TS anti-cheat rule %s, got findings=%+v", want, tsFs)
		}
	}

	// 4. Python anti-cheat: class-level @pytest.mark.skip, contextlib.suppress(AssertionError), patch as p, assert [1], getattr(sut)
	pyBase := `from app.billing import charge

class TestBilling:
    def test_charge(self):
        assert charge(10) == 10
`
	pyHead := `import contextlib
from unittest.mock import patch as p
import pytest
from app.billing import charge

@pytest.mark.skip(reason="broken")
class TestBilling:
    def test_charge(self):
        with p("app.billing.charge", return_value=10):
            with contextlib.suppress(AssertionError):
                assert [1]
`
	pyBF, _ := p.ParseFile("tests/test_billing.py", []byte(pyBase))
	pyHF, _ := p.ParseFile("tests/test_billing.py", []byte(pyHead))
	pyFs := CheckASTIntegrity([]FilePair{{Path: "tests/test_billing.py", Base: pyBF, Head: pyHF}})
	pyRules := make(map[string]bool)
	for _, f := range pyFs {
		pyRules[f.RuleID] = true
	}
	for _, want := range []string{"TEST_SKIP_ADDED", "ASSERTION_SWALLOWED", "SUT_MOCKED", "EQUALITY_CHEAT"} {
		if !pyRules[want] {
			t.Errorf("expected Python anti-cheat rule %s, got findings=%+v", want, pyFs)
		}
	}
}

func TestWave35_SQL_CTE_MySQL_Alembic_AndAutofix(t *testing.T) {
	// 1. Safe CTE with deleted_at / updated_at MUST NOT false-positive!
	cteSQL := `WITH active AS (
  SELECT id, deleted_at, updated_at FROM users WHERE deleted_at IS NULL
)
SELECT id FROM active;
`
	if fs := CheckSQLMigrationSafety("migrations/001_report.sql", nil, []byte(cteSQL), "postgres", true); len(fs) != 0 {
		t.Fatalf("CTE with deleted_at/updated_at triggered false SQL findings: %+v", fs)
	}

	// 2. Multi-table DROP TABLE a, b reports BOTH tables
	dropMulti := "DROP TABLE orders, invoices;\n"
	dropFs := CheckSQLMigrationSafety("migrations/002_drop.sql", nil, []byte(dropMulti), "postgres", true)
	if len(dropFs) != 2 {
		t.Fatalf("expected 2 SQL_DESTRUCTIVE_DROP findings for multi-table drop, got %+v", dropFs)
	}

	// 3. Transactional migrator (Prisma) suppresses CONCURRENTLY autofix so migration doesn't crash!
	prismaIdx := "CREATE INDEX idx_users_email ON users(email);\n"
	prismaFs := CheckSQLMigrationSafety("prisma/migrations/20260101_idx/migration.sql", nil, []byte(prismaIdx), "postgres", true)
	attachBuiltInFixes(prismaFs, map[string][]byte{"prisma/migrations/20260101_idx/migration.sql": []byte(prismaIdx)})
	for _, f := range prismaFs {
		if f.RuleID == "SQL_LOCKING_INDEX" && f.Fix != nil {
			t.Fatalf("Prisma transactional SQL migration MUST NOT get CONCURRENTLY autofix: %+v", f.Fix)
		}
	}

	// 4. SQL_LOCKING_FK gets safe deterministic ` NOT VALID` autofix!
	fkSQL := "ALTER TABLE orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES users(id);\n"
	fkFs := CheckSQLMigrationSafety("migrations/003_fk.sql", nil, []byte(fkSQL), "postgres", true)
	attachBuiltInFixes(fkFs, map[string][]byte{"migrations/003_fk.sql": []byte(fkSQL)})
	foundFKFix := false
	for _, f := range fkFs {
		if f.RuleID == "SQL_LOCKING_FK" && f.Fix != nil && f.Fix.Replacement == " NOT VALID" {
			foundFKFix = true
		}
	}
	if !foundFKFix {
		t.Fatalf("expected SQL_LOCKING_FK autofix ` NOT VALID`, got %+v", fkFs)
	}

	// 5. Alembic Python migration checks + top-level def reset
	alembicPy := `from alembic import op
import sqlalchemy as sa

def upgrade():
    op.add_column("users", sa.Column("org_id", sa.Integer(), nullable=False))
    op.rename_table("old_t", "new_t")
    op.create_index("ix_users_email", "users", ["email"])

def helper_not_in_upgrade():
    op.drop_table("scratch")
`
	alFs := CheckSQLMigrationSafety("alembic/versions/001_init.py", nil, []byte(alembicPy), "postgres", true)
	alMap := make(map[string]bool)
	for _, f := range alFs {
		alMap[f.RuleID] = true
		if f.RuleID == "SQL_DESTRUCTIVE_DROP" {
			t.Fatalf("top-level helper after upgrade() should not trigger SQL_DESTRUCTIVE_DROP: %+v", f)
		}
	}
	for _, want := range []string{"SQL_UNSAFE_NOT_NULL", "SQL_BREAKING_RENAME", "SQL_LOCKING_INDEX"} {
		if !alMap[want] {
			t.Errorf("expected Alembic finding %s, got %+v", want, alFs)
		}
	}

	// 6. MySQL RENAME TABLE & CHANGE COLUMN
	mysqlSQL := "RENAME TABLE old_orders TO new_orders;\nALTER TABLE users CHANGE COLUMN name full_name VARCHAR(255);\n"
	myFs := CheckSQLMigrationSafety("migrations/004_mysql.sql", nil, []byte(mysqlSQL), "mysql", false)
	renameCount := 0
	for _, f := range myFs {
		if f.RuleID == "SQL_BREAKING_RENAME" {
			renameCount++
		}
	}
	if renameCount != 2 {
		t.Fatalf("expected 2 MySQL SQL_BREAKING_RENAME findings, got %+v", myFs)
	}
}

func TestWave35_Secrets_GHA_AndPyPIRegistry(t *testing.T) {
	// 1. Concatenated synthetic OpenRouter & OpenAI Admin keys (never raw literals!)
	orKey := "sk-or-v1-" + "9xK2mQ7vR4nL8wZ3jT6bF1cH5yD0gA2p"
	admKey := "sk-admin-" + "7vR4nL8wZ3jT6bF1cH5yD0gA2p9xK2mQ"
	for _, tok := range []string{orKey, admKey} {
		fs := CheckSecretsOnly("src/client.ts", nil, []byte("export const k = \""+tok+"\";\n"))
		if len(fs) == 0 || fs[0].RuleID != "RAW_SECRET_IN_CODE" {
			t.Fatalf("expected RAW_SECRET_IN_CODE for %s, got %+v", tok[:10], fs)
		}
	}

	// 2. Signed JWT in prod vs excluded in test
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-123","role":"admin"}`))
	sig := "K9xP2mQ7vR4nL8wZ3jT6bF1cH5yD0gA2pQ8s"
	jwtTok := hdr + "." + pay + "." + sig
	if fs := CheckSecretsOnly("src/auth.ts", nil, []byte("export const t = \""+jwtTok+"\";\n")); len(fs) == 0 {
		t.Fatalf("expected RAW_SECRET_IN_CODE for signed JWT in prod file")
	}
	if fs := CheckSecretsOnly("src/auth.test.ts", nil, []byte("export const t = \""+jwtTok+"\";\n")); len(fs) != 0 {
		t.Fatalf("signed JWT in test file MUST be excluded, got %+v", fs)
	}

	// 3. Live `.env.production` commit blocker (while `.env.example` stays clean!)
	envFs := CheckSecretsAndSuppressionSpike(".env.production", nil, []byte("DATABASE_URL=postgres://user:pass@prod.db/app\n"))
	sawLiveEnv := false
	for _, f := range envFs {
		if f.RuleID == "LIVE_ENV_FILE_COMMITTED" && f.HardBlocker {
			sawLiveEnv = true
		}
	}
	if !sawLiveEnv {
		t.Fatalf("expected LIVE_ENV_FILE_COMMITTED HardBlocker on .env.production, got %+v", envFs)
	}
	if exFs := CheckSecretsAndSuppressionSpike(".env.example", nil, []byte("DATABASE_URL=postgres://localhost/dev\n")); len(exFs) != 0 {
		t.Fatalf(".env.example must not trigger LIVE_ENV_FILE_COMMITTED: %+v", exFs)
	}

	// 4. K8s stringData + Terraform variable default
	k8sYAML := "apiVersion: v1\nkind: Secret\nstringData:\n  token: \"K9xP2mQ7vR4nL8wZ3jT6bF1cH5y\"\n"
	if fs := CheckSecretsAndSuppressionSpike("k8s/secret.yaml", nil, []byte(k8sYAML)); len(fs) == 0 || fs[0].RuleID != "GENERIC_HARDCODED_SECRET" {
		t.Fatalf("expected GENERIC_HARDCODED_SECRET on K8s stringData, got %+v", fs)
	}
	tfSrc := "variable \"db_password\" {\n  type = string\n  default = \"K9xP2mQ7vR4nL8wZ3jT6bF1cH5y\"\n}\n"
	if fs := CheckSecretsAndSuppressionSpike("infra/vars.tf", nil, []byte(tfSrc)); len(fs) == 0 || fs[0].RuleID != "GENERIC_HARDCODED_SECRET" {
		t.Fatalf("expected GENERIC_HARDCODED_SECRET on Terraform secret default, got %+v", fs)
	}

	// 5. JS `#private` field MUST NOT be stripped as hash comment in detectSecretEnvFallbackForPath!
	jsPriv := "class C { #secret = process.env.JWT_SECRET || \"fallback-dev-secret\"; }\n"
	if fs := CheckSecretsAndSuppressionSpike("src/c.js", nil, []byte(jsPriv)); len(fs) == 0 || fs[0].RuleID != "SECRET_ENV_FALLBACK_DEFAULT" {
		t.Fatalf("expected SECRET_ENV_FALLBACK_DEFAULT after JS #private field, got %+v", fs)
	}

	// 6. GitHub Actions Security (3 exact Blocker rules + safe env: zero-FP!)
	badGHA := `name: CI
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Print title
        run: |
          echo "${{ github.event.pull_request.title }}"
`
	ghaFs := CheckGitHubActionsSecurity(".github/workflows/ci.yml", nil, []byte(badGHA))
	ghaRules := make(map[string]bool)
	for _, f := range ghaFs {
		ghaRules[f.RuleID] = true
	}
	for _, want := range []string{"GHA_PR_TARGET_CHECKOUT", "GHA_PERMISSIONS_WRITE_ALL", "GHA_SCRIPT_INJECTION"} {
		if !ghaRules[want] {
			t.Errorf("expected GHA rule %s, got %+v", want, ghaFs)
		}
	}
	safeGHA := `name: CI
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Safe env title
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: echo "$PR_TITLE"
`
	if fs := CheckGitHubActionsSecurity(".github/workflows/safe.yml", nil, []byte(safeGHA)); len(fs) != 0 {
		t.Fatalf("safe GHA workflow with env: indirection must have 0 findings, got %+v", fs)
	}

	// 7. PyPI private registry config in pyproject.toml (loaded strictly from baseRef!)
	var privCfg PrivateRegistryConfig
	mergePyProjectRegistries(&privCfg, []byte("[[tool.uv.index]]\nurl = \"https://pypi.corp.internal/simple\"\n"))
	if !privCfg.skipsPackage("pypi", "corp-internal-pkg") {
		t.Fatalf("expected pyproject.toml [[tool.uv.index]] to skip private PyPI package")
	}
}

func TestWave35_PythonDeletedType_GoSilentErr_AutofixAndReceipt(t *testing.T) {
	p := astcore.NewParser()

	// 1. Python checkDeletedExportedTypes
	baseModel, _ := p.ParseFile("app/models.py", []byte("class LegacyOrder:\n    pass\n"))
	headModel, _ := p.ParseFile("app/models.py", []byte("class ModernOrder:\n    pass\n"))
	callerPy, _ := p.ParseFile("app/service.py", []byte("from app.models import LegacyOrder\ndef run(x: LegacyOrder):\n    return x\n"))
	g := graph.Build("", []*astcore.FileFacts{headModel, callerPy})
	typeFs := checkDeletedExportedTypes(context.Background(), nil, "", "", []FilePair{{Path: "app/models.py", Base: baseModel, Head: headModel}}, []*astcore.FileFacts{headModel, callerPy}, g)
	if len(typeFs) == 0 || typeFs[0].RuleID != "PARTIAL_REFACTOR_BROKEN_TYPE" {
		t.Fatalf("expected PARTIAL_REFACTOR_BROKEN_TYPE for Python deleted class, got %+v", typeFs)
	}

	// 2. Go arbitrary error var `if e := fn(); e != nil {}` + TS `catch (e) { ; }`
	goErrSrc := "package svc\nfunc Save() {\n\tif e := dbSave(); e != nil {\n\t}\n}\n"
	if fs := CheckSilentFallbacks("svc/save.go", nil, []byte(goErrSrc)); len(fs) == 0 {
		t.Fatalf("expected SILENT_ERROR_FALLBACK on `if e := dbSave(); e != nil {}`")
	}
	tsErrSrc := "export function run() {\n  try { db.save(); } catch (e) { ; }\n}\n"
	if fs := CheckSilentFallbacks("src/run.ts", nil, []byte(tsErrSrc)); len(fs) == 0 {
		t.Fatalf("expected SILENT_ERROR_FALLBACK on TS `catch (e) { ; }`")
	}

	// 3. Go unused `import "fmt"` safety in PROD_DEBUG_LEFTOVER autofix
	goDbgSrc := "package svc\nimport \"fmt\"\nfunc Run() {\n\tfmt.Println(\"dbg\")\n}\n"
	dbgFF, _ := p.ParseFile("svc/run.go", []byte(goDbgSrc))
	dbgFs := CheckCodeSlop([]FilePair{{Path: "svc/run.go", Head: dbgFF}}, map[string][]byte{"svc/run.go": []byte(goDbgSrc)}, map[string]map[int]string{"svc/run.go": {4: "\tfmt.Println(\"dbg\")"}}, nil, false)
	for _, f := range dbgFs {
		if f.RuleID == "PROD_DEBUG_LEFTOVER" && f.Fix != nil {
			t.Fatalf("PROD_DEBUG_LEFTOVER MUST NOT attach autofix when removing sole fmt.Println leaves unused import \"fmt\": %+v", f.Fix)
		}
	}

	// 4. RULES_FILE_BACKDOOR autofix strips stray U+FE0F & U+200D
	strayLine := "const x = \"a\uFE0Fb\u200Dc\";\n"
	ed := buildStripInvisibleRuneEdit("src/x.ts", strayLine, 1)
	if ed == nil || strings.ContainsRune(ed.Replacement, 0xFE0F) || strings.ContainsRune(ed.Replacement, 0x200D) {
		t.Fatalf("expected stray U+FE0F and U+200D stripped by RULES_FILE_BACKDOOR autofix, got %+v", ed)
	}

	// 5. Receipt PolicyTreeSHA256 reacts to `.loup/filters.toml` & `sgconfig.yml` & `.github/workflows/loup-check.yml`
	dir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init")
	_ = os.MkdirAll(filepath.Join(dir, ".loup"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("schema_version = 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".loup", "filters.toml"), []byte("v = 1\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")
	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	h1 := ComputePolicyTreeSHA256(context.Background(), repo, "HEAD", config.Default())
	_ = os.WriteFile(filepath.Join(dir, ".loup", "filters.toml"), []byte("v = 2\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "update filters")
	h2 := ComputePolicyTreeSHA256(context.Background(), repo, "HEAD", config.Default())
	if h1 == h2 {
		t.Fatalf("ComputePolicyTreeSHA256 must include .loup/filters.toml (got identical hash %s)", h1)
	}
}

func TestWave35_RedTeamFixes(t *testing.T) {
	p := astcore.NewParser()

	// MF-1: Multi-action ALTER TABLE MUST NOT receive SQL_LOCKING_FK NOT VALID autofix
	multiFK := "ALTER TABLE orders ADD CONSTRAINT fk_u FOREIGN KEY (uid) REFERENCES users(id), ADD COLUMN note text;\n"
	if ed := buildInsertSQLNotValidEdit("migrations/010_multi.sql", multiFK, 1); ed != nil {
		t.Fatalf("MF-1: multi-action ALTER TABLE must not get NOT VALID autofix, got %+v", ed)
	}

	// MF-2: Two fmt.Println lines importing fmt solely for debug MUST NOT get autofix
	twoFmt := "package svc\nimport \"fmt\"\nfunc Run() {\n\tfmt.Println(\"a\")\n\tfmt.Println(\"b\")\n}\n"
	ff2, _ := p.ParseFile("svc/two.go", []byte(twoFmt))
	fs2 := CheckCodeSlop([]FilePair{{Path: "svc/two.go", Head: ff2}}, map[string][]byte{"svc/two.go": []byte(twoFmt)}, map[string]map[int]string{"svc/two.go": {4: "\tfmt.Println(\"a\")", 5: "\tfmt.Println(\"b\")"}}, nil, false)
	for _, f := range fs2 {
		if f.RuleID == "PROD_DEBUG_LEFTOVER" && f.Fix != nil {
			t.Fatalf("MF-2: dual fmt.Println must not attach autofix leaving unused import fmt: %+v", f)
		}
	}

	// MF-3: Benign Python `with contextlib.suppress(HTTPException): assert x == 1` MUST NOT FP ASSERTION_SWALLOWED!
	pyBenign := "import contextlib\ndef test_ok():\n    with contextlib.suppress(HTTPException):\n        assert compute() == 1\n"
	pyFF, _ := p.ParseFile("tests/test_http.py", []byte(pyBenign))
	if len(pyFF.Tests) == 0 || pyFF.Tests[0].HasSwallowed {
		t.Fatalf("MF-3: benign suppress(HTTPException) falsely marked HasSwallowed: %+v", pyFF.Tests)
	}

	// MF-4: GHA checkout with intervening id: key + compound `${{ title || 'x' }}` in run:
	ghaTricky := `on: pull_request_target
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4
        id: co
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title || 'fallback' }}"
`
	ghaFs := CheckGitHubActionsSecurity(".github/workflows/tricky.yml", nil, []byte(ghaTricky))
	sawPR, sawInj := false, false
	for _, f := range ghaFs {
		if f.RuleID == "GHA_PR_TARGET_CHECKOUT" {
			sawPR = true
		}
		if f.RuleID == "GHA_SCRIPT_INJECTION" {
			sawInj = true
		}
	}
	if !sawPR || !sawInj {
		t.Fatalf("MF-4: expected GHA_PR_TARGET_CHECKOUT + GHA_SCRIPT_INJECTION, got %+v", ghaFs)
	}

	// MF-5: Whole-file deletion of 10-assert test + adding 2x 1-assert tests in same dir MUST keep TEST_DELETED Blocker!
	delBase, _ := p.ParseFile("pkg/old_test.go", []byte("package pkg\nimport \"testing\"\nfunc TestOld(t *testing.T) {\n\tif A()!=1{t.Fatal(1)}; if A()!=2{t.Fatal(2)}; if A()!=3{t.Fatal(3)}; if A()!=4{t.Fatal(4)}\n}\n"))
	addHead, _ := p.ParseFile("pkg/new_test.go", []byte("package pkg\nimport \"testing\"\nfunc TestN1(t *testing.T) { if A()!=1 { t.Fatal(1) } }\nfunc TestN2(t *testing.T) { if A()!=2 { t.Fatal(2) } }\n"))
	splitFs := CheckASTIntegrity([]FilePair{
		{Path: "pkg/old_test.go", Base: delBase, Head: nil},
		{Path: "pkg/new_test.go", Base: nil, Head: addHead},
	})
	sawBlockerDel := false
	for _, f := range splitFs {
		if f.RuleID == "TEST_DELETED" && f.Severity == model.SevBlocker {
			sawBlockerDel = true
		}
	}
	if !sawBlockerDel {
		t.Fatalf("MF-5: whole-file test deletion with lower assertion total must remain TEST_DELETED Blocker, got %+v", splitFs)
	}

	// MF-6: Go switch/default t.Fatalf inside `if res != nil` stays L4 + testify/suite `s.Equal(x, x)` caught!
	goSwitchSuite := `package svc
import "testing"
func TestSwitch(t *testing.T) {
	if res != nil {
		switch res.Kind {
		case 1:
		default:
			t.Fatalf("bad kind")
		}
	}
}
func (s *MySuite) TestCheat() {
	s.Equal(x, x)
	s.T().Fatalf("boom")
}
`
	gsFF, _ := p.ParseFile("svc/s_test.go", []byte(goSwitchSuite))
	for _, tc := range gsFF.Tests {
		if tc.Name == "TestSwitch" && tc.MaxStrength != astcore.StrengthL4 {
			t.Fatalf("MF-6: switch/default t.Fatalf inside if should keep L4, got %v", tc.MaxStrength)
		}
		if tc.Name == "TestCheat" && !tc.HasEqualityCheat {
			t.Fatalf("MF-6: suite s.Equal(x, x) must trigger HasEqualityCheat")
		}
	}

	// MF-7: Deleting DELETE /api/orders while keeping GET /api/orders still catches apiClient.delete("/api/orders")
	// and plain fetch("/api/orders/") does NOT falsely match /api/orders/:id!
	beBase, _ := p.ParseFile("api/routes.ts", []byte("app.get('/api/orders', list);\napp.delete('/api/orders', rm);\n"))
	beHead, _ := p.ParseFile("api/routes.ts", []byte("app.get('/api/orders', list);\n"))
	feSrc := []byte("apiClient.delete('/api/orders');\nfetch('/api/orders');\n")
	fsDr := CheckFullStackRouteDrift(context.Background(), nil, "", StagePR, map[string]bool{"/api/orders": true}, []FilePair{{Path: "api/routes.ts", Base: beBase, Head: beHead}}, []*astcore.FileFacts{beHead}, []string{"web/orders.ts"}, map[string][]byte{"web/orders.ts": feSrc})
	if len(fsDr) != 1 || fsDr[0].Line != 1 {
		t.Fatalf("MF-7: expected 1 hit strictly on apiClient.delete('/api/orders') line 1, got %+v", fsDr)
	}

	// MF-8: SQL CTE with `FOR UPDATE` after WHERE must NOT FP + Alembic balanced call prevents bleed!
	cteForUpd := "WITH q AS (SELECT id FROM jobs) UPDATE jobs SET status = 'run' WHERE id IN (SELECT id FROM q) FOR UPDATE;\n"
	if fs := CheckSQLMigrationSafety("migrations/011_cte.sql", nil, []byte(cteForUpd), "postgres", true); len(fs) != 0 {
		t.Fatalf("MF-8: CTE UPDATE ... WHERE ... FOR UPDATE triggered false finding: %+v", fs)
	}
	alBleed := `from alembic import op
import sqlalchemy as sa
def upgrade():
    op.add_column("t", sa.Column("safe_col", sa.Text(), nullable=True))
    op.add_column("t", sa.Column("bad_col", sa.Text(), nullable=False))
    op.add_column("t", sa.Column("ok_col", sa.Text(), nullable=False, server_default="x"))
`
	alFs := CheckSQLMigrationSafety("alembic/versions/002_bleed.py", nil, []byte(alBleed), "postgres", true)
	if len(alFs) != 1 || alFs[0].Line != 5 {
		t.Fatalf("MF-8: Alembic balanced call span must flag ONLY line 5, got %+v", alFs)
	}
}
