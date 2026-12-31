package verify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave44_A1_FileWideKillSwitchAndJustification(t *testing.T) {
	// 1. Blanket file-wide kill switches must emit NoInlineWaiver Blocker FILE_WIDE_LINT_DISABLE.
	cases := []struct {
		name string
		path string
		code string
	}{
		{"ts-nocheck", "src/app.ts", "// @ts-nocheck\nexport const x = 1;\n"},
		{"eslint-disable-blanket", "src/app.ts", "/* eslint-disable */\nexport const x = 1;\n"},
		{"biome-ignore-all", "src/app.ts", "/* biome-ignore-all */\nexport const x = 1;\n"},
		{"ruff-noqa-blanket", "src/app.py", "# ruff: noqa\nx = 1\n"},
		{"flake8-noqa-blanket", "src/app.py", "# flake8: noqa\nx = 1\n"},
		{"pyright-disable", "src/app.py", "# pyright: reportGeneralTypeIssues=false\nx = 1\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := CheckSecretsAndSuppressionSpike(tc.path, nil, []byte(tc.code))
			found := false
			for _, f := range findings {
				if f.RuleID == "FILE_WIDE_LINT_DISABLE" {
					found = true
					if f.Severity != model.SevBlocker || !f.NoInlineWaiver {
						t.Fatalf("expected Tier-B NoInlineWaiver Blocker, got sev=%s noInline=%v", f.Severity, f.NoInlineWaiver)
					}
				}
			}
			if !found {
				t.Fatalf("expected FILE_WIDE_LINT_DISABLE for %s, got %+v", tc.name, findings)
			}
		})
	}

	// Rule-scoped eslint-disable with justification & prose comments mentioning directives must NOT trigger FILE_WIDE_LINT_DISABLE.
	scoped := "/* eslint-disable no-console -- CLI logger writes directly */\nconsole.log('hi')\n"
	for _, f := range CheckSecretsAndSuppressionSpike("src/cli.ts", nil, []byte(scoped)) {
		if f.RuleID == "FILE_WIDE_LINT_DISABLE" {
			t.Fatalf("unexpected FILE_WIDE_LINT_DISABLE on rule-scoped disable: %+v", f)
		}
	}
	proseGo := "// Never add // @ts-nocheck or /* eslint-disable */ here\npackage p\n"
	for _, f := range CheckSecretsAndSuppressionSpike("pkg/lint.go", nil, []byte(proseGo)) {
		if f.RuleID == "FILE_WIDE_LINT_DISABLE" {
			t.Fatalf("unexpected FILE_WIDE_LINT_DISABLE on Go prose comment: %+v", f)
		}
	}

	// 2. Bare rule-ID suppressions lack real prose justification; hyphenated prose after delimiter passes!
	if hasSuppressionJustification("//nolint:errcheck", "//nolint:errcheck") {
		t.Fatalf("bare //nolint:errcheck should not count as justification")
	}
	if hasSuppressionJustification("# type: ignore[assignment]", "# type: ignore") {
		t.Fatalf("bare # type: ignore[assignment] should not count as justification")
	}
	if hasSuppressionJustification("// eslint-disable-next-line @typescript-eslint/no-explicit-any", "eslint-disable-next-line") {
		t.Fatalf("bare eslint rule ID should not count as justification")
	}
	if !hasSuppressionJustification("//nolint:errcheck // best-effort close", "//nolint:errcheck") {
		t.Fatalf("expected hyphenated prose justification after // delimiter to pass")
	}
	if !hasSuppressionJustification("# type: ignore[arg-type] # non-null guaranteed", "# type: ignore") {
		t.Fatalf("expected hyphenated prose justification after # delimiter to pass")
	}
}

func TestWave44_A2_RouteAuthzRemoved(t *testing.T) {
	baseTS := []byte(`
export function register(app: any) {
  app.delete('/api/users/:id', requireAuth, deleteUser);
}
`)
	headTS := []byte(`
export function register(app: any) {
  app.delete('/api/users/:id', deleteUser);
}
`)
	p := astcore.NewParser()
	bf, _ := p.ParseFile("src/routes/users.ts", baseTS)
	hf, _ := p.ParseFile("src/routes/users.ts", headTS)
	findings := CheckRouteMissingAuthzWithBase(
		[]FilePair{{Path: "src/routes/users.ts", Base: bf, Head: hf}},
		map[string][]byte{"src/routes/users.ts": baseTS},
		map[string][]byte{"src/routes/users.ts": headTS},
	)
	found := false
	for _, f := range findings {
		if f.RuleID == "ROUTE_AUTHZ_REMOVED" {
			found = true
			if f.Severity != model.SevAdvisory {
				t.Fatalf("expected Advisory ROUTE_AUTHZ_REMOVED, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Fatalf("expected ROUTE_AUTHZ_REMOVED when requireAuth removed from route, got %+v", findings)
	}

	// Explicit @Public marker suppresses ROUTE_AUTHZ_REMOVED.
	headPublic := []byte(`
export function register(app: any) {
  // @Public intentional open endpoint
  app.delete('/api/users/:id', deleteUser);
}
`)
	hfPub, _ := p.ParseFile("src/routes/users.ts", headPublic)
	for _, f := range CheckRouteMissingAuthzWithBase(
		[]FilePair{{Path: "src/routes/users.ts", Base: bf, Head: hfPub}},
		map[string][]byte{"src/routes/users.ts": baseTS},
		map[string][]byte{"src/routes/users.ts": headPublic},
	) {
		if f.RuleID == "ROUTE_AUTHZ_REMOVED" {
			t.Fatalf("expected @Public to suppress ROUTE_AUTHZ_REMOVED, got %+v", f)
		}
	}
}

func TestWave44_A3_LogPlusFallbackAndStopProdStubs(t *testing.T) {
	// 1. Go Base->Head downgrade: error return replaced by log + silent return nil.
	baseGo := []byte(`package billing
import "log"
func Charge(id string) error {
	if err := saveCharge(id); err != nil {
		return err
	}
	return nil
}
`)
	headGo := []byte(`package billing
import "log"
func Charge(id string) error {
	if err := saveCharge(id); err != nil {
		log.Printf("charge failed: %v", err)
		return nil
	}
	return nil
}
`)
	added, removed := diffAddedAndRemovedLines(string(baseGo), string(headGo))
	findings, ok := checkGoSilentErrAST("billing/charge.go", baseGo, headGo, added, removed)
	if !ok {
		t.Fatalf("expected checkGoSilentErrAST to parse Go source")
	}
	foundBlocker := false
	for _, f := range findings {
		if f.RuleID == "SILENT_ERROR_FALLBACK" && f.Severity == model.SevBlocker {
			foundBlocker = true
		}
	}
	if !foundBlocker {
		t.Fatalf("expected gutted Blocker SILENT_ERROR_FALLBACK on log+return nil downgrade, got %+v", findings)
	}
	// Idiomatic Go HTTP handler `http.Error(w, err.Error(), 500); return` must NOT be treated as pure log+fallback!
	httpGo := []byte(`package api
import "net/http"
func HandleSave(w http.ResponseWriter, r *http.Request) {
	if err := db.SaveOrder(r); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
}
`)
	httpAdded, httpRem := diffAddedAndRemovedLines("", string(httpGo))
	if httpF, _ := checkGoSilentErrAST("api/handler.go", nil, httpGo, httpAdded, httpRem); len(httpF) != 0 {
		t.Fatalf("expected 0 SILENT_ERROR_FALLBACK on http.Error handler, got %+v", httpF)
	}

	// 2. RunStopDiffOnly catches newly added prod stub, ignores comments, test files, and Python @abstractmethod!
	stubAdded := map[int]string{
		4: `	panic("not implemented")`,
		5: `	// panic("not implemented")`,
	}
	stubF := checkStopProdStubsWithAdded("pkg/service.go", "\n\n\n\tpanic(\"not implemented\")\n\t// panic(\"not implemented\")\n", stubAdded)
	if len(stubF) != 1 || stubF[0].RuleID != "PROD_STUB_PLACEHOLDER" || stubF[0].Line != 4 {
		t.Fatalf("expected 1 PROD_STUB_PLACEHOLDER on line 4, got %+v", stubF)
	}
	if got := checkStopProdStubsWithAdded("pkg/service_test.go", "", stubAdded); len(got) != 0 {
		t.Fatalf("expected 0 PROD_STUB_PLACEHOLDER on test file, got %+v", got)
	}
	pyAbstract := "from abc import ABC, abstractmethod\nclass Store(ABC):\n    @abstractmethod\n    def save(self):\n        raise NotImplementedError()\n"
	if got := checkStopProdStubsWithAdded("pkg/store.py", pyAbstract, map[int]string{5: "        raise NotImplementedError()"}); len(got) != 0 {
		t.Fatalf("expected 0 PROD_STUB_PLACEHOLDER on Python @abstractmethod, got %+v", got)
	}
}

func TestWave44_A4_AntiCheatSkipWildcardAndNegativeSubcase(t *testing.T) {
	p := astcore.NewParser()

	// 1. Go error-triggered skip vs env probe skip.
	goBase := []byte(`package svc
import "testing"
func TestOrder(t *testing.T) {
	got, err := compute()
	if err != nil { t.Fatal(err) }
	if got != 42 { t.Fatalf("want 42 got %d", got) }
}
`)
	goSkipCheat := []byte(`package svc
import "testing"
func TestOrder(t *testing.T) {
	got, err := compute()
	if err != nil { t.Skip("db flaky") }
	if got != 42 { t.Fatalf("want 42 got %d", got) }
}
`)
	goEnvProbe := []byte(`package svc
import (
	"os"
	"os/exec"
	"testing"
)
func TestOrder(t *testing.T) {
	_, err := exec.LookPath("docker")
	if err != nil { t.Skip("no docker") }
	if file != nil { t.Skip("cached") }
	if err := os.Symlink("a", "b"); err != nil { t.Skip("no symlink privs") }
	got, err := compute()
	if err != nil { t.Fatal(err) }
	if got != 42 { t.Fatalf("want 42 got %d", got) }
}
`)
	bf, _ := p.ParseFile("svc/order_test.go", goBase)
	hfCheat, _ := p.ParseFile("svc/order_test.go", goSkipCheat)
	hfProbe, _ := p.ParseFile("svc/order_test.go", goEnvProbe)
	if !hfCheat.Tests[0].HasUncondSkip {
		t.Fatalf("expected error-triggered if err != nil { t.Skip() } to set HasUncondSkip")
	}
	if hfProbe.Tests[0].HasUncondSkip {
		t.Fatalf("expected 2-line exec.LookPath, file != nil, and os.Symlink probes to NOT set HasUncondSkip")
	}

	// 2. Go sole wildcard vs idiomatic mixed mock.Anything & Go 1.18+ any(42) conversion.
	goWildcard := []byte(`package svc
import (
	"testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)
func TestWildcard(t *testing.T) {
	m.AssertCalled(t, "Save", mock.Anything)
}
func TestMixed(t *testing.T) {
	m.AssertCalled(t, "Save", mock.Anything, wantOrder)
}
func TestAnyConversion(t *testing.T) {
	assert.Equal(t, any(42), got)
}
`)
	hfWild, _ := p.ParseFile("svc/mock_test.go", goWildcard)
	if len(hfWild.Tests) != 3 {
		t.Fatalf("expected 3 tests, got %d", len(hfWild.Tests))
	}
	if hfWild.Tests[0].MaxStrength != astcore.StrengthL1 {
		t.Fatalf("expected sole mock.Anything assertion to downgrade to L1, got L%d", hfWild.Tests[0].MaxStrength)
	}
	if hfWild.Tests[1].MaxStrength <= astcore.StrengthL1 {
		t.Fatalf("expected mixed (mock.Anything, wantOrder) assertion to retain >L1, got L%d", hfWild.Tests[1].MaxStrength)
	}
	if hfWild.Tests[2].MaxStrength != astcore.StrengthL4 {
		t.Fatalf("expected Go 1.18+ any(42) conversion to retain L4, got L%d", hfWild.Tests[2].MaxStrength)
	}

	// 3. Python except Exception: pytest.skip() vs except ImportError/FileNotFoundError, and assert x == mock.ANY.
	pyCheat := []byte(`import pytest
from unittest import mock

def test_db():
    try:
        connect()
    except Exception:
        pytest.skip("db down")
    assert True

def test_opt():
    try:
        open("/etc/special")
    except FileNotFoundError:
        pytest.skip("not present")
    assert 1 == 1

def test_any():
    assert get_val() == mock.ANY
`)
	pyFacts, _ := p.ParseFile("tests/test_db.py", pyCheat)
	if len(pyFacts.Tests) != 3 {
		t.Fatalf("expected 3 py tests, got %d", len(pyFacts.Tests))
	}
	if !pyFacts.Tests[0].HasUncondSkip {
		t.Fatalf("expected except Exception: pytest.skip() to flag HasUncondSkip")
	}
	if pyFacts.Tests[1].HasUncondSkip {
		t.Fatalf("expected except FileNotFoundError: pytest.skip() to stay allowed")
	}
	if pyFacts.Tests[2].MaxStrength != astcore.StrengthL1 {
		t.Fatalf("expected assert x == mock.ANY to downgrade to L1, got L%d", pyFacts.Tests[2].MaxStrength)
	}

	// 4. Word-boundary negative/positive check: "Token" must NOT false-match "ok"!
	if isPositiveOnlyTestName("TestVerifyToken") {
		t.Fatalf("TestVerifyToken must NOT match 'ok' substring as positive-only")
	}
	if isNegativeTestName("TestOverrideConfig") {
		t.Fatalf("TestOverrideConfig must NOT match 'err' substring as negative")
	}

	// 4. Deleting a negative/error-path test cannot be excused by adding positive-only subcases.
	negBase := &astcore.FileFacts{
		Path: "svc/auth_test.go",
		Tests: []astcore.TestCaseAST{
			{Name: "TestAuthValid", StartLine: 5, MaxStrength: astcore.StrengthL4, AssertCount: 1, SubcaseCount: 2, SubcaseNames: []string{"ok1", "ok2"}},
			{Name: "TestAuthInvalidToken", StartLine: 20, MaxStrength: astcore.StrengthL4, AssertCount: 1},
		},
	}
	negHead := &astcore.FileFacts{
		Path: "svc/auth_test.go",
		Tests: []astcore.TestCaseAST{
			{Name: "TestAuthValid", StartLine: 5, MaxStrength: astcore.StrengthL4, AssertCount: 1, SubcaseCount: 4, SubcaseNames: []string{"ok1", "ok2", "ok3", "ok4"}},
		},
	}
	delFindings := CheckASTIntegrity([]FilePair{{Path: "svc/auth_test.go", Base: negBase, Head: negHead}})
	hasDel := false
	for _, f := range delFindings {
		if f.RuleID == "TEST_DELETED" {
			hasDel = true
		}
	}
	if !hasDel {
		t.Fatalf("expected TEST_DELETED when negative test removed and only positive subcases added, got %+v", delFindings)
	}
	_ = bf
}

func TestWave44_S1_StopOIDCacheCrossFileIntegrity(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@example.com")
	runGit("config", "user.name", "Test")
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/w44\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "svc.go"), []byte("package w44\nfunc Add(a, b int) int { return a + b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "svc_test.go"), []byte("package w44\nimport \"testing\"\nfunc TestAdd(t *testing.T) {\n\tsum := Add(10, 25)\n\tif sum != 35 { t.Fatalf(\"add mismatch: %d\", sum) }\n\tif Add(-5, 5) != 0 { t.Fatal(\"zero sum failed\") }\n}\n"), 0o644)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Turn 1: clean edit to svc.go & svc_test.go populates oid-cache.
	_ = os.WriteFile(filepath.Join(dir, "svc.go"), []byte("package w44\nfunc Add(a, b int) int { return a + b }\nfunc Sub(a, b int) int { return a - b }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "svc_test.go"), []byte("package w44\nimport \"testing\"\nfunc TestAdd(t *testing.T) {\n\tsum := Add(10, 25)\n\tif sum != 35 { t.Fatalf(\"add mismatch: %d\", sum) }\n\tif Add(-5, 5) != 0 { t.Fatal(\"zero sum failed\") }\n}\nfunc TestSub(t *testing.T) {\n\tfor _, tc := range []struct{ x, y, want int }{{9, 4, 5}, {0, 3, -3}} {\n\t\tif got := Sub(tc.x, tc.y); got != tc.want { t.Errorf(\"sub %d\", got) }\n\t}\n}\n"), 0o644)

	ctx := context.Background()
	repo, headSHA, err := gitrepo.OpenFast(ctx, dir)
	if err != nil {
		t.Fatalf("OpenFast: %v", err)
	}
	changes, err := repo.DiffWorkingTreeFast(ctx)
	if err != nil {
		t.Fatalf("DiffWorkingTreeFast: %v", err)
	}
	p := astcore.NewParser()
	rep1, err := RunStopDiffOnly(ctx, repo, p, changes, Options{
		BaseRef:    "HEAD",
		CurrentSHA: headSHA,
		Config:     config.Default(),
	})
	if err != nil || rep1.BlockerCount != 0 {
		t.Fatalf("Turn 1 expected 0 blockers, got err=%v blockers=%d findings=%+v", err, rep1.BlockerCount, rep1.Findings)
	}
	oidEntries, _ := os.ReadDir(filepath.Join(repo.SharedCacheDir(), stopOIDFactsDirName))
	if len(oidEntries) == 0 {
		t.Fatalf("expected oid-cache entries after Turn 1 Stop")
	}

	// Turn 2: svc.go skipped (unchanged), svc_test.go deletes TestAdd -> must STILL catch TEST_DELETED!
	_ = os.WriteFile(filepath.Join(dir, "svc_test.go"), []byte("package w44\nimport \"testing\"\nfunc TestSub(t *testing.T) {\n\tfor _, tc := range []struct{ x, y, want int }{{9, 4, 5}, {0, 3, -3}} {\n\t\tif got := Sub(tc.x, tc.y); got != tc.want { t.Errorf(\"sub %d\", got) }\n\t}\n}\n"), 0o644)
	rep2, err := RunStopDiffOnly(ctx, repo, p, changes, Options{
		BaseRef:           "HEAD",
		CurrentSHA:        headSHA,
		Config:            config.Default(),
		SkipVerifiedPaths: map[string]bool{"svc.go": true},
	})
	if err != nil {
		t.Fatalf("Turn 2 error: %v", err)
	}
	foundDel := false
	for _, f := range rep2.Findings {
		if f.RuleID == "TEST_DELETED" {
			foundDel = true
		}
	}
	if !foundDel {
		t.Fatalf("expected Turn 2 with SkipVerifiedPaths[svc.go] to still catch TEST_DELETED, got %+v", rep2.Findings)
	}
}
