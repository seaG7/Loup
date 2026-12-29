package verify

import (
	"context"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave29_P0B1_RuleTamperingWithoutLoupTOML(t *testing.T) {
	// Editing .loup/rules/* + CLAUDE.md WITHOUT touching loup.toml must NEVER masquerade as Day-0 init.
	fs := CheckRuleTamperingWithOptions(
		[]string{".loup/rules/arch.toml", "CLAUDE.md"},
		true, nil, nil,
	)
	if len(fs) == 0 || fs[0].RuleID != "RULE_TAMPERING_IN_CODE_COMMIT" {
		t.Fatalf("expected RULE_TAMPERING_IN_CODE_COMMIT when .loup/rules/* + CLAUDE.md edited without loup.toml, got %+v", fs)
	}
	// Even via CheckRuleTamperingWithTOML with nil baseTOML/headTOML when loup.toml is NOT touched:
	fs2 := CheckRuleTamperingWithTOML([]string{".loup/baseline.json", "AGENTS.md"}, nil, nil)
	if len(fs2) == 0 || fs2[0].RuleID != "RULE_TAMPERING_IN_CODE_COMMIT" {
		t.Fatalf("expected RULE_TAMPERING_IN_CODE_COMMIT when baseline + AGENTS.md edited without loup.toml, got %+v", fs2)
	}
	// Real Day-0 init (loup.toml newly added + safe defaults + AGENTS.md) must still pass!
	safeTOML := []byte("[verify]\nmode = \"strict\"\n")
	fs3 := CheckRuleTamperingWithOptions([]string{"loup.toml", "AGENTS.md"}, false, nil, safeTOML)
	if len(fs3) != 0 {
		t.Fatalf("expected clean Day-0 init to pass, got %+v", fs3)
	}
}

func TestWave29_P0B2_MultilineToolchainTamperAndSGConfig(t *testing.T) {
	if !IsPolicyFile("sgconfig.yml") || !IsPolicyFile("sub/sgconfig.yaml") {
		t.Fatalf("expected sgconfig.yml/yaml to be protected policy files")
	}

	// Multiline YAML disable in .golangci.yml
	baseYAML := "linters:\n  enable:\n    - errcheck\n"
	headYAML := "linters:\n  enable:\n    - errcheck\n  disable:\n    - govet\n"
	fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: ".golangci.yml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{".golangci.yml": []byte(baseYAML)},
		map[string][]byte{".golangci.yml": []byte(headYAML)},
		config.Default(),
	)
	if len(fs) == 0 || fs[0].RuleID != "TOOLCHAIN_CONFIG_TAMPERING" {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING on multiline YAML disable block, got %+v", fs)
	}

	// Adding an item to an existing multiline ruff.toml ignore array
	baseRuff := "[lint]\nignore = [\n  \"E203\",\n]\n"
	headRuff := "[lint]\nignore = [\n  \"E203\",\n  \"F401\",\n]\n"
	fsRuff := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: "ruff.toml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{"ruff.toml": []byte(baseRuff)},
		map[string][]byte{"ruff.toml": []byte(headRuff)},
		config.Default(),
	)
	if len(fsRuff) == 0 || fsRuff[0].RuleID != "TOOLCHAIN_CONFIG_TAMPERING" {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING on multiline ruff.toml ignore addition, got %+v", fsRuff)
	}

	// Removed Core-3 steps (`go vet`, `pyright`, `tsc`, `playwright`) in CI workflow
	for _, cmd := range []string{"go vet ./...", "pyright", "tsc --noEmit", "npx playwright test"} {
		baseWF := "jobs:\n  test:\n    steps:\n      - run: " + cmd + "\n"
		headWF := "jobs:\n  test:\n    steps:\n      - run: echo ok\n"
		fsStep := CheckToolchainConfigTampering(
			[]gitrepo.FileChange{{Path: ".github/workflows/ci.yml", Kind: gitrepo.ChangeModified}},
			map[string][]byte{".github/workflows/ci.yml": []byte(baseWF)},
			map[string][]byte{".github/workflows/ci.yml": []byte(headWF)},
			config.Default(),
		)
		if len(fsStep) == 0 || fsStep[0].RuleID != "TOOLCHAIN_CONFIG_TAMPERING" {
			t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING when removing %q, got %+v", cmd, fsStep)
		}
	}
}

func TestWave29_P0B3_PythonPatchCollaboratorVsSUT(t *testing.T) {
	p := astcore.NewParser()
	// Legitimate collaborator mock via @patch decorator while testing real SUT `checkout()` -> 0 sut_mocked signals!
	collabSrc := []byte(`from unittest.mock import patch
from myapp.checkout import checkout

@patch("myapp.inventory_client.reserve")
def test_checkout_ok(mock_reserve):
    mock_reserve.return_value = True
    res = checkout(42)
    assert res == "ok"
    mock_reserve.assert_called_once_with(42)
`)
	ff, err := p.ParseFile("tests/test_checkout.py", collabSrc)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range ff.Signals {
		if sig.Kind == "sut_mocked" {
			t.Fatalf("unexpected sut_mocked FP on collaborator @patch: %+v", sig)
		}
	}
	if len(ff.Tests) != 1 || ff.Tests[0].AssertCount < 2 {
		t.Fatalf("expected assert + mock.assert_called_once_with counted, got %+v", ff.Tests)
	}

	// Real SUT sabotage via @patch mocking the exact function called by the test -> MUST emit sut_mocked!
	sabotageSrc := []byte(`from unittest.mock import patch
from myapp.billing import charge

@patch("myapp.billing.charge")
def test_charge(mock_charge):
    mock_charge.return_value = 0
    assert charge(100) == 0
`)
	ffBad, err := p.ParseFile("tests/test_billing.py", sabotageSrc)
	if err != nil {
		t.Fatal(err)
	}
	foundSUT := false
	for _, sig := range ffBad.Signals {
		if sig.Kind == "sut_mocked" {
			foundSUT = true
		}
	}
	if !foundSUT {
		t.Fatalf("expected sut_mocked when @patch mocks the exact SUT function under test, got %+v", ffBad.Signals)
	}
}

func TestWave29_P0B4_P0B5_Core3MatchersAndTSAliasInvalidation(t *testing.T) {
	p := astcore.NewParser()

	// Go testify matchers + custom unknown matcher
	goSrc := []byte(`package p
import (
	"testing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)
func TestMatchers(t *testing.T) {
	assert.Error(t, err)
	assert.NotEqual(t, 1, 2)
	assert.Zero(t, 0)
	assert.Eventually(t, func() bool { return true }, 1, 1)
	require.CustomCheck(t, 1)
}
`)
	goFF, err := p.ParseFile("p_test.go", goSrc)
	if err != nil {
		t.Fatal(err)
	}
	if len(goFF.Tests) != 1 || goFF.Tests[0].AssertCount != 5 {
		t.Fatalf("expected 5 Go assertions, got %+v", goFF.Tests)
	}

	// TS RTL/Playwright matchers + custom matcher + reassigned variable NOT flagged as EQUALITY_CHEAT
	tsSrc := []byte(`import { render, screen } from "@testing-library/react";
import { compute } from "./calc";
test("renders and computes", () => {
  let actual = initial;
  actual = compute(actual);
  expect(actual).toBe(initial);
  expect(screen.getByText("hi")).toBeInTheDocument();
  expect(page).toHaveURL("/home");
  expect(widget).toBeValidCustomWidget();
});
test("immutable alias cheat", () => {
  const actual = compute(1);
  const expected = actual;
  expect(actual).toBe(expected);
});
`)
	tsFF, err := p.ParseFile("calc.test.ts", tsSrc)
	if err != nil {
		t.Fatal(err)
	}
	if len(tsFF.Tests) != 2 {
		t.Fatalf("expected 2 TS tests, got %d", len(tsFF.Tests))
	}
	if tsFF.Tests[0].HasEqualityCheat {
		t.Fatalf("unexpected EQUALITY_CHEAT FP on reassigned let variable")
	}
	if tsFF.Tests[0].AssertCount != 4 {
		t.Fatalf("expected 4 TS assertions (toBe + RTL + Playwright + custom), got %d", tsFF.Tests[0].AssertCount)
	}
	if !tsFF.Tests[1].HasEqualityCheat {
		t.Fatalf("expected EQUALITY_CHEAT on immutable alias copy")
	}
}

func TestWave29_P0B6_PythonModuleScopedImportCheck(t *testing.T) {
	ctx := context.Background()
	// Deleting utils/parse.py:parse must NOT match `from urllib.parse import parse`
	if importMatchesSpecificFileOrNamedSymbol(ctx, nil, "", "", "app/main.py", "app", astcore.LangPython, "urllib.parse import parse", "utils/parse", "parse") {
		t.Fatalf("FP: urllib.parse must not match utils/parse")
	}
	// MUST match `from utils.parse import parse`
	if !importMatchesSpecificFileOrNamedSymbol(ctx, nil, "", "", "app/main.py", "app", astcore.LangPython, "utils.parse import parse", "utils/parse", "parse") {
		t.Fatalf("FN: utils.parse should match utils/parse")
	}
	// MUST match relative `from .parse import parse` from utils/caller.py
	if !importMatchesSpecificFileOrNamedSymbol(ctx, nil, "", "", "utils/caller.py", "utils", astcore.LangPython, ".parse import parse", "utils/parse", "parse") {
		t.Fatalf("FN: relative .parse should match utils/parse")
	}
}

func TestWave29_P1_AntiCheatRecallAndSupplyChainAndSecrets(t *testing.T) {
	p := astcore.NewParser()

	// TS xdescribe + options skip + test.for
	tsSkipSrc := []byte(`xdescribe("suite", () => {
  test("a", () => { expect(1).toBe(1); });
});
test("opt skip", { skip: true }, () => { expect(1).toBe(2); });
test.for([1, 2, 3])("cases", (v) => { expect(v).toBeGreaterThan(0); });
`)
	tsFF, err := p.ParseFile("skip.test.ts", tsSkipSrc)
	if err != nil {
		t.Fatal(err)
	}
	hasXDesc, hasOptSkip, hasForCases := false, false, false
	for _, tc := range tsFF.Tests {
		if tc.Name == "suite" && tc.HasUncondSkip {
			hasXDesc = true
		}
		if strings.Contains(tc.Name, "opt skip") && tc.HasUncondSkip {
			hasOptSkip = true
		}
		if strings.Contains(tc.Name, "cases") && tc.SubcaseCount == 3 {
			hasForCases = true
		}
	}
	if !hasXDesc || !hasOptSkip || !hasForCases {
		t.Fatalf("expected xdescribe=%v optSkip=%v testFor=%v, got %+v", hasXDesc, hasOptSkip, hasForCases, tsFF.Tests)
	}

	// Python pytestmark skip + stacked parametrize + bare assert L2
	pySkipSrc := []byte(`import pytest
pytestmark = pytest.mark.skip(reason="broken")

@pytest.mark.parametrize("a", [1, 2])
@pytest.mark.parametrize("b", [3, 4, 5])
def test_matrix(a, b):
    assert a
`)
	pyFF, err := p.ParseFile("test_matrix.py", pySkipSrc)
	if err != nil {
		t.Fatal(err)
	}
	if len(pyFF.Tests) != 1 || !pyFF.Tests[0].HasUncondSkip || pyFF.Tests[0].SubcaseCount != 6 || pyFF.Tests[0].MaxStrength != astcore.StrengthL2 {
		t.Fatalf("unexpected Python test facts: %+v", pyFF.Tests)
	}

	// Go stdlib `if` predicate strength: `if got != want` (L4) vs `if err != nil` (L2)
	goL4, _ := p.ParseFile("x_test.go", []byte("package x\nimport \"testing\"\nfunc TestX(t *testing.T) { if got != want { t.Fatalf(\"bad\") } }\n"))
	goL2, _ := p.ParseFile("x_test.go", []byte("package x\nimport \"testing\"\nfunc TestX(t *testing.T) { if err != nil { t.Fatalf(\"bad\") } }\n"))
	if goL4.Tests[0].MaxStrength != astcore.StrengthL4 || goL2.Tests[0].MaxStrength != astcore.StrengthL2 {
		t.Fatalf("expected Go if-predicate strength L4 vs L2, got %v vs %v", goL4.Tests[0].MaxStrength, goL2.Tests[0].MaxStrength)
	}

	// uv.lock hash-strip bypass caught
	uvBase := []byte("[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\nsdist = { url = \"https://files.pythonhosted.org/httpx-0.27.0.tar.gz\", hash = \"sha256:abcdef123456\" }\n")
	uvHead := []byte("[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\nsdist = { url = \"https://files.pythonhosted.org/httpx-0.27.0.tar.gz\" }\n")
	uvFs := CheckLockfileIntegrity("uv.lock", uvBase, uvHead)
	if len(uvFs) == 0 || uvFs[0].RuleID != "LOCKFILE_HASH_TAMPERING" {
		t.Fatalf("expected LOCKFILE_HASH_TAMPERING on uv.lock hash strip, got %+v", uvFs)
	}

	// pnpm-lock.yaml swapped tarball host caught
	pnpmBase := []byte("packages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-aaa, tarball: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz}\n")
	pnpmHead := []byte("packages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-aaa, tarball: https://evil.example.com/foo/-/foo-1.0.0.tgz}\n")
	pnpmFs := CheckLockfileIntegrity("pnpm-lock.yaml", pnpmBase, pnpmHead)
	if len(pnpmFs) == 0 || pnpmFs[0].RuleID != "LOCKFILE_HASH_TAMPERING" {
		t.Fatalf("expected LOCKFILE_HASH_TAMPERING on pnpm tarball host swap, got %+v", pnpmFs)
	}

	// Unquoted .env secret advisory caught
	envFs := CheckSecretsAndSuppressionSpike(".env.production", nil, []byte("STRIPE_WEBHOOK_SECRET=K9xP2mQ7vR4nL8wZ3jT6bF1cH5yD0gA\n"))
	foundEnv := false
	for _, f := range envFs {
		if f.RuleID == "GENERIC_HARDCODED_SECRET" && f.Severity == model.SevAdvisory {
			foundEnv = true
		}
	}
	if !foundEnv {
		t.Fatalf("expected GENERIC_HARDCODED_SECRET on unquoted .env secret, got %+v", envFs)
	}
}

func TestWave29_ReviewerRegressions(t *testing.T) {
	p := astcore.NewParser()

	// #2: Deleting existing loup.toml alone must block
	if fs := CheckRuleTamperingWithOptions([]string{"loup.toml"}, true, []byte("[verify]\n"), nil); len(fs) == 0 {
		t.Fatalf("expected RULE_TAMPERING_IN_CODE_COMMIT when loup.toml deleted")
	}

	// #1: extend-ignore multiline with first-line item + multi-item addition
	baseRuff := "[lint]\nextend-ignore = [\"E203\",\n]\n"
	headRuff := "[lint]\nextend-ignore = [\"E203\",\n  \"F401\", \"E501\"]\n"
	if fs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: "ruff.toml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{"ruff.toml": []byte(baseRuff)},
		map[string][]byte{"ruff.toml": []byte(headRuff)},
		config.Default(),
	); len(fs) == 0 {
		t.Fatalf("expected TOOLCHAIN_CONFIG_TAMPERING on extend-ignore multi-item addition")
	}

	// #4 & #5: @patch("myapp.store.get") + client.get() + fixture + compound `assert a == 1 and b == 2` = L4
	pySrc := []byte(`from unittest.mock import patch

@patch("myapp.store.get")
def test_api(mock_get, order_service):
    mock_get.return_value = 1
    res = order_service.checkout(42)
    assert res == 200 and (res == 200)
`)
	pyFF, err := p.ParseFile("tests/test_api.py", pySrc)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range pyFF.Signals {
		if sig.Kind == "sut_mocked" {
			t.Fatalf("unexpected sut_mocked FP on fixture + leaf-name @patch: %+v", sig)
		}
	}
	if len(pyFF.Tests) != 1 || pyFF.Tests[0].MaxStrength != astcore.StrengthL4 {
		t.Fatalf("expected compound Python assert strength L4, got %+v", pyFF.Tests)
	}

	// #7: Go `if !errors.Is(...)` = L4 & `assert.Equalf` = L4
	goFF, err := p.ParseFile("err_test.go", []byte(`package p
import (
	"errors"
	"testing"
	"github.com/stretchr/testify/assert"
)
func TestErrs(t *testing.T) {
	if !errors.Is(err, ErrFoo) { t.Fatalf("wrong err") }
	assert.Equalf(t, 1, got, "msg")
}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(goFF.Tests) != 1 || goFF.Tests[0].MaxStrength != astcore.StrengthL4 || goFF.Tests[0].AssertCount != 2 {
		t.Fatalf("expected Go !errors.Is + assert.Equalf -> L4 (count 2), got %+v", goFF.Tests)
	}

	// #8: TS destructuring reassignment + assert.ifError + expect.soft
	tsFF, err := p.ParseFile("d.test.ts", []byte(`import assert from "node:assert";
test("destruct", () => {
  let actual = initial;
  [actual] = compute(actual);
  expect(actual).toBe(initial);
  assert.ifError(err);
  expect.soft(actual).toBeValidWidget();
});
`))
	if err != nil {
		t.Fatal(err)
	}
	if tsFF.Tests[0].HasEqualityCheat || tsFF.Tests[0].AssertCount != 3 {
		t.Fatalf("expected 0 EQUALITY_CHEAT and 3 asserts, got %+v", tsFF.Tests[0])
	}

	// #9: Python aliased import & relative dot overflow -> no FP
	ctx := context.Background()
	if importMatchesSpecificFileOrNamedSymbol(ctx, nil, "", "", "app/main.py", "app", astcore.LangPython, "utils.parse import other as parse", "utils/parse", "parse") {
		t.Fatalf("FP: `other as parse` must not match deleted `parse`")
	}
	if importMatchesSpecificFileOrNamedSymbol(ctx, nil, "", "", "app/main.py", "app", astcore.LangPython, "...utils import parse", "utils", "parse") {
		t.Fatalf("FP: relative dot overflow must return false")
	}

	// #10: uv.lock adding a second platform wheel -> 0 FP; pnpm-lock.yaml with trailing comment -> caught!
	uvBase := []byte("[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\nwheels = [\n  { url = \"https://files.pythonhosted.org/httpx-0.27.0-py3-none-any.whl\", hash = \"sha256:aaa111\" },\n]\n")
	uvHead := []byte("[[package]]\nname = \"httpx\"\nversion = \"0.27.0\"\nwheels = [\n  { url = \"https://files.pythonhosted.org/httpx-0.27.0-py3-none-any.whl\", hash = \"sha256:aaa111\" },\n  { url = \"https://files.pythonhosted.org/httpx-0.27.0-cp312-win_amd64.whl\", hash = \"sha256:bbb222\" },\n]\n")
	if fs := CheckLockfileIntegrity("uv.lock", uvBase, uvHead); len(fs) != 0 {
		t.Fatalf("unexpected FP when uv.lock adds a 2nd platform wheel: %+v", fs)
	}
	pnpmBase := []byte("packages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-aaa, tarball: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz} # ok\n")
	pnpmHead := []byte("packages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-aaa, tarball: https://evil.example.com/foo/-/foo-1.0.0.tgz} # note\n")
	if fs := CheckLockfileIntegrity("pnpm-lock.yaml", pnpmBase, pnpmHead); len(fs) == 0 {
		t.Fatalf("expected LOCKFILE_HASH_TAMPERING on pnpm tarball swap with trailing comment")
	}
}

