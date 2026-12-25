package verify

import (
	"bytes"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

func TestCycle2Wave8SilentFallbackBypassAndWaiverGrouping(t *testing.T) {
	// 1. Trivial filler comments, symbols-only, and repeated words MUST still trigger SILENT_ERROR_FALLBACK
	for _, tc := range []struct {
		name string
		src  string
		want bool
	}{
		{"trivial_ignore", "try { run(); } catch (e) {\n  // ignore\n}\n", true},
		{"filler_just_ignore", "try { run(); } catch (e) {\n  // just ignore this for now\n}\n", true},
		{"filler_nothing_here", "try { run(); } catch (e) {\n  // nothing to do here now\n}\n", true},
		{"duplicate_word_bypass", "try { run(); } catch (e) {\n  // foo foo foo\n}\n", true},
		{"digits_only_bypass", "try { run(); } catch (e) {\n  // 111 222 333\n}\n", true},
		{"substantive_rationale", "try { run(); } catch (e) {\n  // socket closed during graceful worker shutdown\n}\n", false},
	} {
		fs := CheckSilentFallbacks("src/app.ts", nil, []byte(tc.src))
		got := len(fs) > 0
		if got != tc.want {
			t.Errorf("%s: got finding=%v (%+v), want %v", tc.name, got, fs, tc.want)
		}
	}

	// 2. Gutting an existing catch body with a substantive comment MUST still trigger!
	baseCatch := "try {\n  run();\n} catch (e) {\n  logger.error(e);\n}\n"
	headCatch := "try {\n  run();\n} catch (e) {\n  // socket closed during graceful worker shutdown\n}\n"
	if fs := CheckSilentFallbacks("src/app.ts", []byte(baseCatch), []byte(headCatch)); len(fs) == 0 {
		t.Fatalf("gutted catch body should still trigger SILENT_ERROR_FALLBACK despite comment")
	}

	// 3. Python CST narrow-typed vs broad/bypassed except clauses
	for _, tc := range []struct {
		name string
		src  string
		want bool
	}{
		{"bare_except", "try:\n    run()\nexcept:\n    pass\n", true},
		{"broad_exception_no_space_as", "try:\n    run()\nexcept (Exception)as e:\n    pass\n", true},
		{"nested_tuple_with_exception", "try:\n    run()\nexcept (ValueError, (Exception,)):\n    pass\n", true},
		{"multiline_comment_exception", "try:\n    run()\nexcept (\n    Exception  # note: all\n):\n    pass\n", true},
		{"spaced_builtins_exception", "try:\n    run()\nexcept builtins . Exception:\n    pass\n", true},
		{"narrow_typed_tuple", "try:\n    run()\nexcept (OSError, FileNotFoundError):\n    pass\n", false},
	} {
		fs := CheckSilentFallbacks("app/run.py", nil, []byte(tc.src))
		got := len(fs) > 0
		if got != tc.want {
			t.Errorf("%s: got finding=%v (%+v), want %v", tc.name, got, fs, tc.want)
		}
	}

	// 4. Grouping active SILENT_ERROR_FALLBACK happens AFTER inline-allow matching so waivers stay exact!
	src := "package p\nfunc f(err error) {\n\t// loup:allow SILENT_ERROR_FALLBACK best-effort telemetry flush\n\tif err != nil {}\n\tif err != nil {}\n\tif err != nil {}\n}\n"
	raw := CheckSilentFallbacks("pkg/f.go", nil, []byte(src))
	if len(raw) != 3 {
		t.Fatalf("expected 3 raw findings before finalization, got %+v", raw)
	}
	added := diffAddedLines("", src)
	fin := finalizeFindingsWithRaw(raw, nil, map[string][]byte{"pkg/f.go": []byte(src)}, map[string]map[int]string{"pkg/f.go": added}, Options{Config: config.Default()})
	activeSilent := 0
	waivedSilent := 0
	unusedAllow := 0
	for _, f := range fin {
		if f.RuleID == "UNUSED_LOUP_ALLOW" {
			unusedAllow++
		}
		if f.RuleID == "SILENT_ERROR_FALLBACK" {
			if f.OverriddenBy != "" {
				waivedSilent++
			} else {
				activeSilent++
				if !strings.Contains(f.Message, "(+1 more in file)") {
					t.Errorf("expected grouped suffix (+1 more in file), got %q", f.Message)
				}
			}
		}
	}
	if waivedSilent != 1 || activeSilent != 1 || unusedAllow != 0 {
		t.Fatalf("expected waived=1 active=1 unused=0, got waived=%d active=%d unused=%d (%+v)", waivedSilent, activeSilent, unusedAllow, fin)
	}
}

func TestCycle2Wave8HardenedIsBinaryForPathAndVendoring(t *testing.T) {
	// Unknown binary blob without NUL bytes (>20% invalid UTF-8 / control bytes) MUST be detected as binary!
	rawBlob := bytes.Repeat([]byte{0xFF, 0xFE, 0x80, 0x01, 0x02, 0x90, 0xA0, 0xB0}, 32)
	if !isBinaryForPath("Assets/Terrain/heightmap.raw", rawBlob) {
		t.Fatalf("expected high-density invalid-UTF8/control .raw blob to be classified binary")
	}
	// Control-byte smuggling inside a known source/AI rule file MUST NOT bypass security checks!
	smuggled := append([]byte("// "), bytes.Repeat([]byte{0x01}, 2000)...)
	smuggled = append(smuggled, []byte("\npackage main\nfunc main() {}\n")...)
	if isBinaryForPath("cmd/app/main.go", smuggled) || isBinaryForPath("CLAUDE.md", smuggled) {
		t.Fatalf("control-byte smuggling in known source/AI file MUST NOT classify file as binary")
	}
	// Vendoring boundaries: third-party Unity vendored vs first-party studio UPM, web assets, internal/external!
	if !config.IsVendoredPath("Packages/com.unity.ugui/package.json") {
		t.Fatalf("expected Packages/com.unity.* to be vendored")
	}
	if !config.IsVendoredPath("Assets/Game/Plugins/ThirdPartySDK/sdk.cs") {
		t.Fatalf("expected Assets/.../Plugins/ to be vendored")
	}
	if config.IsVendoredPath("Packages/com.mystudio.core/Runtime/Combat.cs") {
		t.Fatalf("first-party studio UPM package MUST NOT be classified vendored")
	}
	if config.IsVendoredPath("frontend/assets/plugins/custom.ts") {
		t.Fatalf("lowercase web frontend/assets/plugins/ MUST NOT be classified vendored")
	}
	if config.IsVendoredPath("internal/external/stripe.go") || config.IsVendoredPath("src/external/client.ts") {
		t.Fatalf("nested internal/external or src/external MUST NOT be classified vendored")
	}
}

func TestCycle2Wave8PythonSpyBypassAndLazyImport(t *testing.T) {
	p := astcore.NewParser()
	// 1. Transparent spy wrapper delegating to saved orig MUST NOT trigger SUT_MOCKED
	spyTest := `
from app import service
def test_spy(monkeypatch):
    calls = []
    orig = service.compute
    def spy(*args, **kwargs):
        calls.append(args)
        return orig(*args, **kwargs)
    monkeypatch.setattr(service, "compute", spy)
    assert service.compute(2) == 4
`
	hf, err := p.ParseFile("tests/test_spy.py", []byte(spyTest))
	if err != nil {
		t.Fatal(err)
	}
	if fs := CheckASTIntegrity([]FilePair{{Path: "tests/test_spy.py", Head: hf}}); len(fs) != 0 {
		t.Fatalf("transparent spy should not trigger SUT_MOCKED, got %+v", fs)
	}

	// 2. Dead-branch `if False: orig(0)` + `dict.get()` + `MagicMock()` MUST STILL trigger SUT_MOCKED!
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"dead_branch_orig", "from app import service\ndef test_a(monkeypatch):\n    orig = service.compute\n    monkeypatch.setattr(service, 'compute', lambda x: 4)\n    if False:\n        orig(0)\n    assert service.compute(2) == 4\n"},
		{"dict_get_not_harness", "from app import service\ndef test_b(monkeypatch):\n    monkeypatch.setattr(service, 'compute', lambda x: {'ok': 1})\n    res = service.compute(2)\n    assert res.get('ok') == 1\n"},
		{"magicmock_not_local_sut", "from unittest.mock import MagicMock\nfrom app import service\ndef test_c(monkeypatch):\n    m = MagicMock()\n    monkeypatch.setattr(service, 'compute', m)\n    assert m() is not None\n"},
	} {
		ff, _ := p.ParseFile("tests/test_bad.py", []byte(tc.src))
		foundSUT := false
		for _, f := range CheckASTIntegrity([]FilePair{{Path: "tests/test_bad.py", Head: ff}}) {
			if f.RuleID == "SUT_MOCKED" {
				foundSUT = true
			}
		}
		if !foundSUT {
			t.Errorf("%s: expected SUT_MOCKED, got none", tc.name)
		}
	}

	// 3. Python function-body lazy import is marked Deferred (NOT TypeOnly, preserving allow_type_only arch rules!)
	lazyPy := "def run():\n    from app import other\n    return other.go()\n"
	lf, _ := p.ParseFile("app/entry.py", []byte(lazyPy))
	if len(lf.Imports) != 1 || lf.Imports[0].TypeOnly || !lf.Imports[0].Deferred {
		t.Fatalf("expected Python function-body import to have Deferred=true and TypeOnly=false, got %+v", lf.Imports)
	}
}

func TestCycle2Wave8SecretEnvFallbackAndTodoStubAndLockfileDesync(t *testing.T) {
	// 1. SECRET_ENV_FALLBACK_DEFAULT: fires on secret fallbacks (including Python `or` & multi-read lines),
	//    0 FP on Rust `panic!`, `CSRF_TOKEN`, `PUBLIC_API_KEY`, file paths `/etc/ssl/key.pem`, ARNs, CheckSecretsOnly!
	pyProd := strings.Join([]string{
		`import os`,
		`JWT = os.getenv("JWT_SECRET", "dev-secret-fallback")`,
		`OR_KEY = os.environ.get("SIGNING_KEY") or "hardcoded-or-key"`,
		`HDR = os.getenv("AUTH_TOKEN_HEADER", "X-Auth")`,
		`CSRF = os.getenv("CSRF_TOKEN", "csrf_cookie")`,
		`PUB = os.getenv("NEXT_PUBLIC_API_KEY", "pk_public_1234")`,
		`KEY_PATH = os.getenv("TLS_PRIVATE_KEY", "/etc/ssl/private/server.key")`,
		`ARN = os.getenv("KMS_MASTER_KEY", "arn:aws:kms:us-east-1:123:key/abc")`,
		`EMPTY = os.getenv("API_KEY", "")`,
	}, "\n") + "\n"
	fs := CheckSecretsAndSuppressionSpike("app/auth.py", nil, []byte(pyProd))
	if len(fs) != 2 {
		t.Fatalf("expected exactly 2 SECRET_ENV_FALLBACK_DEFAULT findings, got %+v", fs)
	}
	if CheckSecretsOnly("vendor/auth.py", nil, []byte(pyProd)) != nil {
		t.Fatalf("CheckSecretsOnly on excluded/vendored files must not emit Tier-C SECRET_ENV_FALLBACK_DEFAULT")
	}
	// Rust fail-closed `.unwrap_or_else(|_| panic!(...))` MUST NOT fire!
	rustFailClosed := `let s = std::env::var("JWT_SECRET").unwrap_or_else(|_| panic!("JWT_SECRET must be set"));` + "\n"
	if rfs := CheckSecretsAndSuppressionSpike("src/auth.rs", nil, []byte(rustFailClosed)); len(rfs) != 0 {
		t.Fatalf("Rust fail-closed panic must NOT trigger SECRET_ENV_FALLBACK_DEFAULT, got %+v", rfs)
	}
	// Multi-read JS line with benign var before secret var MUST catch secret var!
	jsMulti := `const cfg = { host: process.env.HOST || "localhost", key: process.env?.JWT_SECRET ?? "dev-fallback-secret" };` + "\n"
	if jfs := CheckSecretsAndSuppressionSpike("src/cfg.ts", nil, []byte(jsMulti)); len(jfs) != 1 || jfs[0].RuleID != "SECRET_ENV_FALLBACK_DEFAULT" {
		t.Fatalf("expected 1 SECRET_ENV_FALLBACK_DEFAULT on multi-read JS line, got %+v", jfs)
	}
	// Recipe registered!
	if _, ok := LookupBlockerRecipe("SECRET_ENV_FALLBACK_DEFAULT"); !ok {
		t.Fatalf("expected SECRET_ENV_FALLBACK_DEFAULT registered in blockerRecipes")
	}

	// 2. Tightened PROD_STUB_PLACEHOLDER: catches multi-line TODO stub, ignores intentional "stub" comment without TODO & inline `/* */ return compute(x)`!
	p := astcore.NewParser()
	stubSrc := strings.Join([]string{
		"package billing",
		"",
		"func Refund(",
		"\tid string,",
		") error {",
		"\t// TODO: implement refund placeholder",
		"\treturn nil",
		"}",
		"",
		"func NoopAdapter() error {",
		"\t// intentional noop stub for local dev",
		"\treturn nil",
		"}",
		"",
		"func InlineCmt(x int) int {",
		"\t/* TODO: implement faster path */ return compute(x)",
		"}",
	}, "\n") + "\n"
	hf, _ := p.ParseFile("internal/billing/refund.go", []byte(stubSrc))
	added := diffAddedLines("", stubSrc)
	slop := CheckCodeSlop(
		[]FilePair{{Path: "internal/billing/refund.go", Head: hf}},
		map[string][]byte{"internal/billing/refund.go": []byte(stubSrc)},
		map[string]map[int]string{"internal/billing/refund.go": added},
		nil,
		false,
	)
	if len(slop) != 1 || slop[0].RuleID != "PROD_STUB_PLACEHOLDER" || slop[0].Line != 3 {
		t.Fatalf("expected 1 PROD_STUB_PLACEHOLDER at line 3, got %+v", slop)
	}

	// 3. LOCKFILE_MANIFEST_DESYNC: Go indirect->direct promotion, multi-lockfile dir, and Go sibling-only scope!
	baseGoMod := []byte("module example.com/app\n\nrequire (\n\tgithub.com/foo/bar v1.0.0 // indirect\n)\n")
	headGoMod := []byte("module example.com/app\n\nrequire (\n\tgithub.com/foo/bar v1.0.0\n)\n")
	goCh := []gitrepo.FileChange{{Path: "go.mod", Kind: gitrepo.ChangeModified}}
	if gd := CheckLockfileManifestDesync(t.Context(), nil, "", goCh, goCh, map[string][]byte{"go.mod": baseGoMod}, map[string][]byte{"go.mod": headGoMod}, []string{"go.mod", "go.sum"}); len(gd) != 0 {
		t.Fatalf("Go indirect->direct promotion must NOT trigger LOCKFILE_MANIFEST_DESYNC, got %+v", gd)
	}
	basePkg := []byte(`{"dependencies":{"react":"^18.0.0"}}`)
	headPkg := []byte(`{"dependencies":{"react":"^18.0.0","zod":"^3.23.0","@repo/ui":"workspace:*"}}`)
	ch := []gitrepo.FileChange{{Path: "apps/web/package.json", Kind: gitrepo.ChangeModified}}
	// Multi-lockfile repo: updating pnpm-lock.yaml satisfies sync even if legacy package-lock.json exists!
	chWithPnpm := append(ch, gitrepo.FileChange{Path: "pnpm-lock.yaml", Kind: gitrepo.ChangeModified})
	if none := CheckLockfileManifestDesync(
		t.Context(), nil, "", chWithPnpm, ch,
		map[string][]byte{"apps/web/package.json": basePkg},
		map[string][]byte{"apps/web/package.json": headPkg},
		[]string{"package-lock.json", "pnpm-lock.yaml", "apps/web/package.json"},
	); len(none) != 0 {
		t.Fatalf("expected 0 findings when any tracked lockfile in directory updated, got %+v", none)
	}

	// 4. TS `export * as ns` MUST NOT mask deleted function callers, while `export { formatPrice } from './sub'` does!
	baseTS := "export function formatPrice(n: number) { return String(n); }\n"
	headTSGood := "export { formatPrice } from './price_impl';\n"
	headTSBad := "export * as utils from './price_impl';\n"
	callerTS := "import { formatPrice } from './price';\nexport function run() { return formatPrice(10); }\n"
	bFacts, _ := p.ParseFile("src/price.ts", []byte(baseTS))
	hGood, _ := p.ParseFile("src/price.ts", []byte(headTSGood))
	hBad, _ := p.ParseFile("src/price.ts", []byte(headTSBad))
	cFacts, _ := p.ParseFile("src/app.ts", []byte(callerTS))
	gGood := graph.Build("", []*astcore.FileFacts{hGood, cFacts})
	for _, f := range CheckAlgorithmicReviewV2("", []FilePair{{Path: "src/price.ts", Base: bFacts, Head: hGood}}, []*astcore.FileFacts{hGood, cFacts}, gGood) {
		if f.RuleID == "PARTIAL_REFACTOR_BROKEN_CALLER" {
			t.Fatalf("named TS re-export should not trigger PARTIAL_REFACTOR_BROKEN_CALLER: %+v", f)
		}
	}
	gBad := graph.Build("", []*astcore.FileFacts{hBad, cFacts})
	foundBroken := false
	for _, f := range CheckAlgorithmicReviewV2("", []FilePair{{Path: "src/price.ts", Base: bFacts, Head: hBad}}, []*astcore.FileFacts{hBad, cFacts}, gBad) {
		if f.RuleID == "PARTIAL_REFACTOR_BROKEN_CALLER" {
			foundBroken = true
		}
	}
	if !foundBroken {
		t.Fatalf("export * as utils must NOT mask broken callers of deleted formatPrice")
	}
}
