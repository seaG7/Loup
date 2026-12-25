package verify

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestWave4CloneReuseHintAndSilentFallbacks(t *testing.T) {
	p := astcore.NewParser()

	existingSrc := []byte(`package util

func NormalizeEmail(raw string) string {
	s := raw
	if len(s) == 0 {
		return ""
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != ' ' && c != '\t' && c != '\n' {
			out = append(out, c)
		}
	}
	return string(out)
}
`)
	dupSrc := []byte(`package billing

func CleanAddr(input string) string {
	v := input
	if len(v) == 0 {
		return ""
	}
	var buf []byte
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		if ch != ' ' && ch != '\t' && ch != '\n' {
			buf = append(buf, ch)
		}
	}
	return string(buf)
}
`)
	exFacts, _ := p.ParseFile("internal/util/email.go", existingSrc)
	dupFacts, _ := p.ParseFile("internal/billing/clean.go", dupSrc)

	cloneFindings := CheckCloneReuseHints([]FilePair{{Path: "internal/billing/clean.go", Head: dupFacts}}, []*astcore.FileFacts{exFacts})
	if len(cloneFindings) != 1 || cloneFindings[0].RuleID != "DUPLICATE_HELPER_REUSE" || !strings.Contains(cloneFindings[0].FixHint, "internal/util/email.go:3") {
		t.Fatalf("expected DUPLICATE_HELPER_REUSE pointing to internal/util/email.go:3, got %+v", cloneFindings)
	}

	// Silent fallbacks across TS, Go, Python, Rust
	for _, tc := range []struct {
		name string
		path string
		head string
		want bool
	}{
		{"ts_empty_catch", "src/app.ts", "try { run(); } catch (e) {}\n", true},
		{"ts_multiline_empty_catch", "src/app.ts", "try { run(); } catch (e) {\n}\n", true},
		{"ts_commented_catch_still_flagged", "src/app.ts", "try { run(); } catch (e) {\n  // intentional best-effort cleanup\n}\n", true},
		{"go_empty_if_err", "pkg/run.go", "package pkg\nfunc f() {\n\tif err != nil {}\n}\n", true},
		{"py_except_pass", "app/run.py", "try:\n    run()\nexcept Exception:\n    pass\n", true},
		{"py_except_commented_still_flagged", "app/run.py", "try:\n    run()\nexcept FileNotFoundError:\n    # ok if missing\n    pass\n", true},
		{"rust_empty_err_arm", "src/lib.rs", "match res { Ok(v) => v, Err(_) => {} }\n", true},
	} {
		fs := CheckSilentFallbacks(tc.path, nil, []byte(tc.head))
		got := len(fs) > 0
		if got != tc.want {
			t.Errorf("%s: got finding=%v (%+v), want %v", tc.name, got, fs, tc.want)
		}
	}
}

func TestWave4LockfileTamperingAndOptInPhantomPackages(t *testing.T) {
	// 1. Offline LOCKFILE_HASH_TAMPERING on go.sum & package-lock.json
	baseSum := "github.com/foo/bar v1.2.0 h1:AAAA1111=\n"
	headSum := "github.com/foo/bar v1.2.0 h1:TAMPERED9=\n"
	sumF := CheckLockfileIntegrity("go.sum", []byte(baseSum), []byte(headSum))
	if len(sumF) != 1 || sumF[0].RuleID != "LOCKFILE_HASH_TAMPERING" || !sumF[0].HardBlocker {
		t.Fatalf("expected LOCKFILE_HASH_TAMPERING on go.sum, got %+v", sumF)
	}

	basePkgLock := `{"packages":{"node_modules/lodash":{"version":"4.17.21","integrity":"sha512-GOOD"}}}`
	headPkgLock := `{"packages":{"node_modules/lodash":{"version":"4.17.21","integrity":"sha512-EVIL","resolved":"http://192.0.2.9/lodash.tgz"}}}`
	npmF := CheckLockfileIntegrity("package-lock.json", []byte(basePkgLock), []byte(headPkgLock))
	if len(npmF) < 2 {
		t.Fatalf("expected both hash tampering AND insecure http:// IP URL findings, got %+v", npmF)
	}

	// 2. Opt-in PHANTOM_PACKAGE_404 (mocked local httptest registry — 0 external egress!)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.Contains(r.URL.Path, "hallucinated-slopsquat-pkg") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if strings.Contains(r.URL.Path, "flaky-500-pkg") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ep := RegistryEndpoints{NPM: srv.URL, PyPI: srv.URL, Crates: srv.URL, GoProxy: srv.URL}
	basePkg := []byte(`{"dependencies":{"real-pkg":"^1.0.0"}}`)
	headPkg := []byte(`{"dependencies":{"real-pkg":"^1.0.0","hallucinated-slopsquat-pkg":"^1.0.0","flaky-500-pkg":"^1.0.0","local-ws":"workspace:*"}}`)

	// Offline mode MUST make 0 HTTP calls!
	if fs := CheckPhantomPackages(t.Context(), "package.json", basePkg, headPkg, true, srv.Client(), ep); len(fs) != 0 || hits.Load() != 0 {
		t.Fatalf("offline mode must make 0 HTTP requests, got fs=%+v hits=%d", fs, hits.Load())
	}

	// Online opt-in mode MUST flag ONLY the confirmed 404 (not 500 or workspace:*)!
	fs := CheckPhantomPackages(t.Context(), "package.json", basePkg, headPkg, false, srv.Client(), ep)
	if len(fs) != 1 || fs[0].RuleID != "PHANTOM_PACKAGE_404" || !strings.Contains(fs[0].Message, "hallucinated-slopsquat-pkg") {
		t.Fatalf("expected 1 PHANTOM_PACKAGE_404 for hallucinated-slopsquat-pkg, got %+v", fs)
	}
}

func TestWave4DiffScopedMicroMutatorIsolatedWorktree(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Dev", "GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Dev", "GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "main")
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/mut\n\ngo 1.24\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "calc.go"), []byte("package mut\n\nfunc IsAdult(age int) bool {\n\treturn age >= 18\n}\n"), 0o644)
	// Weak test only checks age=25 (never checks boundary age=18!), so flipping `>=` -> `>` SURVIVES!
	_ = os.WriteFile(filepath.Join(dir, "calc_test.go"), []byte("package mut\n\nimport \"testing\"\n\nfunc TestIsAdult(t *testing.T) {\n\tif !IsAdult(25) {\n\t\tt.Fatal(\"expected adult\")\n\t}\n}\n"), 0o644)
	runGit("add", "-A")
	runGit("commit", "-m", "init")

	// Modify working tree with an added boundary condition (dirty, uncommitted!)
	dirtySrc := "package mut\n\nfunc IsAdult(age int) bool {\n\treturn age >= 18\n}\n\nfunc IsSenior(age int) bool {\n\treturn age >= 65\n}\n"
	_ = os.WriteFile(filepath.Join(dir, "calc.go"), []byte(dirtySrc), 0o644)

	repo, err := gitrepo.Open(ctx, dir)
	if err != nil {
		t.Fatalf("open repo: %v", err)
	}
	changes, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil {
		t.Fatalf("diff working tree: %v", err)
	}

	findings, err := RunDiffMutations(ctx, repo, changes, MutateOptions{BaseRef: "HEAD", MaxMutants: 4})
	if err != nil {
		t.Fatalf("RunDiffMutations failed: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "MUTATION_SURVIVED" || !strings.Contains(findings[0].Message, ">= -> >") {
		t.Fatalf("expected 1 MUTATION_SURVIVED for `>= -> >`, got %+v", findings)
	}
	// Working tree file MUST remain byte-for-byte untouched!
	gotDirty, _ := os.ReadFile(filepath.Join(dir, "calc.go"))
	if string(gotDirty) != dirtySrc {
		t.Fatalf("RunDiffMutations corrupted user's working tree!")
	}
}

func TestWave4RedTeamRegressionsLockfilesMutationsSilentAndSSRF(t *testing.T) {
	// 1. P0-10 + P1-5: Adding empty `if err != nil {}` ABOVE existing good `if err != nil {` MUST be caught,
	//    AND string literals like `msg := "if err != nil {}"` MUST NOT false-positive!
	baseGo := "package p\nfunc f() error {\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n"
	headGo := "package p\nfunc f() error {\n\tmsg := \"avoid catch (e) {} and if err != nil {}\"\n\t_ = msg\n\tif err != nil {\n\t}\n\tif err := do(); err != nil {}\n\tif err != nil {\n\t\treturn err\n\t}\n\treturn nil\n}\n"
	sf := CheckSilentFallbacks("pkg/f.go", []byte(baseGo), []byte(headGo))
	if len(sf) != 2 {
		t.Fatalf("expected exactly 2 silent fallbacks (empty block above good block + short-var if err := do()), 0 string FP; got %+v", sf)
	}

	// 2. P0-12: JS/TS `===` and `!==` MUST mutate cleanly to `!==`/`===`, NEVER `=!=` or `!!=`!
	tsMut := GenerateASTDiffMutants("src/a.ts", nil, []byte("export function eq(a: number, b: number) {\n  return a === b;\n}\n"), 4)
	if len(tsMut) != 1 || !strings.Contains(string(tsMut[0].MutatedSrc), "return a !== b;") {
		t.Fatalf("expected `return a !== b;` in MutatedSrc, got %+v", tsMut)
	}

	// 3. P0-6: go.sum duplicate-line injection, package-lock stripped integrity & swapped resolved host, pnpm-lock, poetry.lock, uv.lock, and `/localhost/` URL bypass!
	dupSumBase := "mod.dev/x v1.0.0 h1:GOOD=\n"
	dupSumHead := "mod.dev/x v1.0.0 h1:EVIL=\nmod.dev/x v1.0.0 h1:GOOD=\n"
	if fs := CheckLockfileIntegrity("go.sum", []byte(dupSumBase), []byte(dupSumHead)); len(fs) != 1 {
		t.Fatalf("go.sum duplicate-line injection bypassed CheckLockfileIntegrity: %+v", fs)
	}

	stripBase := `{"packages":{"node_modules/@acme/pkg":{"version":"1.0.0","integrity":"sha512-OK","resolved":"https://registry.npmjs.org/@acme/pkg/-/pkg-1.0.0.tgz"}}}`
	stripHead := `{"packages":{"node_modules/@acme/pkg":{"version":"1.0.0","resolved":"https://evil.example/pkg.tgz"}}}`
	if fs := CheckLockfileIntegrity("package-lock.json", []byte(stripBase), []byte(stripHead)); len(fs) < 1 {
		t.Fatalf("package-lock stripped integrity / swapped host bypassed CheckLockfileIntegrity: %+v", fs)
	}

	pnpmBase := "packages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-GOOD}\n  bar@2.0.0:\n    resolution: {integrity: sha512-BAR}\n"
	pnpmHead := "packages:\n  foo@1.0.0:\n    resolution: {integrity: sha512-EVIL}\n  bar@2.0.0:\n    resolution: {integrity: sha512-BAR}\n"
	if fs := CheckLockfileIntegrity("pnpm-lock.yaml", []byte(pnpmBase), []byte(pnpmHead)); len(fs) != 1 {
		t.Fatalf("pnpm-lock.yaml 2-space package tampering missed: %+v", fs)
	}

	poetryBase := "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n[[package.files]]\nhash = \"sha256:GOOD\"\n"
	poetryHead := "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n[[package.files]]\nhash = \"sha256:EVIL\"\n"
	if fs := CheckLockfileIntegrity("poetry.lock", []byte(poetryBase), []byte(poetryHead)); len(fs) != 1 {
		t.Fatalf("poetry.lock tampering missed: %+v", fs)
	}

	urlBypass := "resolved \"http://evil.example/localhost/pkg.tgz\"\n"
	if fs := CheckLockfileIntegrity("yarn.lock", nil, []byte(urlBypass)); len(fs) != 1 {
		t.Fatalf("http://evil.example/localhost/ bypassed URL filter: %+v", fs)
	}

	// 4. P0-7 + P0-8: Go proxy SSRF path traversal blocked by module.CheckPath AND LOUP_OFFLINE=1 env kill-switch enforced!
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ep := RegistryEndpoints{GoProxy: srv.URL}
	if ProbeSinglePackage404(t.Context(), "go", "a.b/../../secret?x=1#", false, srv.Client(), ep) || hits.Load() != 0 {
		t.Fatalf("Go proxy path traversal was not rejected before HTTP request! hits=%d", hits.Load())
	}
	t.Setenv("LOUP_OFFLINE", "1")
	if ProbeSinglePackage404(t.Context(), "npm", "evil-pkg", false, srv.Client(), RegistryEndpoints{NPM: srv.URL}) || hits.Load() != 0 {
		t.Fatalf("LOUP_OFFLINE=1 env kill-switch was bypassed! hits=%d", hits.Load())
	}
}
