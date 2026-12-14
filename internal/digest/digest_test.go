package digest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/model"
)

func TestLogDxCIPreservesFullAssertionDiffsAndCollapsesNoise(t *testing.T) {
	raw := []byte(`2026-12-13T00:00:01.000Z ##[group]Run go test ./...
2026-12-13T00:00:02.000Z go: downloading github.com/foo/bar v1.2.3
2026-12-13T00:00:03.000Z --- PASS: TestOK (0.00s)
2026-12-13T00:00:04.000Z --- FAIL: TestCalc (0.01s)
2026-12-13T00:00:04.001Z     calc_test.go:42: diff mismatch (-want +got):
2026-12-13T00:00:04.002Z       - Expected: {"id": "order-1234567890", "amount": "1250.50", "currency": "USD", "status": "filled", "retries": 3}
2026-12-13T00:00:04.003Z       + Received: {"id": "order-1234567890", "amount": "1250.00", "currency": "USD", "status": "pending", "retries": 0}
2026-12-13T00:00:04.004Z     /usr/local/go/src/testing/testing.go:1689
2026-12-13T00:00:04.005Z FAIL	github.com/acme/app/calc	0.02s
`)
	brief := ParseRawLog(raw)
	if len(brief.Failures) == 0 {
		t.Fatalf("expected failure extracted")
	}
	f := brief.Failures[0]
	if f.FailureClass != model.FailTestAssertion {
		t.Errorf("FailureClass = %q, want %q", f.FailureClass, model.FailTestAssertion)
	}
	if f.ReproCmd != "go test ./..." {
		t.Errorf("ReproCmd = %q, want 'go test ./...'", f.ReproCmd)
	}
	// Crucial LogDx-CI invariant: NEVER truncate full assertion diff at 120 chars!
	if !strings.Contains(f.Details, `"status": "pending", "retries": 0`) {
		t.Errorf("full assertion diff was truncated or lost: %s", f.Details)
	}
	if strings.Contains(f.Details, "TestOK") || strings.Contains(f.Details, "go: downloading") {
		t.Errorf("noise leaked into brief: %s", f.Details)
	}
}

func TestTypedToolAdaptersNonSARIFAndSARIFNormalizers(t *testing.T) {
	// 1. Squawk native JSON
	sq, err := ParseSquawkJSON([]byte(`[{"file":"migrations/01.sql","line":4,"rule_name":"adding-not-nullable-field","message":"breaks zero-downtime","level":"error"}]`))
	if err != nil || len(sq) != 1 || sq[0].Severity != model.SevBlocker || sq[0].RuleID != "squawk:adding-not-nullable-field" {
		t.Fatalf("unexpected squawk findings: %+v err=%v", sq, err)
	}

	// 2. OASDiff native JSON
	oas, err := ParseOASDiffJSON([]byte(`[{"id":"endpoint-removed","text":"GET /v1/orders removed","level":3,"source":"openapi.yaml"}]`))
	if err != nil || len(oas) != 1 || oas[0].Severity != model.SevBlocker {
		t.Fatalf("unexpected oasdiff findings: %+v err=%v", oas, err)
	}

	// 3. ast-grep --json=compact (0-based -> 1-based line!)
	sg, err := ParseAstGrepJSON([]byte(`[{"ruleId":"no-float-money","severity":"error","message":"use Decimal","file":"src/calc.py","range":{"start":{"line":9}}}]`))
	if err != nil || len(sg) != 1 || sg[0].Line != 10 || sg[0].Severity != model.SevBlocker {
		t.Fatalf("unexpected ast-grep findings: %+v err=%v", sg, err)
	}

	// 4. zizmor SARIF property-bag severity normalization
	ziz, err := ParseSARIF([]byte(`{"runs":[{"tool":{"driver":{"name":"zizmor"}},"results":[{"ruleId":"template-injection","level":"warning","properties":{"zizmor/severity":"High"},"message":{"text":"untrusted input"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///.github\\workflows\\ci.yml"},"region":{"startLine":18}}}]}]}]}`))
	if err != nil || len(ziz) != 1 || ziz[0].Severity != model.SevBlocker || ziz[0].File != ".github/workflows/ci.yml" {
		t.Fatalf("unexpected zizmor sarif findings: %+v err=%v", ziz, err)
	}

	// 5. Offline kill-switch blocks GitHub API fetch
	if _, err := FetchFailedGitHubRunLogs(t.Context(), "org/repo", "123", "tok", true); err == nil {
		t.Fatalf("expected offline mode to block network egress")
	}

	// 6. Biome JSON adapter (offset 14 is on line 2 after "const x = 1;\n")
	bio, err := ParseBiomeJSON([]byte(`{"diagnostics":[{"category":"lint/suspicious/noExplicitAny","severity":"error","description":"Unexpected any.","location":{"path":{"file":"src/app.ts"},"span":[14,18],"sourceCode":"const x = 1;\nlet y: any = 2;\n"}}]}`))
	if err != nil || len(bio) != 1 || bio[0].RuleID != "biome:lint/suspicious/noExplicitAny" || bio[0].Severity != model.SevBlocker || bio[0].Line != 2 {
		t.Fatalf("unexpected biome findings: %+v err=%v", bio, err)
	}
}

func TestWave3ClusteringGoSubtestDedupSnippetsAndAll6Classes(t *testing.T) {
	// 1. 50 identical failures collapse into 1 cluster (x50 occurrences) within tight token budget!
	var logBuf strings.Builder
	for i := range 50 {
		logBuf.WriteString("--- FAIL: TestCase")
		logBuf.WriteString(strings.Repeat("X", 1))
		logBuf.WriteString(string(rune('A' + i%26)))
		logBuf.WriteString(" (0.01s)\n    calc_test.go:42: panic: nil pointer dereference at 0xdeadbeef\n\n")
	}
	brief := ParseRawLog([]byte(logBuf.String()))
	if len(brief.Failures) != 1 || brief.Failures[0].Occurrences != 50 {
		t.Fatalf("expected 50 identical failures clustered into 1 (x50), got %d cluster(s): %+v", len(brief.Failures), brief.Failures)
	}
	rendered := brief.FormatTextWithBudget(500)
	if !strings.Contains(rendered, "(x50 occurrences)") {
		t.Errorf("expected multiplicity marker in rendered brief:\n%s", rendered)
	}

	// 2. Go parent/subtest dedup: parent TestSuite has only wrapper lines -> suppressed, subtest preserved!
	goJSON := []byte(`{"Action":"output","Package":"pkg/a","Test":"TestSuite","Output":"=== RUN   TestSuite\n"}
{"Action":"output","Package":"pkg/a","Test":"TestSuite/sub1","Output":"    a_test.go:10: got 1 want 2\n"}
{"Action":"fail","Package":"pkg/a","Test":"TestSuite/sub1"}
{"Action":"output","Package":"pkg/a","Test":"TestSuite","Output":"--- FAIL: TestSuite (0.01s)\n"}
{"Action":"fail","Package":"pkg/a","Test":"TestSuite"}
`)
	gb := ParseGoTestJSON(goJSON)
	if len(gb.Failures) != 1 || gb.Failures[0].Title != "pkg/a::TestSuite/sub1" {
		t.Fatalf("expected parent wrapper suppressed leaving only subtest, got %+v", gb.Failures)
	}

	// 3. All 6 FailureClass classifications
	cases := map[string]model.FailureClass{
		"ETIMEDOUT talking to registry":                 model.FailInfraFlaky,
		"[BLOCKER] TEST_DELETED in foo_test.go":         model.FailIntegrityBlock,
		"oasdiff: breaking API change endpoint removed": model.FailContractBreak,
		"syntax error: unexpected EOF":                  model.FailCompileType,
		"eslint: no-unused-vars":                        model.FailLintStyle,
		"AssertionError: expected 1 got 2":              model.FailTestAssertion,
	}
	for input, want := range cases {
		if got := classifyText(input); got != want {
			t.Errorf("classifyText(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestWave3RedTeamDigestSecurityClusteringAndBiomeV2(t *testing.T) {
	// 1. P0-1: EnrichWithSourceSnippets blocks path traversal & finds Go package-relative basenames!
	dir := t.TempDir()
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.go")
	if err := os.WriteFile(secretFile, []byte("package s\nconst TOP_SECRET = \"leaked\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(dir, "internal", "calc")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "calc_test.go"), []byte("package calc\n// line 2\nfunc TestX() {\n\tfail()\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Best-effort symlink escape check (Windows may disallow symlinks without dev mode; skip symlink subcheck if Symlink fails)
	linkPath := filepath.Join(dir, "escape.go")
	symlinkCreated := os.Symlink(secretFile, linkPath) == nil

	b := &Brief{
		FailureClasses: map[model.FailureClass]int{model.FailTestAssertion: 3},
		Failures: []FailureItem{
			{Title: "github.com/acme/app/internal/calc::TestX", Details: "calc_test.go:4: boom"},
			{Title: "traversal", Details: "../" + filepath.Base(outside) + "/secret.go:2: boom"},
			{Title: "symlink", Details: "escape.go:2: boom"},
		},
	}
	b.EnrichWithSourceSnippets(dir)
	if !strings.Contains(b.Failures[0].Snippet, ">    4 | \tfail()") {
		t.Errorf("expected Go basename snippet resolved via package title, got %q", b.Failures[0].Snippet)
	}
	if strings.Contains(b.Failures[1].Snippet, "TOP_SECRET") {
		t.Errorf("path traversal leaked outside file into snippet: %q", b.Failures[1].Snippet)
	}
	if symlinkCreated && strings.Contains(b.Failures[2].Snippet, "TOP_SECRET") {
		t.Errorf("symlink escape leaked host file into snippet: %q", b.Failures[2].Snippet)
	}

	// 2. P1-2: Distinct Jest toEqual diffs MUST NOT collapse into 1 cluster!
	jestLog := []byte(`● Suite › user role mismatch
  expect(received).toEqual(expected)
  - Expected
  + Received
  Object {
    "role": "admin",
  }

● Suite › order total mismatch
  expect(received).toEqual(expected)
  - Expected
  + Received
  Object {
    "total": 999,
  }
`)
	jb := ParseRawLog(jestLog)
	if len(jb.Failures) != 2 {
		t.Fatalf("distinct Jest toEqual diffs were over-clustered into %d failure(s): %+v", len(jb.Failures), jb.Failures)
	}

	// 3. P1-3: Real go test -json with `=== NAME` + package `FAIL` summary produces only 1 clean subtest failure!
	realGoJSON := []byte(`{"Action":"output","Package":"pkg/a","Test":"TestPar","Output":"=== RUN   TestPar\n"}
{"Action":"output","Package":"pkg/a","Test":"TestPar","Output":"=== PAUSE TestPar\n"}
{"Action":"output","Package":"pkg/a","Test":"TestPar","Output":"=== CONT  TestPar\n"}
{"Action":"output","Package":"pkg/a","Test":"TestPar","Output":"=== NAME  TestPar\n"}
{"Action":"output","Package":"pkg/a","Test":"TestPar/sub","Output":"    par_test.go:11: got 1 want 2\n"}
{"Action":"fail","Package":"pkg/a","Test":"TestPar/sub"}
{"Action":"output","Package":"pkg/a","Test":"TestPar","Output":"--- FAIL: TestPar (0.01s)\n"}
{"Action":"fail","Package":"pkg/a","Test":"TestPar"}
{"Action":"output","Package":"pkg/a","Output":"FAIL\tpkg/a\t0.02s\n"}
{"Action":"fail","Package":"pkg/a"}
`)
	rgb := ParseGoTestJSON(realGoJSON)
	if len(rgb.Failures) != 1 || rgb.Failures[0].Title != "pkg/a::TestPar/sub" {
		t.Fatalf("expected only pkg/a::TestPar/sub (suppressing parent & package wrapper), got %+v", rgb.Failures)
	}

	// 4. P1-5: Biome v2 plain-string `location.path`
	bioV2, err := ParseBiomeJSON([]byte(`{"diagnostics":[{"category":"lint/style/useConst","severity":"warning","description":"Use const.","location":{"path":"src/v2.ts","span":[0,5],"sourceCode":"let a = 1;"}}]}`))
	if err != nil || len(bioV2) != 1 || bioV2[0].File != "src/v2.ts" || bioV2[0].Severity != model.SevAdvisory {
		t.Fatalf("unexpected Biome v2 parse result: %+v err=%v", bioV2, err)
	}

	// 5. P0-5 + P1-1: UTF-8 rune-safe strict budget truncation!
	bigUTF8 := &Brief{
		RawLines:       100,
		FailureClasses: map[model.FailureClass]int{model.FailTestAssertion: 1},
		Failures: []FailureItem{
			{FailureClass: model.FailTestAssertion, Title: "TestUnicode", Details: strings.Repeat("ошибка→значения ", 500)},
		},
	}
	out := bigUTF8.FormatTextWithBudget(300)
	if !utf8.ValidString(out) {
		t.Fatalf("FormatTextWithBudget split a multi-byte UTF-8 rune!")
	}
	if len(out) > 300*4 {
		t.Fatalf("FormatTextWithBudget bypassed budget: len=%d > %d", len(out), 300*4)
	}
}

func TestWave9RealWorldRunnersTSCRustcLintersPytestGoSnippets(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "src"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "internal", "calc"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "src", "app.ts"), []byte("const a = 1;\nconst b: number = \"bad\";\nconst c: number = \"bad\";\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "internal", "calc", "calc_test.go"), []byte("package calc\nfunc TestCalc() {\n\tfail()\n}\n"), 0o644)

	// 1. tsc: multiple TS2322 errors split, cluster into 1 (x3 occurrences), AND extract 5-line snippet from `file.ts(line,col)`!
	tscLog := []byte(`src/app.ts(2,7): error TS2322: Type 'string' is not assignable to type 'number'.
src/app.ts(3,7): error TS2322: Type 'string' is not assignable to type 'number'.
src/app.ts(4,7): error TS2322: Type 'string' is not assignable to type 'number'.
`)
	tb := ParseRawLog(tscLog)
	tb.EnrichWithSourceSnippets(dir)
	if len(tb.Failures) != 1 || tb.Failures[0].Occurrences != 3 || tb.Failures[0].FailureClass != model.FailCompileType {
		t.Fatalf("expected 3 tsc errors clustered into 1 compile_type cluster (x3), got: %+v", tb.Failures)
	}
	if !strings.Contains(tb.Failures[0].Snippet, `>    2 | const b: number = "bad";`) {
		t.Fatalf("expected tsc snippet from src/app.ts(2,7), got: %q", tb.Failures[0].Snippet)
	}

	// 2. rustc / clippy: distinct error[E0308] and error[E0425] split cleanly on single blank lines!
	rustLog := []byte(`error[E0308]: mismatched types
 --> src/lib.rs:10:5
  |
10 |     "hi"
  |     ^^^^ expected i32, found &str

error[E0425]: cannot find value ` + "`foo`" + ` in this scope
 --> src/lib.rs:20:5
  |
20 |     foo
  |     ^^^ not found in this scope
`)
	rb := ParseRawLog(rustLog)
	if len(rb.Failures) != 2 {
		t.Fatalf("expected 2 distinct rustc error blocks, got %d: %+v", len(rb.Failures), rb.Failures)
	}

	// 3. Pytest: short test summary does NOT duplicate detailed `____ test_foo ____`, and Windows `\site-packages\` collapses!
	pyLog := []byte(`tests/test_ok.py::test_pass PASSED [ 50%]
__________________________________ test_foo ___________________________________
    def test_foo():
C:\venv\Lib\site-packages\pluggy\_callers.py:103: in _multicall
>       assert 1 == 2
E       AssertionError: assert 1 == 2

=========================== short test summary info ===========================
FAILED tests/test_foo.py::test_foo - AssertionError: assert 1 == 2
`)
	pb := ParseRawLog(pyLog)
	if len(pb.Failures) != 1 {
		t.Fatalf("pytest duplicated failure from short test summary: got %d: %+v", len(pb.Failures), pb.Failures)
	}
	if strings.Contains(pb.Failures[0].Details, "pluggy") || strings.Contains(pb.Failures[0].Details, "test_pass") {
		t.Fatalf("pytest Windows site-packages or PASSED noise leaked:\n%s", pb.Failures[0].Details)
	}

	// 4. Raw `go test` log resolves Go basename snippet via `FAIL\t<pkg>` trailer!
	rawGo := []byte(`--- FAIL: TestCalc (0.01s)
    calc_test.go:3: expected 4 got 5
FAIL	github.com/acme/app/internal/calc	0.02s
`)
	gb := ParseRawLog(rawGo)
	gb.EnrichWithSourceSnippets(dir)
	if len(gb.Failures) != 1 || !strings.Contains(gb.Failures[0].Snippet, ">    3 | \tfail()") {
		t.Fatalf("expected raw go test to resolve calc_test.go:3 snippet via FAIL pkg trailer, got: %+v", gb.Failures)
	}

	// 5. Stylish ESLint + Ruff + Go build errors are extracted, classified, and enriched!
	eslintLog := []byte(`src/app.ts
  2:7  error  'b' is assigned a value but never used  no-unused-vars
`)
	eb := ParseRawLog(eslintLog)
	eb.EnrichWithSourceSnippets(dir)
	if len(eb.Failures) != 1 || eb.Failures[0].FailureClass != model.FailLintStyle || !strings.Contains(eb.Failures[0].Snippet, `>    2 | const b: number`) {
		t.Fatalf("expected eslint stylish failure with lint_style + snippet, got: %+v", eb.Failures)
	}

	goBuildLog := []byte(`internal/calc/calc.go:5:2: "fmt" imported and not used
internal/calc/calc.go:12:9: *Svc does not implement Runner
`)
	gbb := ParseRawLog(goBuildLog)
	if len(gbb.Failures) != 2 || gbb.Failures[0].FailureClass != model.FailCompileType {
		t.Fatalf("expected 2 go build compile_type errors, got: %+v", gbb.Failures)
	}

	// 6. Vitest multi-failure splits cleanly & strips ✓ pass lines!
	vitestLog := []byte(` ✓ src/ok.test.ts (3 tests) 4ms
 FAIL  src/a.test.ts > Suite > first failure
AssertionError: expected 1 to be 2

 FAIL  src/b.test.ts > Suite > second failure
AssertionError: expected 'a' to be 'b'
`)
	vb := ParseRawLog(vitestLog)
	if len(vb.Failures) != 2 {
		t.Fatalf("expected 2 distinct vitest failures, got %d: %+v", len(vb.Failures), vb.Failures)
	}

	// 7. Wave 9 Red-Team regressions:
	//    - Multi-file ESLint stylish attributes file 2 correctly (NOT stuck on file 1)!
	eslintMulti := []byte(`src/app.ts
  2:7  error  Unused b  no-unused-vars

src/other.ts
  5:1  error  Unexpected var  no-var
`)
	emb := ParseRawLog(eslintMulti)
	if len(emb.Failures) != 2 || !strings.HasPrefix(emb.Failures[1].Title, "src/other.ts:5:1:") {
		t.Fatalf("ESLint multi-file misattributed file #2: %+v", emb.Failures)
	}
	//    - Jest `FAIL  src/a.test.ts` followed by `● Suite > test` MUST NOT create an orphan 1-line failure!
	jestBanner := []byte(`FAIL  src/a.test.ts
  ● Suite › works
    expect(1).toBe(2)
`)
	jbb := ParseRawLog(jestBanner)
	if len(jbb.Failures) != 1 {
		t.Fatalf("Jest FAIL banner produced orphan failure: got %d: %+v", len(jbb.Failures), jbb.Failures)
	}
	//    - Mid-test `error: invalid flag` inside `--- FAIL: TestCLI` MUST NOT split the failure!
	goMidErr := []byte(`--- FAIL: TestCLI (0.01s)
error: invalid flag --bad
    cli_test.go:10: expected exit 0
FAIL	example.com/cli	0.02s
`)
	gmb := ParseRawLog(goMidErr)
	if len(gmb.Failures) != 1 || gmb.Failures[0].Title != "example.com/cli::TestCLI" {
		t.Fatalf("mid-test error: line split Go test failure: %+v", gmb.Failures)
	}
	//    - Go `FAIL\tpkg [build failed]` with no `--- FAIL:` is preserved (NOT swallowed)!
	goBuildFail := []byte("FAIL\texample.com/broken [build failed]\n")
	gbf := ParseRawLog(goBuildFail)
	if len(gbf.Failures) != 1 {
		t.Fatalf("Go FAIL [build failed] was swallowed: %+v", gbf.Failures)
	}
}
