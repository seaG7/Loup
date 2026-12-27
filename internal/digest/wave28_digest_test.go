package digest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestWave28MypyPytestCargoRuffEslintTscGoPanicDotnet(t *testing.T) {
	// 1. mypy line-only errors + note attachment
	mypyLog := "app/service.py:42: error: Incompatible types in assignment [assignment]\napp/service.py:42: note: Revealed type is \"int\"\nFound 1 error in 1 file\n"
	bMypy := ParseRawLog([]byte(mypyLog))
	if len(bMypy.Failures) != 1 || bMypy.Failures[0].FailureClass != model.FailCompileType {
		t.Fatalf("expected 1 FailCompileType mypy failure, got %+v", bMypy.Failures)
	}
	if bMypy.Failures[0].RawStartLine != 1 {
		t.Errorf("expected RawStartLine=1, got %d", bMypy.Failures[0].RawStartLine)
	}

	// 2. pytest --tb=line + ERROR collecting + class method :: -> . repro lookup
	pytestTBLine := "tests/test_pay.py:18: AssertionError: expected 200\nERROR collecting tests/test_broken.py\n"
	bPTL := ParseRawLog([]byte(pytestTBLine))
	if len(bPTL.Failures) != 2 {
		t.Fatalf("expected 2 pytest tb=line/collecting failures, got %+v", bPTL.Failures)
	}
	if bPTL.Failures[1].ReproCmd != "pytest tests/test_broken.py" {
		t.Errorf("expected collecting repro `pytest tests/test_broken.py`, got %q", bPTL.Failures[1].ReproCmd)
	}

	pytestClass := strings.Join([]string{
		"=== FAILURES ===",
		"_______________________ TestAuth.test_login ________________________",
		"    def test_login(self):",
		">       assert False",
		"E       AssertionError",
		"tests/test_auth.py:22: AssertionError",
		"=========================== short test summary info ============================",
		"FAILED tests/test_auth.py::TestAuth::test_login - AssertionError",
	}, "\n")
	bPC := ParseRawLog([]byte(pytestClass))
	if len(bPC.Failures) != 1 || bPC.Failures[0].ReproCmd != "pytest tests/test_auth.py::TestAuth::test_login" {
		t.Fatalf("expected class-method pytest repro, got %+v", bPC.Failures)
	}

	// 3. cargo test dedup + -- --exact repro
	cargoLog := strings.Join([]string{
		"running 1 test",
		"test orders::calc_total ... FAILED",
		"",
		"failures:",
		"",
		"---- orders::calc_total stdout ----",
		"thread 'orders::calc_total' panicked at src/orders.rs:14:9:",
		"assertion `left == right` failed",
		"  left: 10",
		" right: 20",
	}, "\n")
	bCargo := ParseRawLog([]byte(cargoLog))
	if len(bCargo.Failures) != 1 {
		t.Fatalf("expected 1 deduped cargo failure, got %+v", bCargo.Failures)
	}
	if bCargo.Failures[0].ReproCmd != "cargo test orders::calc_total -- --exact" {
		t.Errorf("expected cargo -- --exact repro, got %q", bCargo.Failures[0].ReproCmd)
	}

	// 4. tsc --pretty single-blank termination
	tscLog := strings.Join([]string{
		"src/a.ts:12:5 - error TS2322: Type 'string' is not assignable to type 'number'.",
		"",
		"src/b.ts:9:3 - error TS2304: Cannot find name 'foo'.",
		"",
		"Found 2 errors.",
	}, "\n")
	bTSC := ParseRawLog([]byte(tscLog))
	if len(bTSC.Failures) != 2 {
		t.Fatalf("expected 2 tsc --pretty errors separated by single blank line, got %+v", bTSC.Failures)
	}

	// 5. eslint Next.js (group) path + warning capture on non-zero exit
	eslintLog := strings.Join([]string{
		"apps/web/src/app/(dashboard)/page.tsx",
		"  14:7  warning  Unexpected console statement  no-console",
		"  20:3  error    'x' is assigned a value but never used  no-unused-vars",
	}, "\n")
	bES := ParseRawLog([]byte(eslintLog))
	if len(bES.Failures) != 2 {
		t.Fatalf("expected 2 eslint findings (warning + error) on (group) path, got %+v", bES.Failures)
	}
	if !strings.Contains(bES.Failures[0].Details, "apps/web/src/app/(dashboard)/page.tsx:14:7:") {
		t.Errorf("expected Next.js (group) path prefix, got %q", bES.Failures[0].Details)
	}

	// 6. ruff modern format classified as lint_style AND lowercase log lines (`sha256 ...`, `port8080 ...`) MUST NOT false-trigger!
	ruffLog := "RUF100 [*] Unused `noqa` directive\n --> src/app.py:4:1\n"
	bRuff := ParseRawLog([]byte(ruffLog))
	if len(bRuff.Failures) != 1 || bRuff.Failures[0].FailureClass != model.FailLintStyle {
		t.Fatalf("expected FailLintStyle for ruff RUF100, got %+v", bRuff.Failures)
	}
	benignLog := "sha256 e3b0c44298fc\nport8080 listening\nhttp200 ok\nstep1000 done\n"
	bBenign := ParseRawLog([]byte(benignLog))
	if len(bBenign.Failures) != 0 {
		t.Fatalf("lowercase log lines MUST NOT trigger lint_style failures, got %+v", bBenign.Failures)
	}

	// 6b. pytest collection traceback stays grouped inside ERROR collecting block (no split!)
	pyCollect := "ERROR collecting tests/test_mod.py\ntests/test_mod.py:3: ModuleNotFoundError: No module named 'missing'\n"
	bCol := ParseRawLog([]byte(pyCollect))
	if len(bCol.Failures) != 1 {
		t.Fatalf("expected 1 grouped pytest collection failure, got %+v", bCol.Failures)
	}

	// 7. go test panic test-name tracking (including subtest PASS popping back to parent!)
	goPanic := strings.Join([]string{
		"=== RUN   TestCrash",
		"=== RUN   TestCrash/sub1",
		"--- PASS: TestCrash/sub1 (0.00s)",
		"panic: runtime error: index out of range [3] with length 2",
		"goroutine 19 [running]:",
		"github.com/acme/repo/pkg.TestCrash(0xc0001)",
		"\t/repo/pkg/crash_test.go:12 +0x25",
		"FAIL\tgithub.com/acme/repo/pkg\t0.012s",
	}, "\n")
	bGo := ParseRawLog([]byte(goPanic))
	if len(bGo.Failures) != 1 || bGo.Failures[0].ReproCmd != "go test github.com/acme/repo/pkg -run '^TestCrash$'" {
		t.Fatalf("expected panic go test repro with TestCrash, got %+v", bGo.Failures)
	}

	// 8. .NET `in path/Foo.cs:line 42` extraction + snippet enrichment
	tmp := t.TempDir()
	csRel := filepath.Join("src", "Orders", "Calc.cs")
	if err := os.MkdirAll(filepath.Join(tmp, "src", "Orders"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, csRel), []byte("line1\nline2\nline3\nthrow new Exception();\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dotnetLog := "  Failed Orders.CalcTest [12 ms]\n   at Orders.Calc.Run() in src/Orders/Calc.cs:line 4\n"
	files := ExtractFailureFiles(dotnetLog, 4)
	if len(files) != 1 || files[0] != "src/Orders/Calc.cs" {
		t.Fatalf("expected src/Orders/Calc.cs from dotnet :line N, got %v", files)
	}
	bNet := ParseRawLog([]byte(dotnetLog))
	bNet.EnrichWithSourceSnippets(tmp)
	if len(bNet.Failures) == 0 || !strings.Contains(bNet.Failures[0].Snippet, "throw new Exception();") {
		t.Fatalf("expected dotnet source snippet around line 4, got %+v", bNet.Failures)
	}
}

func TestWave28CompactGitStatusAndDiffShowUpgrades(t *testing.T) {
	// 1. git status: unmerged paths + rebase & divergence headers
	statusRaw := strings.Join([]string{
		"On branch feat/pay",
		"Your branch and 'origin/feat/pay' have diverged,",
		"You are currently rebasing branch 'feat/pay' on 'abc1234'.",
		"Unmerged paths:",
		"  (use \"git restore --staged <file>...\" to unstage)",
		"	both modified:   internal/pay/calc.go",
		"	deleted by us:   internal/pay/old.go",
		"Changes not staged for commit:",
		"	modified:   README.md",
	}, "\n")
	out, ok := CompactStream([]string{"git", "status"}, []byte(statusRaw), 1000, nil)
	if !ok {
		t.Fatalf("expected git status to compact")
	}
	for _, want := range []string{"have diverged", "currently rebasing", "unmerged=2", "both modified:   internal/pay/calc.go", "deleted by us:   internal/pay/old.go"} {
		if !strings.Contains(out, want) {
			t.Errorf("git status compact missing %q:\n%s", want, out)
		}
	}

	// 2. git show: commit message body + lockfile collapse + 1 line before/after context
	showRaw := strings.Join([]string{
		"commit 1234567890abcdef",
		"Author: Dev <dev@example.com>",
		"Date:   Mon Jan 1 00:00:00 2026 +0000",
		"",
		"    Fix checkout rounding",
		"",
		"    Preserves second paragraph of commit body explaining root cause.",
		"",
		"diff --git a/go.sum b/go.sum",
		"index 111..222 100644",
		"--- a/go.sum",
		"+++ b/go.sum",
		"@@ -1,3 +1,5 @@",
		"+example.com/a v1.0.0 h1:abc",
		"+example.com/b v1.0.0 h1:def",
		"-example.com/old v0.1.0 h1:xyz",
		"diff --git a/pkg/pay.go b/pkg/pay.go",
		"index 333..444 100644",
		"--- a/pkg/pay.go",
		"+++ b/pkg/pay.go",
		"@@ -10,9 +10,9 @@",
		" ctx0_far_before",
		" ctx1_before",
		"-oldLine()",
		"+newLine()",
		" ctx1_after",
		" ctx2_far_after",
		" ctx3_before_second",
		"+addedSecond()",
		" ctx4_after_second",
		" ctx5_far_after",
	}, "\n")
	showOut, ok := CompactStream([]string{"git", "show", "HEAD"}, []byte(showRaw), 2000, nil)
	if !ok {
		t.Fatalf("expected git show to compact")
	}
	for _, want := range []string{
		"Fix checkout rounding",
		"Preserves second paragraph of commit body",
		"[lockfile diff collapsed: +2/-1 lines]",
		" ctx1_before",
		" ctx1_after",
		" ctx3_before_second",
		" ctx4_after_second",
	} {
		if !strings.Contains(showOut, want) {
			t.Errorf("git show compact missing %q:\n%s", want, showOut)
		}
	}
	for _, unwanted := range []string{"example.com/a v1.0.0", "ctx0_far_before", "ctx2_far_after", "ctx5_far_after"} {
		if strings.Contains(showOut, unwanted) {
			t.Errorf("git show compact should have collapsed/omitted %q:\n%s", unwanted, showOut)
		}
	}
}
