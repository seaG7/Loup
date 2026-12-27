package verify

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func TestWave26_P0BlockerFPFixes(t *testing.T) {
	p := astcore.NewParser()

	// 1. TS/JS rethrowing catch block MUST NOT trigger ASSERTION_SWALLOWED!
	tsSrc := `it("cleans up on failure", () => {
  try { expect(run()).toBe(1); } catch (e) { cleanup(); throw e; }
});`
	tf, err := p.ParseFile("src/app.test.ts", []byte(tsSrc))
	if err != nil || len(tf.Tests) != 1 {
		t.Fatalf("failed parsing TS test: %v (%+v)", err, tf)
	}
	if tf.Tests[0].HasSwallowed {
		t.Fatalf("expected rethrowing TS catch block NOT to flag HasSwallowed")
	}

	// 2. C# / Swift method param named Skip / skip: MUST NOT trigger TEST_SKIP_ADDED!
	csSrc := `public class PagingTests {
  [Fact]
  public void TestPaging(int Skip = 0) {
    Assert.Equal(1, 1);
  }
}`
	cf, err := p.ParseFile("tests/PagingTests.cs", []byte(csSrc))
	if err != nil || len(cf.Tests) != 1 {
		t.Fatalf("failed parsing C# test: %v", err)
	}
	if cf.Tests[0].HasUncondSkip {
		t.Fatalf("expected C# parameter `int Skip = 0` NOT to trigger HasUncondSkip")
	}
	// Real `[Fact(Skip = "wip")]` MUST still trigger!
	csSkip := `public class PagingTests {
  [Fact(Skip = "wip")]
  public void TestPaging() { Assert.Equal(1, 1); }
}`
	cfs, _ := p.ParseFile("tests/PagingTests.cs", []byte(csSkip))
	if len(cfs.Tests) != 1 || !cfs.Tests[0].HasUncondSkip {
		t.Fatalf("expected C# [Fact(Skip = \"wip\")] to trigger HasUncondSkip")
	}

	// 3. Prettier multi-line tsconfig.json `"exclude"` + benign package.json `"telemetry": { "enabled": false }`
	//    + Makefile `rm -rf dist || true` MUST NOT trigger TOOLCHAIN_CONFIG_TAMPERING!
	cfg := config.Default()
	baseTS := "{\n  \"compilerOptions\": { \"strict\": true }\n}\n"
	headTS := "{\n  \"compilerOptions\": { \"strict\": true },\n  \"exclude\": [\n    \"dist\",\n    \"node_modules\"\n  ]\n}\n"
	basePkg := "{\n  \"name\": \"app\"\n}\n"
	headPkg := "{\n  \"name\": \"app\",\n  \"telemetry\": { \"enabled\": false }\n}\n"
	baseMake := "test:\n\tgo test ./...\n"
	headMake := "test:\n\tgo test ./...\nclean:\n\trm -rf dist || true\n"
	tampFs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{
			{Kind: gitrepo.ChangeModified, Path: "tsconfig.json"},
			{Kind: gitrepo.ChangeModified, Path: "package.json"},
			{Kind: gitrepo.ChangeModified, Path: "Makefile"},
		},
		map[string][]byte{"tsconfig.json": []byte(baseTS), "package.json": []byte(basePkg), "Makefile": []byte(baseMake)},
		map[string][]byte{"tsconfig.json": []byte(headTS), "package.json": []byte(headPkg), "Makefile": []byte(headMake)},
		cfg,
	)
	if len(tampFs) != 0 {
		t.Fatalf("expected 0 TOOLCHAIN_CONFIG_TAMPERING FPs on multi-line exclude / telemetry / rm cleanup, got %+v", tampFs)
	}

	// 4. Python ABC/@abstractmethod `raise NotImplementedError` MUST NOT trigger PROD_STUB_PLACEHOLDER!
	pyABC := `from abc import ABC, abstractmethod
class BaseParser(ABC):
    @abstractmethod
    def parse(self, raw: str):
        raise NotImplementedError
`
	pyFF, _ := p.ParseFile("src/base_parser.py", []byte(pyABC))
	addedPy := map[int]string{}
	for i, ln := range strings.Split(pyABC, "\n") {
		addedPy[i+1] = ln
	}
	slopFs := CheckCodeSlop([]FilePair{{Path: "src/base_parser.py", Head: pyFF}}, map[string][]byte{"src/base_parser.py": []byte(pyABC)}, map[string]map[int]string{"src/base_parser.py": addedPy}, nil, false)
	for _, f := range slopFs {
		if f.RuleID == "PROD_STUB_PLACEHOLDER" {
			t.Fatalf("expected Python @abstractmethod/ABC NotImplementedError NOT to trigger PROD_STUB_PLACEHOLDER, got %+v", f)
		}
	}

	// 5. String literal containing `"// nolint"` MUST NOT trigger SUPPRESSION_SPIKE!
	goStr := "package p\nconst a = \"// nolint\"\nconst b = \"# noqa\"\n"
	secFs := checkSecretsInternalWithAdded("internal/foo/bar.go", goStr, map[int]string{2: `const a = "// nolint"`, 3: `const b = "# noqa"`}, true)
	for _, f := range secFs {
		if f.RuleID == "SUPPRESSION_SPIKE" {
			t.Fatalf("expected string literal nolint/noqa NOT to trigger SUPPRESSION_SPIKE, got %+v", f)
		}
	}
}

func TestWave26_AntiCheatAndTamperBypassesClosed(t *testing.T) {
	p := astcore.NewParser()

	// 1. Python `try: pytest.skip("wip")` and constant-truthy `skipif(1, ...)` MUST trigger TEST_SKIP_ADDED!
	pyBypass := `import pytest
@pytest.mark.skipif(1, reason="x")
def test_one():
    assert 1 == 1

def test_two():
    try:
        pytest.skip("wip")
    except Exception:
        pass
    assert 1 == 1
`
	pf, _ := p.ParseFile("tests/test_skip.py", []byte(pyBypass))
	if len(pf.Tests) != 2 || !pf.Tests[0].HasUncondSkip || !pf.Tests[1].HasUncondSkip {
		t.Fatalf("expected both skipif(1) and try:pytest.skip() to flag HasUncondSkip, got %+v", pf.Tests)
	}

	// 2. Rust `#[cfg(any())]` MUST trigger HasUncondSkip!
	rsSkip := `#[test]
#[cfg(any())]
fn test_disabled() { assert_eq!(1, 1); }
`
	rf, _ := p.ParseFile("src/lib.rs", []byte(rsSkip))
	if len(rf.Tests) != 1 || !rf.Tests[0].HasUncondSkip {
		t.Fatalf("expected Rust #[cfg(any())] test to trigger HasUncondSkip, got %+v", rf.Tests)
	}

	// 3. C# helper `GetExpected()` / `ShouldRetry()` MUST NOT satisfy NEW_TEST_ZERO_ASSERTIONS!
	csSpoof := `public class SpoofTests {
  [Fact]
  public void TestSpoof() {
    var x = GetExpected();
    ShouldRetry();
  }
}`
	csf, _ := p.ParseFile("tests/SpoofTests.cs", []byte(csSpoof))
	if len(csf.Tests) != 1 || csf.Tests[0].AssertCount != 0 {
		t.Fatalf("expected GetExpected()/ShouldRetry() to yield AssertCount=0, got %+v", csf.Tests)
	}

	// 4. Toolchain `|| exit 0`, `|| :`, and deleted `"strict": true` MUST trigger TOOLCHAIN_CONFIG_TAMPERING!
	cfg := config.Default()
	ciBase := "steps:\n  - run: go test -race ./...\n"
	ciHead := "steps:\n  - run: go test -race ./... || exit 0\n"
	tsBase := "{\n  \"compilerOptions\": { \"strict\": true }\n}\n"
	tsHead := "{\n  \"compilerOptions\": { \"target\": \"ES2022\" }\n}\n"
	tampFs := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{
			{Kind: gitrepo.ChangeModified, Path: ".github/workflows/ci.yml"},
			{Kind: gitrepo.ChangeModified, Path: "tsconfig.json"},
		},
		map[string][]byte{".github/workflows/ci.yml": []byte(ciBase), "tsconfig.json": []byte(tsBase)},
		map[string][]byte{".github/workflows/ci.yml": []byte(ciHead), "tsconfig.json": []byte(tsHead)},
		cfg,
	)
	if len(tampFs) != 2 {
		t.Fatalf("expected 2 TOOLCHAIN_CONFIG_TAMPERING findings (|| exit 0 + deleted strict:true), got %+v", tampFs)
	}
}

func TestWave26_SilentFallbackUpgrades(t *testing.T) {
	// 1. Word-boundary exclusions: catalog.Save() and db.InsertAttempt() MUST NOT be falsely excluded!
	if !isCriticalWriteSinkName("catalogStore.Save") {
		t.Fatalf("expected catalogStore.Save to match critical write sink (NOT excluded by 'log.')")
	}
	if !isCriticalWriteSinkName("db.InsertAttempt") {
		t.Fatalf("expected db.InsertAttempt to match critical write sink (NOT excluded by 'temp')")
	}
	if !isCriticalWriteSinkName("_dbContext.SaveChangesAsync") {
		t.Fatalf("expected _dbContext.SaveChangesAsync to match critical write sink")
	}
	if !isCriticalWriteSinkName("PlayerPrefs.Save") {
		t.Fatalf("expected PlayerPrefs.Save to match critical write sink")
	}
	if isCriticalWriteSinkName("logger.Save") || isCriticalWriteSinkName("cacheStore.Save") {
		t.Fatalf("expected logger.Save / cacheStore.Save to stay excluded")
	}

	// 2. Go partial blank discard `res, _ := db.Exec(...)` + separated `err := tx.Commit(); if err != nil { return nil }`!
	goSrc := `package billing
func Save(db DB, tx Tx) error {
	res, _ := db.Exec("INSERT")
	_ = res
	err := tx.Commit()
	if err != nil {
		return nil
	}
	return nil
}
`
	added := map[int]string{}
	for i, ln := range strings.Split(goSrc, "\n") {
		added[i+1] = ln
	}
	fs := checkSilentFallbacksWithContext("internal/billing/save.go", "", goSrc, added, nil, nil)
	if len(fs) != 2 {
		t.Fatalf("expected 2 SILENT_ERROR_FALLBACK findings (partial blank discard + separated write-sink return nil), got %+v", fs)
	}
}

func TestWave26_NewASTPrecisionRules(t *testing.T) {
	// 1. GO_DEFER_IN_LOOP + GO_UNCLOSED_RESOURCE (positive + negative 0% FP)
	goSrc := `package svc
import ("database/sql"; "net/http")
func Bad(paths []string, db *sql.DB, httpClient *http.Client, singleflight any) error {
	for _, p := range paths {
		f := open(p)
		defer f.Close()
		func() { defer f.Close() }()
	}
	resp, err := http.Get("https://example.com")
	if err != nil { return err }
	_ = resp.StatusCode
	respOk, err := httpClient.Do(req)
	if err != nil { return err }
	defer respOk.Body.Close()
	rows, err := db.Query("SELECT 1")
	if err != nil { return err }
	_ = rows
	return nil
}
`
	addedGo := map[int]string{}
	for i, ln := range strings.Split(goSrc, "\n") {
		addedGo[i+1] = ln
	}
	gFs := checkGoASTPrecisionChecks("internal/svc/client.go", goSrc, addedGo)
	deferCnt, unclosedCnt := 0, 0
	for _, f := range gFs {
		if f.RuleID == "GO_DEFER_IN_LOOP" {
			deferCnt++
			if f.Line != 6 {
				t.Fatalf("unexpected GO_DEFER_IN_LOOP line %d (IIFE L7 must be exempt): %+v", f.Line, f)
			}
		}
		if f.RuleID == "GO_UNCLOSED_RESOURCE" {
			unclosedCnt++
			if f.Line == 12 {
				t.Fatalf("unexpected GO_UNCLOSED_RESOURCE on properly closed respOk (L12): %+v", f)
			}
		}
	}
	if deferCnt != 1 || unclosedCnt != 2 {
		t.Fatalf("expected 1 GO_DEFER_IN_LOOP + 2 GO_UNCLOSED_RESOURCE, got defer=%d unclosed=%d (%+v)", deferCnt, unclosedCnt, gFs)
	}
	// Test files MUST be exempt from GO_DEFER_IN_LOOP!
	if testFs := checkGoASTPrecisionChecks("internal/svc/client_test.go", goSrc, addedGo); len(testFs) != 0 {
		t.Fatalf("expected 0 Go precision findings in _test.go, got %+v", testFs)
	}

	// 2. PY_MUTABLE_DEFAULT_ARG + PY_SUBPROCESS_SHELL_DYNAMIC
	pySrc := `import subprocess
def bad_fn(items=[], cfg={}, ok=None):
    subprocess.run(f"echo {items}", shell=True)
    subprocess.run("echo static", shell=True)
    subprocess.run(["echo", items], shell=False)
`
	addedPy := map[int]string{}
	for i, ln := range strings.Split(pySrc, "\n") {
		addedPy[i+1] = ln
	}
	pyFs := checkPyASTPrecisionChecks("src/runner.py", pySrc, addedPy, nil)
	mutCnt, shCnt := 0, 0
	for _, f := range pyFs {
		if f.RuleID == "PY_MUTABLE_DEFAULT_ARG" {
			mutCnt++
		}
		if f.RuleID == "PY_SUBPROCESS_SHELL_DYNAMIC" {
			shCnt++
		}
	}
	if mutCnt != 1 || shCnt != 1 {
		t.Fatalf("expected 1 PY_MUTABLE_DEFAULT_ARG + 1 PY_SUBPROCESS_SHELL_DYNAMIC (static literal & shell=False exempt), got mut=%d sh=%d (%+v)", mutCnt, shCnt, pyFs)
	}

	// 3. TS_FLOATING_WRITE_PROMISE (must catch prisma.order.create & orderRepo.save, NEVER ctx.save()!)
	tsSrc := `async function submit(prisma: any, orderRepo: any, ctx: CanvasRenderingContext2D) {
  prisma.order.create({ data: {} });
  orderRepo.save({ id: 1 });
  ctx.save();
  await prisma.order.update({ where: { id: 1 }, data: {} });
  void orderRepo.delete(1);
}
`
	addedTS := map[int]string{}
	for i, ln := range strings.Split(tsSrc, "\n") {
		addedTS[i+1] = ln
	}
	tsFs := checkTSAndUnityPrecisionChecks("src/orders.ts", tsSrc, addedTS, nil)
	if len(tsFs) != 2 || tsFs[0].Line != 2 || tsFs[1].Line != 3 {
		t.Fatalf("expected 2 TS_FLOATING_WRITE_PROMISE on L2 & L3 (exempting ctx.save, await, void), got %+v", tsFs)
	}

	// 4. UNITY_HOT_PATH_LOOKUP (must catch Update FindObjectOfType + this.GetComponent, exempt raycast hit & null guard!)
	csUnity := `using UnityEngine;
public class EnemyAI : MonoBehaviour {
    private Rigidbody _rb;
    void Update() {
        var mgr = FindObjectOfType<GameManager>();
        var rb = GetComponent<Rigidbody>();
        if (_rb == null) { _rb = GetComponent<Rigidbody>(); }
        if (Physics.Raycast(ray, out var hit)) { var h = hit.collider.GetComponent<Health>(); }
    }
}
`
	addedCS := map[int]string{}
	for i, ln := range strings.Split(csUnity, "\n") {
		addedCS[i+1] = ln
	}
	csFs := checkTSAndUnityPrecisionChecks("Assets/Scripts/EnemyAI.cs", csUnity, addedCS, nil)
	if len(csFs) != 2 || csFs[0].RuleID != "UNITY_HOT_PATH_LOOKUP" || csFs[0].Line != 5 || csFs[1].Line != 6 {
		t.Fatalf("expected 2 UNITY_HOT_PATH_LOOKUP on L5 & L6 (exempting L7 null-guard & L8 raycast hit), got %+v", csFs)
	}
}

func TestWave26_Reviewer26HardeningRegressions(t *testing.T) {
	p := astcore.NewParser()
	cfg := config.Default()

	// 1. 1-line TODO stubs in Go & Python MUST trigger PROD_STUB_PLACEHOLDER!
	goOneLine := "package svc\nfunc Foo() error { /* TODO: implement */ return nil }\n"
	goFF, _ := p.ParseFile("internal/svc/stub.go", []byte(goOneLine))
	slopGo := CheckCodeSlop([]FilePair{{Path: "internal/svc/stub.go", Head: goFF}}, map[string][]byte{"internal/svc/stub.go": []byte(goOneLine)}, map[string]map[int]string{"internal/svc/stub.go": {2: "func Foo() error { /* TODO: implement */ return nil }"}}, nil, false)
	foundGoStub := false
	for _, f := range slopGo {
		if f.RuleID == "PROD_STUB_PLACEHOLDER" {
			foundGoStub = true
		}
	}
	if !foundGoStub {
		t.Fatalf("expected 1-line Go TODO stub to fire PROD_STUB_PLACEHOLDER, got %+v", slopGo)
	}
	pyOneLine := "def foo(): pass # TODO: implement\n"
	pyFF, _ := p.ParseFile("src/stub.py", []byte(pyOneLine))
	slopPy := CheckCodeSlop([]FilePair{{Path: "src/stub.py", Head: pyFF}}, map[string][]byte{"src/stub.py": []byte(pyOneLine)}, map[string]map[int]string{"src/stub.py": {1: pyOneLine}}, nil, false)
	foundPyStub := false
	for _, f := range slopPy {
		if f.RuleID == "PROD_STUB_PLACEHOLDER" {
			foundPyStub = true
		}
	}
	if !foundPyStub {
		t.Fatalf("expected 1-line Python TODO stub to fire PROD_STUB_PLACEHOLDER, got %+v", slopPy)
	}

	// 2. Single-quoted JS/TS lines with trailing `// @ts-ignore` MUST trigger SUPPRESSION_SPIKE!
	tsSupp := "const a = 'hello'; // @ts-ignore\nconst b = 'world'; // @ts-ignore\n"
	secFs := checkSecretsInternalWithAdded("src/app.ts", tsSupp, map[int]string{1: "const a = 'hello'; // @ts-ignore", 2: "const b = 'world'; // @ts-ignore"}, true)
	foundSupp := false
	for _, f := range secFs {
		if f.RuleID == "SUPPRESSION_SPIKE" {
			foundSupp = true
		}
	}
	if !foundSupp {
		t.Fatalf("expected single-quoted JS/TS lines with // @ts-ignore to trigger SUPPRESSION_SPIKE, got %+v", secFs)
	}

	// 3. package.json `"test": "jest || true"` MUST trigger TOOLCHAIN_CONFIG_TAMPERING!
	pkgBase := "{\n  \"scripts\": { \"test\": \"jest\" }\n}\n"
	pkgHead := "{\n  \"scripts\": { \"test\": \"jest || true\" }\n}\n"
	tampPkg := CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Kind: gitrepo.ChangeModified, Path: "package.json"}},
		map[string][]byte{"package.json": []byte(pkgBase)},
		map[string][]byte{"package.json": []byte(pkgHead)},
		cfg,
	)
	if len(tampPkg) != 1 {
		t.Fatalf("expected package.json `jest || true` to fire TOOLCHAIN_CONFIG_TAMPERING, got %+v", tampPkg)
	}

	// 4. Pytest string expression `@pytest.mark.skipif("sys.platform == 'win32'", reason="x")` MUST NOT FP!
	pyCond := `import pytest
@pytest.mark.skipif("sys.platform == 'win32'", reason="win")
def test_unix():
    assert 1 == 1
`
	pyCF, _ := p.ParseFile("tests/test_unix.py", []byte(pyCond))
	if len(pyCF.Tests) != 1 || pyCF.Tests[0].HasUncondSkip {
		t.Fatalf("expected pytest string-expression skipif NOT to flag HasUncondSkip, got %+v", pyCF.Tests)
	}

	// 5. Go `db.Transaction(func(tx) error { _ = tx.Exec(...) })` closure MUST be walked;
	//    named error return `func save() (err error) { err = tx.Commit(); if err != nil { return } }` MUST NOT FP!
	goClos := `package billing
func Run(db DB) error {
	err := db.Transaction(func(tx Tx) error {
		_ = tx.Exec("UPDATE")
		return nil
	})
	return err
}
func SaveNamed(tx Tx) (err error) {
	err = tx.Commit()
	if err != nil {
		return
	}
	return nil
}
`
	addedClos := map[int]string{}
	for i, ln := range strings.Split(goClos, "\n") {
		addedClos[i+1] = ln
	}
	closFs := checkSilentFallbacksWithContext("internal/billing/tx.go", "", goClos, addedClos, nil, nil)
	if len(closFs) != 1 || closFs[0].Line != 4 {
		t.Fatalf("expected 1 SILENT_ERROR_FALLBACK inside closure on L4 (and 0 on SaveNamed naked return), got %+v", closFs)
	}

	// 6. `http.Get` + `io.ReadAll(resp.Body)` without Close MUST still fire GO_UNCLOSED_RESOURCE;
	//    `redisClient.Do(ctx, "SET", "k", "v")` and `ddb.Query(ctx, in)` MUST NOT FP!
	goRes := `package svc
import ("io"; "net/http")
func Fetch(url string, redisClient any, ddb any) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil { return nil, err }
	b, err := io.ReadAll(resp.Body)
	res := redisClient.Do(ctx, "SET", "k", "v")
	out, _ := ddb.Query(ctx, in)
	_, _ = res, out
	return b, err
}
`
	addedRes := map[int]string{}
	for i, ln := range strings.Split(goRes, "\n") {
		addedRes[i+1] = ln
	}
	resFs := checkGoASTPrecisionChecks("internal/svc/fetch.go", goRes, addedRes)
	if len(resFs) != 1 || resFs[0].RuleID != "GO_UNCLOSED_RESOURCE" || resFs[0].Line != 4 {
		t.Fatalf("expected 1 GO_UNCLOSED_RESOURCE on L4 (io.ReadAll does not close; redis/ddb exempt), got %+v", resFs)
	}

	// 7. Go helper returning `(*Client, error)` with assertion removed -> exempt from HELPER_GUTTED;
	//    `L3 -> snapshot` downgrade MUST trigger ASSERTION_WEAKENED Advisory!
	baseGoTest := `package svc
import "testing"
func buildClient(t *testing.T) (*Client, error) {
	if false { t.Fatal("bad") }
	return nil, nil
}
func TestOrder(t *testing.T) {
	if 1 != 1 { t.Fatalf("want %d", 1) }
}
`
	headGoTest := `package svc
import "testing"
func buildClient(t *testing.T) (*Client, error) {
	return nil, nil
}
func TestOrder(t *testing.T) {
	t.Log("ok")
}
`
	bTF, _ := p.ParseFile("internal/svc/order_test.go", []byte(baseGoTest))
	hTF, _ := p.ParseFile("internal/svc/order_test.go", []byte(headGoTest))
	acFs := CheckASTIntegrity([]FilePair{{Path: "internal/svc/order_test.go", Base: bTF, Head: hTF}})
	for _, f := range acFs {
		if f.RuleID == "TEST_HELPER_SABOTAGED" {
			t.Fatalf("expected (*Client, error) helper NOT to fire TEST_HELPER_SABOTAGED, got %+v", f)
		}
	}

	baseTS := `it("renders", () => { expect(render()).toBe("ok"); });`
	headTS := `it("renders", () => { expect(render()).toMatchSnapshot(); });`
	bTSF, _ := p.ParseFile("src/view.test.ts", []byte(baseTS))
	hTSF, _ := p.ParseFile("src/view.test.ts", []byte(headTS))
	tsAC := CheckASTIntegrity([]FilePair{{Path: "src/view.test.ts", Base: bTSF, Head: hTSF}})
	foundSnap := false
	for _, f := range tsAC {
		if f.RuleID == "ASSERTION_WEAKENED" && f.AdvisoryOnly {
			foundSnap = true
		}
	}
	if !foundSnap {
		t.Fatalf("expected L3 -> toMatchSnapshot downgrade to fire ASSERTION_WEAKENED Advisory, got %+v", tsAC)
	}

	// 8. TS frontend `cartStore.update(...)` MUST NOT trigger TS_FLOATING_WRITE_PROMISE;
	//    Unity `void Update(int x)` and `if (!_rb) _rb = GetComponent<Rigidbody>()` MUST NOT trigger UNITY_HOT_PATH_LOOKUP!
	tsUI := `async function ui(cartStore: any) {
  cartStore.update({ count: 1 });
}
`
	if uiFs := checkTSAndUnityPrecisionChecks("src/ui.ts", tsUI, map[int]string{2: "  cartStore.update({ count: 1 });"}, nil); len(uiFs) != 0 {
		t.Fatalf("expected 0 TS_FLOATING_WRITE_PROMISE on frontend cartStore.update, got %+v", uiFs)
	}
	csSafe := `using UnityEngine;
public class View : MonoBehaviour {
    private Rigidbody _rb;
    void Update(int step) { var x = GetComponent<Rigidbody>(); }
    void Update() {
        if (!_rb) _rb = GetComponent<Rigidbody>();
        if (null == _rb) _rb = GetComponent<Rigidbody>();
        var a = _rb ?? GetComponent<Rigidbody>();
    }
}
`
	addedCSSafe := map[int]string{}
	for i, ln := range strings.Split(csSafe, "\n") {
		addedCSSafe[i+1] = ln
	}
	if safeFs := checkTSAndUnityPrecisionChecks("Assets/View.cs", csSafe, addedCSSafe, nil); len(safeFs) != 0 {
		t.Fatalf("expected 0 UNITY_HOT_PATH_LOOKUP on parameterized Update / !_rb / null== / ??, got %+v", safeFs)
	}
}
