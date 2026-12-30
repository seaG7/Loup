package graph

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestWave36_GoWorkGroupingNeverCollapsesToMissingRootMod(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.work"), []byte("go 1.24\n\nuse (\n\t./svc-a\n\t./svc-b\n)\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "svc-a"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "svc-a", "go.mod"), []byte("module example.com/svca\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "svc-b"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "svc-b", "go.mod"), []byte("module example.com/svcb\n"), 0o644)

	var testFiles []string
	for i := range 15 {
		sub := fmt.Sprintf("svc-a/pkg%02d", i)
		_ = os.MkdirAll(filepath.Join(dir, filepath.FromSlash(sub)), 0o755)
		testFiles = append(testFiles, sub+"/a_test.go")
	}
	testFiles = append(testFiles, "svc-b/api/b_test.go")

	specs := InferTestCommandSpecs(dir, testFiles)
	if len(specs) != 2 {
		t.Fatalf("expected 2 per-module Go test specs under go.work, got %d: %+v", len(specs), specs)
	}
	for _, sp := range specs {
		if sp.Dir == "" {
			t.Fatalf("expected every go.work spec scoped to a module Dir (never root without go.mod), got %+v", sp)
		}
	}
}

func TestWave36_TSDirectPlaywrightAndNodeFlags(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"scripts":{"test":"node --test --experimental-strip-types"},"devDependencies":{"@playwright/test":"^1.49.0"}}`), 0o644)

	direct := map[string]bool{
		"e2e/checkout.spec.ts": true,
		"src/math.test.ts":     true,
	}
	specs := InferTestCommandSpecsWithDirect(dir, []string{"e2e/checkout.spec.ts", "src/math.test.ts"}, direct)
	joined := make([]string, len(specs))
	for i, sp := range specs {
		joined[i] = sp.ShellString()
	}
	all := strings.Join(joined, "\n")
	if !strings.Contains(all, "playwright test") || !strings.Contains(all, "e2e/checkout.spec.ts") {
		t.Fatalf("expected direct E2E spec routed to playwright test, got:\n%s", all)
	}
	if !strings.Contains(all, "--experimental-strip-types") {
		t.Fatalf("expected node --test flags preserved, got:\n%s", all)
	}
	if strings.Contains(all, "npx playwright") && !strings.Contains(all, "npx --no-install") {
		t.Fatalf("expected npx --no-install, got:\n%s", all)
	}
}

func TestWave36_PytestAutouseConftestAndClassMethodFixture(t *testing.T) {
	parser := astcore.NewParser()
	conftestSrc := `import pytest

@pytest.fixture(autouse=True)
def _reset_state():
    pass

@pytest.fixture
def billing_ctx():
    return {}
`
	testAutouseSrc := `def test_unrelated_endpoint():
    assert 1 == 1
`
	testClassSrc := `class TestBilling:
    def test_charge(self, billing_ctx):
        assert billing_ctx is not None
`
	cf, err := parser.ParseFile("tests/conftest.py", []byte(conftestSrc))
	if err != nil {
		t.Fatal(err)
	}
	t1, err := parser.ParseFile("tests/test_autouse.py", []byte(testAutouseSrc))
	if err != nil {
		t.Fatal(err)
	}
	t2, err := parser.ParseFile("tests/test_class.py", []byte(testClassSrc))
	if err != nil {
		t.Fatal(err)
	}
	files := []*astcore.FileFacts{cf, t1, t2}
	working := []string{"tests/conftest.py", "tests/test_autouse.py", "tests/test_class.py"}
	g := Build("", files)

	paired := FindPairedTestsTiered(g, files, working, []string{"tests/conftest.py"}, nil)
	joined := strings.Join(paired, ",")
	if !strings.Contains(joined, "tests/test_autouse.py") || !strings.Contains(joined, "tests/test_class.py") {
		t.Fatalf("expected both autouse-covered test and TestClass.test_charge matched from conftest.py, got %v", paired)
	}
}
