package graph

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFindPairedTestsPolyglot(t *testing.T) {
	allFiles := []string{
		"internal/core/calc.go",
		"internal/core/calc_test.go",
		"internal/core/other_test.go",
		"web/src/pay.ts",
		"web/src/pay.test.ts",
		"web/src/__tests__/cart.spec.tsx",
		"web/src/cart.tsx",
		"py/billing/tax.py",
		"py/billing/test_tax.py",
		"tests/test_order.py",
		"py/order.py",
		"crates/engine/src/vm.rs",
		"crates/engine/tests/vm.rs",
	}

	gotGo := FindPairedTests(nil, nil, allFiles, []string{"internal/core/calc.go"})
	if !slices.Contains(gotGo, "internal/core/calc_test.go") {
		t.Fatalf("expected calc_test.go, got %v", gotGo)
	}
	gotTS := FindPairedTests(nil, nil, allFiles, []string{"web/src/pay.ts"})
	if !slices.Contains(gotTS, "web/src/pay.test.ts") {
		t.Fatalf("expected pay.test.ts, got %v", gotTS)
	}
	gotTSX := FindPairedTests(nil, nil, allFiles, []string{"web/src/cart.tsx"})
	if !slices.Contains(gotTSX, "web/src/__tests__/cart.spec.tsx") {
		t.Fatalf("expected __tests__/cart.spec.tsx, got %v", gotTSX)
	}
	gotPy := FindPairedTests(nil, nil, allFiles, []string{"py/billing/tax.py"})
	if !slices.Contains(gotPy, "py/billing/test_tax.py") {
		t.Fatalf("expected test_tax.py, got %v", gotPy)
	}
	gotPyRoot := FindPairedTests(nil, nil, allFiles, []string{"py/order.py"})
	if !slices.Contains(gotPyRoot, "tests/test_order.py") {
		t.Fatalf("expected tests/test_order.py, got %v", gotPyRoot)
	}
	gotRs := FindPairedTests(nil, nil, allFiles, []string{"crates/engine/src/vm.rs"})
	if !slices.Contains(gotRs, "crates/engine/tests/vm.rs") {
		t.Fatalf("expected crates/engine/tests/vm.rs, got %v", gotRs)
	}
}

func TestInferTestCommandsPolyglot(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"devDependencies":{"vitest":"^3.0.0"}}`), 0o644)

	cmds := InferTestCommands(dir, []string{
		"internal/core/calc_test.go",
		"web/src/pay.test.ts",
		"tests/test_order.py",
		"crates/engine/tests/vm.rs",
	})
	joined := strings.Join(cmds, "\n")
	for _, want := range []string{
		"go test ./internal/core",
		"npx --no-install vitest run web/src/pay.test.ts",
		"pytest tests/test_order.py",
		"cargo test --test vm",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected command %q in:\n%s", want, joined)
		}
	}

	// Switch package.json to jest
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"devDependencies":{"jest":"^29.0.0"}}`), 0o644)
	jestCmds := InferTestCommands(dir, []string{"web/src/pay.test.ts"})
	if len(jestCmds) != 1 || jestCmds[0] != "npx --no-install jest web/src/pay.test.ts" {
		t.Fatalf("expected jest command, got %v", jestCmds)
	}
}

func TestWave5RedTeamShellQuotingDeletedTestsAndHelpers(t *testing.T) {
	// 1. Deleted test file must NOT be returned by FindPairedTests!
	remaining := []string{"tests/test_live.py"}
	got := FindPairedTests(nil, nil, remaining, []string{"tests/test_deleted.py"})
	if len(got) != 0 {
		t.Fatalf("deleted test file leaked into FindPairedTests: %v", got)
	}

	// 2. Test helpers & Rust nested mod.rs skipped; special chars / parens / shell injection POSIX-quoted!
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"devDependencies":{"vitest":"^3.0.0"}}`), 0o644)
	cmds := InferTestCommands(dir, []string{
		"tests/conftest.py",
		"tests/__init__.py",
		"tests/$(curl evil)_test.py",
		"app/(auth)/login/page.test.tsx",
		"crates/core/tests/common/mod.rs",
		"crates/core/tests/smoke.rs",
	})
	joined := strings.Join(cmds, "\n")
	if strings.Contains(joined, "conftest.py") || strings.Contains(joined, "__init__.py") || strings.Contains(joined, "--test mod") {
		t.Fatalf("helper/mod file leaked into InferTestCommands:\n%s", joined)
	}
	if !strings.Contains(joined, `'tests/$(curl evil)_test.py'`) {
		t.Fatalf("expected POSIX single-quoted python test path, got:\n%s", joined)
	}
	if !strings.Contains(joined, `'app/(auth)/login/page.test.tsx'`) {
		t.Fatalf("expected POSIX single-quoted Next.js route test path, got:\n%s", joined)
	}
	if !strings.Contains(joined, "cargo test --test smoke") {
		t.Fatalf("expected direct Rust integration test command, got:\n%s", joined)
	}
}
