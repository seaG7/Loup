package digest

import (
	"strings"
	"testing"
)

func TestCycle2Wave9GoSubtestDedupAndSafeSingleTestRepros(t *testing.T) {
	// 1. Go nested subtests: bare parent & intermediate summaries deduplicated, Go repro quotes metachars!
	goLog := strings.Join([]string{
		"--- FAIL: TestAuth/jwt/case(1) (0.00s)",
		"    auth_test.go:42: expected 200, got 401",
		"--- FAIL: TestAuth/jwt (0.00s)",
		"--- FAIL: TestAuth (0.01s)",
		"FAIL\tgithub.com/acme/svc/internal/auth\t0.100s",
	}, "\n") + "\n"
	b := ParseRawLog([]byte(goLog))
	if len(b.Failures) != 1 {
		t.Fatalf("expected 1 deduplicated Go subtest failure, got %d: %+v", len(b.Failures), b.Failures)
	}
	wantRepro := `go test github.com/acme/svc/internal/auth -run '^TestAuth$/^jwt$/^case\(1\)$'`
	if b.Failures[0].ReproCmd != wantRepro {
		t.Fatalf("Go ReproCmd = %q, want %q", b.Failures[0].ReproCmd, wantRepro)
	}

	// 2. command-line-arguments must NOT synthesize invalid `go test command-line-arguments`
	cliArgLog := "--- FAIL: TestQuick (0.00s)\n    x_test.go:5: boom\nFAIL\tcommand-line-arguments\t0.010s\n"
	b2 := ParseRawLog([]byte(cliArgLog))
	if len(b2.Failures) != 1 || b2.Failures[0].ReproCmd != "" {
		t.Fatalf("command-line-arguments should not synthesize broken repro, got %+v", b2.Failures)
	}

	// 3. Pytest parametrized node ID with shell metachars (`[a>b]`) MUST be POSIX single-quoted!
	pyLog := strings.Join([]string{
		"================================== FAILURES ===================================",
		"______________________________ test_cmp[a>b] __________________________________",
		"    def test_cmp():",
		">       assert False",
		"E       AssertionError",
		"tests/test_x.py:10: AssertionError",
		"=========================== short test summary info ===========================",
		"FAILED tests/test_x.py::test_cmp[a>b] - AssertionError",
		"1 failed in 0.12s",
	}, "\n") + "\n"
	b3 := ParseRawLog([]byte(pyLog))
	if len(b3.Failures) != 1 {
		t.Fatalf("expected 1 pytest failure, got %+v", b3.Failures)
	}
	wantPy := "pytest 'tests/test_x.py::test_cmp[a>b]'"
	if b3.Failures[0].ReproCmd != wantPy {
		t.Fatalf("Pytest ReproCmd = %q, want %q", b3.Failures[0].ReproCmd, wantPy)
	}
}
