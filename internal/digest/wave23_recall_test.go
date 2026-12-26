package digest

import (
	"fmt"
	"strings"
	"testing"
)

func TestWave23_WrapLogMetaAndRecallBudgetCap(t *testing.T) {
	cacheDir := t.TempDir()

	// Build a huge raw pytest log with 200 wide lines (1,000 chars each = 200 KB)
	var raw strings.Builder
	for i := 1; i <= 200; i++ {
		fmt.Fprintf(&raw, "line %03d %s\n", i, strings.Repeat("x", 950))
	}
	raw.WriteString("FAILED tests/test_orders.py::test_refund - AssertionError: expected 100 got 0\n")

	args := []string{"uv", "run", "pytest", "tests/test_orders.py"}
	id, err := SaveWrapLogWithMeta(cacheDir, args, []byte(raw.String()), 1)
	if err != nil || id == "" {
		t.Fatalf("SaveWrapLogWithMeta failed: id=%q err=%v", id, err)
	}

	// Verify sidecar meta records normalized launcher cmdClass (`uv run pytest`, NOT coarse `uv run`)!
	meta, ok := LoadWrapLogMeta(cacheDir, id)
	if !ok {
		t.Fatalf("expected LoadWrapLogMeta hit for %s", id)
	}
	if meta.CmdClass != "uv run pytest" || meta.ExitCode != 1 {
		t.Fatalf("unexpected meta: %+v", meta)
	}

	// Verify RecallWrapLogWithBudget caps output cleanly under budget AND keeps the newest failure line at tail!
	recalled, err := RecallWrapLogWithBudget(cacheDir, id, 0, 0, "", 200, 4000)
	if err != nil {
		t.Fatalf("RecallWrapLogWithBudget failed: %v", err)
	}
	if len(recalled) > 4300 {
		t.Fatalf("expected recalled output capped near 4000 chars, got %d chars", len(recalled))
	}
	if !strings.Contains(recalled, "FAILED tests/test_orders.py::test_refund") {
		t.Fatalf("expected tail recall to preserve newest failure line at bottom:\n%s", recalled)
	}
	if !strings.Contains(recalled, "...(truncated)") {
		t.Fatalf("expected wide 950-char lines to be clipped at 400 chars with ...(truncated)")
	}
	// Negative --tail must NEVER panic (defaults cleanly to 80)!
	if negOut, negErr := RecallWrapLogWithBudget(cacheDir, id, 0, 0, "", -5, 4000); negErr != nil || !strings.Contains(negOut, "FAILED") {
		t.Fatalf("expected negative --tail to default cleanly without panic, err=%v", negErr)
	}
}

func TestWave23_ClassifyCommandLaunchersAndPytestSetupErrors(t *testing.T) {
	if _, cls := ClassifyCommand([]string{"uv", "run", "pytest", "-q"}); cls != "uv run pytest" {
		t.Fatalf("expected `uv run pytest`, got %q", cls)
	}
	if _, cls := ClassifyCommand([]string{"uv", "run", "ruff", "check", "."}); cls != "uv run ruff" {
		t.Fatalf("expected `uv run ruff`, got %q", cls)
	}
	if _, cls := ClassifyCommand([]string{"python", "-m", "pytest"}); cls != "python pytest" {
		t.Fatalf("expected `python pytest`, got %q", cls)
	}

	raw := `Resolved 42 packages in 120ms
Prepared 3 packages in 40ms
Installed 3 packages in 15ms
ERROR at setup of test_db_fixture
E   RuntimeError: connection refused
`
	brief := ParseRawLog([]byte(raw))
	if len(brief.Failures) == 0 {
		t.Fatalf("expected pytest ERROR at setup of ... to be extracted as a failure")
	}
}
