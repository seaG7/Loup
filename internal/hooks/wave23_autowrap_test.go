package hooks

import (
	"testing"
)

func TestWave23_AutoWrapExemptsPytestDebugAndGHRunLog(t *testing.T) {
	fakeLook := func(string) (string, error) { return "/usr/local/bin/loup", nil }

	exemptCmds := []string{
		"uv run pytest -vv tests/test_orders.py",
		"uv run pytest -vs tests/test_orders.py",
		"uv run pytest --tb=long tests/test_orders.py",
		"uv run pytest -rA tests/test_orders.py",
		"uv run pytest -v tests/test_orders.py::test_refund",
		"gh run view 123456 --log-failed",
		"gh run view 123456 --log",
		"gh run view 123456 --exit-status",
	}
	for _, cmd := range exemptCmds {
		if wrapped, ok := AutoWrapCommand(cmd, "claude", fakeLook); ok {
			t.Fatalf("expected %q to be exempt from AutoWrap, got %q", cmd, wrapped)
		}
	}

	// Regular noisy pytest run still auto-wraps cleanly, while `gh pr list` stays unwrapped (explicit `loup wrap` only)!
	if _, ok := AutoWrapCommand("uv run pytest tests/test_orders.py", "claude", fakeLook); !ok {
		t.Fatalf("expected regular `uv run pytest tests/test_orders.py` to still auto-wrap")
	}
	if _, ok := AutoWrapCommand("gh pr list", "claude", fakeLook); ok {
		t.Fatalf("expected `gh pr list` NOT to auto-wrap")
	}
}
