package rules

import (
	"strings"
	"testing"
)

func TestSpec13C_StrictUnknownRuleFieldHint(t *testing.T) {
	raw := `
[[rules]]
id = "no-ui-in-core"
kind = "boundary_deny"
scope = ["internal/core/**"]
deny_target = ["internal/ui/**"]
severity = "blocker"
`
	_, err := ParseBytes("test.toml", []byte(raw))
	if err == nil {
		t.Fatal("expected strict parse error for unknown key deny_target")
	}
	if !strings.Contains(err.Error(), "did you mean") || !strings.Contains(err.Error(), "deny_targets") {
		t.Fatalf("expected did-you-mean deny_targets hint, got: %v", err)
	}
}
