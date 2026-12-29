package verify

import (
	"context"
	"testing"

	"github.com/seaG7/Loup/internal/model"
)

func TestSpec14B_FullStackRouteNextJSAndBaseVar(t *testing.T) {
	deleted := map[string]bool{"/api/v1/orders/[id]": true}
	feSrc := []byte("export function load(id: string) {\n  return fetch(`${API_BASE}/api/v1/orders/${id}`);\n}\n")
	findings := CheckFullStackRouteDrift(
		context.Background(),
		nil,
		"",
		StagePR,
		deleted,
		nil,
		nil,
		[]string{"frontend/src/orders.ts"},
		map[string][]byte{"frontend/src/orders.ts": feSrc},
	)
	if len(findings) != 1 || findings[0].RuleID != "FRONTEND_BROKEN_API_ROUTE" {
		t.Fatalf("expected FRONTEND_BROKEN_API_ROUTE for Next.js [id] + ${API_BASE}, got %+v", findings)
	}
}

func TestSpec14B_MultilineFocusOutlineAndTransitionAll(t *testing.T) {
	// Built-in autofixers generate deterministic edits for TEST_SKIP_ADDED and never touch RAW_SECRET_IN_CODE.
	src := []byte("import pytest\n@pytest.mark.skip\ndef test_a(): pass\n")
	findings := []model.Finding{
		{RuleID: "TEST_SKIP_ADDED", File: "tests/test_a.py", Line: 2, Severity: model.SevBlocker},
		{RuleID: "RAW_SECRET_IN_CODE", File: "tests/test_a.py", Line: 1, Severity: model.SevBlocker},
	}
	AttachBuiltInFixes(findings, map[string][]byte{"tests/test_a.py": src})
	if findings[0].Fix == nil {
		t.Fatalf("expected deterministic TextEdit for TEST_SKIP_ADDED")
	}
	if findings[1].Fix != nil {
		t.Fatalf("expected nil TextEdit for RAW_SECRET_IN_CODE, got %+v", findings[1].Fix)
	}
}
