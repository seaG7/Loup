package verify

import (
	"context"
	"testing"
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
	// 1. Multi-line button with focus-visible on next line MUST NOT emit FOCUS_OUTLINE_REMOVED autofix!
	jsx := "<button\n  className=\"outline-none\n    focus-visible:ring-2\"\n>Go</button>\n"
	if ed := buildFocusOutlineEdit("app/btn.tsx", jsx, 2); ed != nil {
		t.Fatalf("expected nil edit when focus-visible is on adjacent line, got %+v", ed)
	}

	// 2. Multi-line element with scale-105 on adjacent line MUST NOT emit UI_TRANSITION_ALL autofix!
	jsx2 := "<button\n  className=\"transition-all\n    hover:scale-105\"\n>Go</button>\n"
	if ed := buildTransitionAllEdit("app/btn.tsx", jsx2, 2); ed != nil {
		t.Fatalf("expected nil edit when scale-105 is on adjacent line, got %+v", ed)
	}
}
