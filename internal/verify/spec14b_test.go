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

func TestSpec14B_MultilineFocusOutlineAndTransitionAllAndRawColorSourceGate(t *testing.T) {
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

	// 3. RAW_COLOR_BYPASS autofix MUST NOT emit Tailwind utility for arbitrary plain :root CSS var (Source="cssvar", non-shadcn slug)
	//    while emitting it cleanly for Source="theme" or standard shadcn slug!
	nonShadcnProfile := model.DesignProfile{
		HasSemanticTokens: true,
		Colors: []model.DesignColorToken{
			{Name: "--brand-ink", Raw: "#0f172a", HasRGB: true, R: 15, G: 23, B: 42, Source: "cssvar"},
		},
	}
	src := `<div className="bg-[#0f172a]" />`
	f1 := CheckDesignTokenDrift(
		map[string][]byte{"app/card.tsx": []byte(src)},
		map[string]map[int]string{"app/card.tsx": {1: src}},
		nil,
		nonShadcnProfile,
	)
	if len(f1) != 1 || f1[0].Fix != nil {
		t.Fatalf("expected RAW_COLOR_BYPASS without Fix for plain cssvar --brand-ink, got %+v", f1)
	}

	themeProfile := model.DesignProfile{
		HasSemanticTokens: true,
		Colors: []model.DesignColorToken{
			{Name: "--color-brand-ink", Raw: "#0f172a", HasRGB: true, R: 15, G: 23, B: 42, Source: "theme"},
		},
	}
	f2 := CheckDesignTokenDrift(
		map[string][]byte{"app/card.tsx": []byte(src)},
		map[string]map[int]string{"app/card.tsx": {1: src}},
		nil,
		themeProfile,
	)
	if len(f2) != 1 || f2[0].Fix == nil || f2[0].Fix.Replacement != "bg-brand-ink" {
		t.Fatalf("expected RAW_COLOR_BYPASS Fix bg-brand-ink for @theme token, got %+v", f2)
	}
}
