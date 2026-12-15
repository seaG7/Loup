package verify

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestSpec13A_FocusedTestAutofixWordBoundaryAndMultiInvisibleRunes(t *testing.T) {
	// 1. `profit(x)` MUST NOT be corrupted into `proit(x)`!
	srcProfit := "function calc() { return profit(42); }\n"
	if ed := buildRemoveTestOnlyEdit("calc.test.ts", srcProfit, 1); ed != nil {
		t.Fatalf("SECURITY/CORRUPTION BUG: buildRemoveTestOnlyEdit matched profit(x): %+v", ed)
	}
	// Real `fit(` IS matched at word boundary!
	srcFit := "  fit('handles payment', () => {});\n"
	edFit := buildRemoveTestOnlyEdit("calc.test.ts", srcFit, 1)
	if edFit == nil || edFit.Replacement != "it(" {
		t.Fatalf("expected fit( -> it( edit, got %+v", edFit)
	}
	gotFit := srcFit[:edFit.StartByte] + edFit.Replacement + srcFit[edFit.EndByte:]
	if gotFit != "  it('handles payment', () => {});\n" {
		t.Fatalf("unexpected autofix output: %q", gotFit)
	}

	// 2. Multiple invisible runes on a single line MUST ALL be stripped in one edit!
	srcInv := "const msg = \"a\u200Bb\u202Ec\u2060d\";\n"
	edInv := buildStripInvisibleRuneEdit("src/a.ts", srcInv, 1)
	if edInv == nil {
		t.Fatal("expected invisible-rune edit, got nil")
	}
	gotInv := srcInv[:edInv.StartByte] + edInv.Replacement + srcInv[edInv.EndByte:]
	if strings.ContainsAny(gotInv, "\u200B\u202E\u2060") || gotInv != "const msg = \"abcd\";\n" {
		t.Fatalf("expected ALL invisible runes stripped, got %q", gotInv)
	}
}

func TestSpec13A_ChatbotResidueExemptsPromptGuardrailCode(t *testing.T) {
	findings := CheckChatbotResidue("internal/safety/guardrail_prompts.go", map[int]string{
		2: `var badReplies = []string{"As an AI language model", "Certainly! Here is"}`,
	})
	if len(findings) != 0 {
		t.Fatalf("expected prompt/guardrail code string literals to be exempt, got %+v", findings)
	}

	// Real chatbot residue in docs/UI is STILL caught!
	findingsDoc := CheckChatbotResidue("README.md", map[int]string{
		2: "Certainly! Here is the updated installation guide.",
	})
	if len(findingsDoc) == 0 {
		t.Fatalf("expected chatbot residue in README.md to still be detected")
	}
}

func TestSpec13A_UIMechanicsMultilinePrettierJSX(t *testing.T) {
	goodJSX := `export function GoodBtn() {
  return (
    <button
      onClick={save}
      aria-label="Save item"
    >
      <SaveIcon />
    </button>
  );
}
`
	badJSX := `export function BadBtn() {
  return (
    <button
      onClick={save}
    >
      <SaveIcon />
    </button>
  );
}
`
	csts := map[string]*astcore.ParsedCST{}
	for path, body := range map[string]string{"src/GoodBtn.tsx": goodJSX, "src/BadBtn.tsx": badJSX} {
		cst := astcore.ParseCST(path, []byte(body))
		if cst == nil {
			t.Fatalf("ParseCST(%s) returned nil", path)
		}
		csts[path] = cst
	}
	rawByPath := map[string][]byte{
		"src/GoodBtn.tsx": []byte(goodJSX),
		"src/BadBtn.tsx":  []byte(badJSX),
	}
	addedByPath := map[string]map[int]string{
		"src/GoodBtn.tsx": makeAddedLineMap(goodJSX),
		"src/BadBtn.tsx":  makeAddedLineMap(badJSX),
	}
	findings := CheckUIMechanics(rawByPath, addedByPath, csts, model.DesignProfile{})
	var goodHits, badHits int
	for _, f := range findings {
		if f.File == "src/GoodBtn.tsx" {
			goodHits++
		}
		if f.File == "src/BadBtn.tsx" && f.RuleID == "UNLABELED_ICON_BUTTON" {
			badHits++
		}
	}
	if goodHits != 0 {
		t.Fatalf("expected 0 findings on multi-line GoodBtn with aria-label, got %+v", findings)
	}
	if badHits != 1 {
		t.Fatalf("expected 1 UNLABELED_ICON_BUTTON on BadBtn, got %+v", findings)
	}
}

func makeAddedLineMap(s string) map[int]string {
	lines := strings.Split(s, "\n")
	out := make(map[int]string, len(lines))
	for i, l := range lines {
		out[i+1] = l
	}
	return out
}

func TestSpec13D_RouteMissingAuthzMiddleware(t *testing.T) {
	// File with 3 existing authed routes + 1 new unauthed private route + 1 new public /health route
	src := `app.get('/api/users', requireAuth, listUsers);
app.post('/api/users', requireAuth, createUser);
app.delete('/api/users/:id', requireAuth, deleteUser);
app.get('/api/admin/export', exportAllData);
app.get('/health', healthCheck);
`
	pair := FilePair{
		Path: "src/routes/users.ts",
		Base: &astcore.FileFacts{
			Path: "src/routes/users.ts",
			Routes: []astcore.RouteDecl{
				{Method: "GET", Path: "/api/users", Line: 1},
				{Method: "POST", Path: "/api/users", Line: 2},
				{Method: "DELETE", Path: "/api/users/:id", Line: 3},
			},
		},
		Head: &astcore.FileFacts{
			Path: "src/routes/users.ts",
			Routes: []astcore.RouteDecl{
				{Method: "GET", Path: "/api/users", Line: 1},
				{Method: "POST", Path: "/api/users", Line: 2},
				{Method: "DELETE", Path: "/api/users/:id", Line: 3},
				{Method: "GET", Path: "/api/admin/export", Line: 4},
				{Method: "GET", Path: "/health", Line: 5},
			},
		},
	}
	// Note: put 10 blank lines before line 4 so line 4 isn't inside line 3's +-6 window!
	srcSpaced := `app.get('/api/users', requireAuth, listUsers);
app.post('/api/users', requireAuth, createUser);
app.delete('/api/users/:id', requireAuth, deleteUser);







app.get('/api/admin/export', exportAllData);
app.get('/health', healthCheck);
`
	pair.Head.Routes[3].Line = 11
	pair.Head.Routes[4].Line = 12
	findings := CheckRouteMissingAuthz([]FilePair{pair}, map[string][]byte{"src/routes/users.ts": []byte(srcSpaced)})
	if len(findings) != 1 || findings[0].RuleID != "ROUTE_MISSING_AUTHZ_MIDDLEWARE" || !findings[0].AdvisoryOnly {
		t.Fatalf("expected 1 AdvisoryOnly ROUTE_MISSING_AUTHZ_MIDDLEWARE on /api/admin/export (skipping /health), got %+v", findings)
	}
	if !strings.Contains(findings[0].FixHint, "requireAuth") {
		t.Fatalf("expected FixHint to cite dominant sibling token requireAuth, got %q", findings[0].FixHint)
	}

	// Router-level auth exemption -> 0 findings!
	routerSrc := "router.use(requireAuth);\n" + src
	if fRouter := CheckRouteMissingAuthz([]FilePair{pair}, map[string][]byte{"src/routes/users.ts": []byte(routerSrc)}); len(fRouter) != 0 {
		t.Fatalf("expected 0 findings with router.use(requireAuth), got %+v", fRouter)
	}
}

func TestSpec13D_FullStackRouteContractDrift(t *testing.T) {
	feSrc := `export async function loadInvoice(id: string) {
  const ext = await fetch("https://external.example.com/api/v1/billing/invoices/123");
  return fetch("/api/v1/billing/invoices/42");
}
`
	feMoved := `export async function loadMoved() { return fetch("/api/v1/moved/items"); }`
	deleted := map[string]bool{
		"/api/v1/billing/invoices/:id": true,
		"/api/v1/moved/items":          true,
	}
	repoFiles := []*astcore.FileFacts{
		// Surviving moved route in another backend file -> MUST NOT false-positive!
		{Path: "backend/other.go", Routes: []astcore.RouteDecl{{Method: "GET", Path: "/api/v1/moved/items"}}},
	}
	headRaw := map[string][]byte{
		"web/billing.ts": []byte(feSrc),
		"web/moved.ts":   []byte(feMoved),
	}
	// Skipped on StageLocal!
	if fLocal := CheckFullStackRouteDrift(t.Context(), nil, "", StageLocal, deleted, nil, repoFiles, []string{"web/billing.ts", "web/moved.ts"}, headRaw); len(fLocal) != 0 {
		t.Fatalf("expected StageLocal to skip full-stack scan, got %+v", fLocal)
	}
	// StagePR catches ONLY /api/v1/billing/invoices/42 (ignores https:// external & surviving moved route)!
	findings := CheckFullStackRouteDrift(t.Context(), nil, "", StagePR, deleted, nil, repoFiles, []string{"web/billing.ts", "web/moved.ts"}, headRaw)
	if len(findings) != 1 || findings[0].RuleID != "FRONTEND_BROKEN_API_ROUTE" || findings[0].File != "web/billing.ts" || findings[0].Line != 3 {
		t.Fatalf("expected 1 FRONTEND_BROKEN_API_ROUTE at web/billing.ts:3, got %+v", findings)
	}
}

func TestSpec13D_SafeAutofixesTransitionOutlineAndRawColor(t *testing.T) {
	// 1. UI_TRANSITION_ALL safe on color button, skipped when transform/scale present
	if ed := buildTransitionAllEdit("btn.tsx", `<button className="transition-all hover:bg-primary" />`, 1); ed == nil || ed.Replacement != "transition-colors" {
		t.Fatalf("expected transition-colors autofix, got %+v", ed)
	}
	if ed := buildTransitionAllEdit("btn.tsx", `<button className="transition-all hover:scale-105" />`, 1); ed != nil {
		t.Fatalf("must NOT autofix transition-all when scale- is present, got %+v", ed)
	}

	// 2. FOCUS_OUTLINE_REMOVED safe inside JSX quoted class string, NEVER in .css
	if ed := buildFocusOutlineEdit("btn.tsx", `<button className="px-4 outline-none" />`, 1); ed == nil || !strings.Contains(ed.Replacement, "focus-visible:ring-2") {
		t.Fatalf("expected focus-visible autofix on JSX, got %+v", ed)
	}
	if ed := buildFocusOutlineEdit("styles.css", `.btn { outline-none; }`, 1); ed != nil {
		t.Fatalf("must NEVER autofix FOCUS_OUTLINE_REMOVED in .css, got %+v", ed)
	}

	// 3. RAW_COLOR_BYPASS preserves source prefix `bg-` (NEVER `text-foreground`) when sqrt(d) <= 25!
	prof := model.DesignProfile{
		HasSemanticTokens: true,
		Colors: []model.DesignColorToken{
			{Name: "--foreground", Class: "text-foreground", HasRGB: true, R: 15, G: 23, B: 42},
		},
	}
	src := `<div className="bg-[#0f172a] p-4" />` + "\n"
	findings := CheckDesignTokenDrift(
		map[string][]byte{"src/Card.tsx": []byte(src)},
		map[string]map[int]string{"src/Card.tsx": {1: strings.TrimSpace(src)}},
		nil, prof,
	)
	if len(findings) != 1 || findings[0].Fix == nil {
		t.Fatalf("expected 1 RAW_COLOR_BYPASS with safe TextEdit, got %+v", findings)
	}
	if findings[0].Fix.Replacement != "bg-foreground" {
		t.Fatalf("expected preserved source prefix bg-foreground, got %q", findings[0].Fix.Replacement)
	}
}
