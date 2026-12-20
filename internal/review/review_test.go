package review

import (
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func TestBuildCommitReviewPacketAndSurfaceDelta(t *testing.T) {
	changes := []gitrepo.FileChange{
		{Kind: gitrepo.ChangeModified, Path: "internal/order/order_test.go"},
		{Kind: gitrepo.ChangeModified, Path: "internal/order/order.go"},
		{Kind: gitrepo.ChangeRenamed, OldPath: "old.go", Path: "new.go", OldOID: "abc123", NewOID: "abc123"},
	}
	baseFacts := map[string]*astcore.FileFacts{
		"internal/order/order.go": {
			Path:    "internal/order/order.go",
			Symbols: []astcore.SymbolDecl{{Name: "PlaceOrder", Exported: true, Signature: "func PlaceOrder(id string)"}},
		},
	}
	headFacts := map[string]*astcore.FileFacts{
		"internal/order/order.go": {
			Path:    "internal/order/order.go",
			Symbols: []astcore.SymbolDecl{{Name: "PlaceOrder", Exported: true, Signature: "func PlaceOrder(id string, qty int)"}},
			Routes:  []astcore.RouteDecl{{Method: "POST", Path: "/v1/orders", Line: 12}},
		},
	}

	g := graph.Build("", []*astcore.FileFacts{headFacts["internal/order/order.go"]})
	pkt := Build(changes, baseFacts, headFacts, nil, g)

	if len(pkt.SurfaceDelta) != 2 {
		t.Fatalf("expected 2 surface deltas (export changed + route added), got %+v", pkt.SurfaceDelta)
	}
	// Topological order MUST put contract_security FIRST, mechanical LAST!
	if pkt.Items[0].Bucket != BucketContract || pkt.Items[len(pkt.Items)-1].Bucket != BucketMechanical {
		t.Fatalf("wrong review order: %+v", pkt.Items)
	}
	txt := pkt.FormatText()
	if !strings.Contains(txt, "PlaceOrder") || !strings.Contains(txt, "POST /v1/orders") {
		t.Errorf("missing expected surface delta in text output:\n%s", txt)
	}
	if !strings.Contains(txt, "BEFORE: func PlaceOrder(id string)") || !strings.Contains(txt, "AFTER:  func PlaceOrder(id string, qty int)") {
		t.Errorf("expected BEFORE/AFTER signature diff in review packet:\n%s", txt)
	}

	// Verify self-contained blockers + CODEOWNERS embedding!
	findings := []model.Finding{
		{RuleID: "TEST_DELETED", Severity: model.SevBlocker, File: "internal/order/order_test.go", Line: 12, Message: "deleted test", FixHint: "restore test"},
	}
	pkt2 := BuildWithCodeowners(changes, baseFacts, headFacts, findings, g, nil)
	txt2 := pkt2.FormatText()
	if len(pkt2.Blockers) != 1 || !strings.Contains(txt2, "[BLOCKER] TEST_DELETED") || !strings.Contains(txt2, "fix: restore test") {
		t.Errorf("expected embedded blockers with fix hint in self-contained review:\n%s", txt2)
	}

	// Wave 10: advisories, applicable KB invariants, affected tests, and Markdown output with Mermaid diff!
	advFindings := []model.Finding{
		{RuleID: "COGNITIVE_COMPLEXITY_SPIKE", Severity: model.SevAdvisory, AdvisoryOnly: true, File: "internal/order/order.go", Line: 10, Message: "complexity 20"},
	}
	kb := []model.KBNote{
		{ID: "order-rules", Title: "Order Invariants", File: "docs/kb/order.md", Status: "active", Summary: "Always validate idempotency key", AppliesPaths: []string{"internal/order/**"}},
		{ID: "old-rule", Title: "Deprecated", File: "docs/kb/old.md", Status: "deprecated", AppliesPaths: []string{"internal/order/**"}},
	}
	pkt3 := BuildWithOptions(changes, baseFacts, headFacts, advFindings, g, BuildOptions{
		KBNotes:      kb,
		WorkingFiles: []string{"internal/order/order.go", "internal/order/order_test.go"},
		DiffMermaid:  "flowchart LR\n  A --> B",
	})
	if len(pkt3.Advisories) != 1 || len(pkt3.ApplicableKBNotes) != 1 || pkt3.ApplicableKBNotes[0].ID != "order-rules" || len(pkt3.AffectedTests) == 0 {
		t.Fatalf("Wave 10 review packet missing advisories/KB/tests: %+v", pkt3)
	}
	md := pkt3.FormatMarkdown()
	if !strings.Contains(md, "COGNITIVE_COMPLEXITY_SPIKE") || !strings.Contains(md, "Order Invariants") || !strings.Contains(md, "```mermaid") {
		t.Errorf("FormatMarkdown missing advisories/KB/mermaid:\n%s", md)
	}
}

func TestCalibratedHumanReviewTriage(t *testing.T) {
	// 1. Routine additive change -> "routine" (never cry-wolf on normal commits)
	routine := BuildWithOptions(
		[]gitrepo.FileChange{{Path: "internal/order/helper.go", Kind: gitrepo.ChangeModified}},
		map[string]*astcore.FileFacts{"internal/order/helper.go": {Path: "internal/order/helper.go"}},
		map[string]*astcore.FileFacts{"internal/order/helper.go": {Path: "internal/order/helper.go", Symbols: []astcore.SymbolDecl{{Name: "Helper", Kind: "func", Exported: true}}}},
		nil, nil, BuildOptions{Risk: model.RiskSummary{Tier: "low", Score: 15}},
	)
	if routine.HumanReviewTier != "routine" || len(routine.HumanReviewReasons) != 0 {
		t.Fatalf("expected routine triage for low-risk additive change, got tier=%q reasons=%v", routine.HumanReviewTier, routine.HumanReviewReasons)
	}
	if !strings.Contains(routine.FormatText(), "Triage: routine") {
		t.Fatalf("expected calm Triage: routine in FormatText:\n%s", routine.FormatText())
	}

	// 2. Breaking signature change without blockers -> "quick-scan"
	quick := BuildWithOptions(
		[]gitrepo.FileChange{{Path: "internal/order/api.go", Kind: gitrepo.ChangeModified}},
		map[string]*astcore.FileFacts{"internal/order/api.go": {Path: "internal/order/api.go", Symbols: []astcore.SymbolDecl{{Name: "Place", Kind: "func", Exported: true, Signature: "func Place(id string)"}}}},
		map[string]*astcore.FileFacts{"internal/order/api.go": {Path: "internal/order/api.go", Symbols: []astcore.SymbolDecl{{Name: "Place", Kind: "func", Exported: true, Signature: "func Place(id string, dry bool)"}}}},
		nil, nil, BuildOptions{Risk: model.RiskSummary{Tier: "medium", Score: 35}},
	)
	if quick.HumanReviewTier != "quick-scan" || len(quick.HumanReviewReasons) == 0 {
		t.Fatalf("expected quick-scan triage for breaking signature change, got tier=%q reasons=%v", quick.HumanReviewTier, quick.HumanReviewReasons)
	}

	// 3. Blocker present -> "recommended" (strictly informational)
	rec := BuildWithOptions(
		[]gitrepo.FileChange{{Path: "internal/order/api.go", Kind: gitrepo.ChangeModified}},
		nil, nil,
		[]model.Finding{{RuleID: "SECURITY_SECRET", Severity: model.SevBlocker, File: "internal/order/api.go", Line: 5, Message: "hardcoded key"}},
		nil, BuildOptions{Risk: model.RiskSummary{Tier: "low", Score: 20}},
	)
	if rec.HumanReviewTier != "recommended" || !strings.Contains(rec.FormatMarkdown(), "**Triage:** `recommended`") {
		t.Fatalf("expected recommended triage for blocker diff, got tier=%q md:\n%s", rec.HumanReviewTier, rec.FormatMarkdown())
	}
}
