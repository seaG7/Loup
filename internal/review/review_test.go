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
