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
}
