package layout

import "testing"

func TestWave32_P1D4_FullGraphSCCIncludesSharedFoundationCycles(t *testing.T) {
	// Construct a graph where `shared` has high in-degree (promoted to RoleSharedFoundation)
	// AND has a forbidden back-edge `shared -> svcA`, forming a real cycle `shared <-> svcA`.
	nodes := []InputNode{
		{ID: "svcA", Label: "svcA"},
		{ID: "svcB", Label: "svcB"},
		{ID: "svcC", Label: "svcC"},
		{ID: "svcD", Label: "svcD"},
		{ID: "svcE", Label: "svcE"},
		{ID: "shared", Label: "shared"},
	}
	edges := []InputEdge{
		{From: "svcA", To: "shared", Weight: 5},
		{From: "svcB", To: "shared", Weight: 5},
		{From: "svcC", To: "shared", Weight: 5},
		{From: "svcD", To: "shared", Weight: 5},
		{From: "svcE", To: "shared", Weight: 5},
		{From: "shared", To: "svcA", Weight: 2}, // Foundation -> upper-layer cycle!
	}
	res := Compute(nodes, edges, Options{MaxDomains: 20})
	if len(res.SharedFoundations) == 0 {
		t.Fatalf("expected `shared` to be classified as SharedFoundation")
	}
	if len(res.Cycles) == 0 {
		t.Fatalf("expected TarjanSCC on full graph to detect foundation cycle `shared <-> svcA`, got 0 cycles")
	}
	foundSharedInCycle := false
	for _, n := range res.SharedFoundations {
		if n.ID == "shared" && n.InCycle {
			foundSharedInCycle = true
		}
	}
	if !foundSharedInCycle {
		t.Fatalf("expected SharedFoundation node `shared` to have InCycle=true, got %+v", res.SharedFoundations)
	}
}
