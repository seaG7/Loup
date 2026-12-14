package layout

import "testing"

func TestWave11PortSpreadingAndClearanceRouting(t *testing.T) {
	nodes := []InputNode{
		{ID: "top", Label: "top"},
		{ID: "midA", Label: "midA"},
		{ID: "midB", Label: "midB"},
		{ID: "midC", Label: "midC"},
		{ID: "bot", Label: "bot"},
	}
	edges := []InputEdge{
		{From: "top", To: "midA", Weight: 1},
		{From: "top", To: "midB", Weight: 1},
		{From: "top", To: "midC", Weight: 1},
		{From: "midB", To: "bot", Weight: 1},
		{From: "top", To: "bot", Weight: 1}, // long-span edge across midB!
	}

	res := Compute(nodes, edges, Options{MaxDomains: 20, MaxPerRow: 5})

	// 1. Outgoing ports from "top" must be horizontally spread (distinct X coordinates).
	fxSeen := make(map[float64]bool)
	for _, e := range res.AllEdges {
		if e.From == "top" && len(e.Points) >= 4 {
			fxSeen[e.Points[0][0]] = true
		}
	}
	if len(fxSeen) < 3 {
		t.Fatalf("expected >=3 distinct spread outgoing port X coordinates from 'top', got %d (%v)", len(fxSeen), fxSeen)
	}

	// 2. Long-span edge top -> bot must route orthogonally around midB via the side gutter bus (outside midB X range).
	var midB LayoutNode
	for _, n := range res.Nodes {
		if n.ID == "midB" {
			midB = n
		}
	}
	var longEdge LayoutEdge
	for _, e := range res.AllEdges {
		if e.From == "top" && e.To == "bot" {
			longEdge = e
		}
	}
	if len(longEdge.Points) < 4 {
		t.Fatalf("expected >=4 orthogonal waypoints on top->bot, got %v", longEdge.Points)
	}
	// Check the vertical bus segment X (point index 2) routes outside obstructing midB!
	busX := longEdge.Points[2][0]
	if busX > midB.X && busX < midB.X+midB.W {
		t.Fatalf("expected long-span top->bot vertical bus X=%v to route outside obstructing midB [%v..%v]", busX, midB.X, midB.X+midB.W)
	}
}
