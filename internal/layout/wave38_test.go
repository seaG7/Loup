package layout

import (
	"fmt"
	"math"
	"testing"
)

func TestWave38LogicalRankVsVisualRowAndDynamicGap(t *testing.T) {
	// 8 nodes in LogicalRank 0 feeding 4 core nodes in LogicalRank 1 (inDeg=2 each, below 45% hub threshold) -> wraps LogicalRank 0 into 2 VisualRows.
	var nodes []InputNode
	var edges []InputEdge
	for i := range 8 {
		id := fmt.Sprintf("svc_%02d", i)
		nodes = append(nodes, InputNode{ID: id, Label: id, Weight: float64(10 - i)})
	}
	cores := []string{"core_a", "core_b", "core_c", "core_d"}
	for idx, c := range cores {
		nodes = append(nodes, InputNode{ID: c, Label: c, Weight: float64(20 - idx)})
	}
	for i := range 8 {
		id := fmt.Sprintf("svc_%02d", i)
		edges = append(edges, InputEdge{From: id, To: cores[i%len(cores)], Weight: 1})
	}

	res := Compute(nodes, edges, Options{MaxDomains: 20, MaxPerRow: 4})
	byID := make(map[string]LayoutNode, len(res.Nodes))
	for _, n := range res.Nodes {
		byID[n.ID] = n
	}

	// All 8 svc_* nodes must share the SAME LogicalRank (Layer == 0), while spanning 2 VisualRows!
	vRows := make(map[int]bool)
	for i := range 8 {
		n := byID[fmt.Sprintf("svc_%02d", i)]
		if n.Layer != 0 || n.LogicalRank != 0 {
			t.Errorf("node %s expected LogicalRank=0, got Layer=%d LogicalRank=%d", n.ID, n.Layer, n.LogicalRank)
		}
		vRows[n.VisualRow] = true
	}
	if len(vRows) != 2 {
		t.Fatalf("expected 8 rank-0 nodes with MaxPerRow=4 to occupy 2 distinct VisualRows, got %v", vRows)
	}
	if byID["core_a"].LogicalRank != 1 {
		t.Fatalf("expected core_a LogicalRank=1, got %d", byID["core_a"].LogicalRank)
	}

	// Adjacent visual row edges (from visualRow=1 to visualRow=2) must NOT be forced onto 6-point side buses!
	for _, e := range res.Edges {
		fn, tn := byID[e.From], byID[e.To]
		if tn.VisualRow-fn.VisualRow == 1 && len(e.Points) >= 6 {
			t.Errorf("adjacent-row 1-hop edge %s->%s was wrongly routed via side bus (pts=%v)", e.From, e.To, e.Points)
		}
	}
}

func TestWave38ProtectedRootCapPreservesPackages(t *testing.T) {
	// 15 apps/* + 10 packages/* with MaxDomains=12: protected roots capped at 12/3=4 so high-weight packages/* survive!
	var nodes []InputNode
	var edges []InputEdge
	for i := range 15 {
		nodes = append(nodes, InputNode{ID: fmt.Sprintf("apps/app%02d", i), Weight: 1.0})
	}
	for i := range 10 {
		nodes = append(nodes, InputNode{ID: fmt.Sprintf("packages/pkg%02d", i), Weight: 10.0 + float64(i)})
	}
	for i := range 15 {
		edges = append(edges, InputEdge{From: fmt.Sprintf("apps/app%02d", i), To: "packages/pkg09", Weight: 1})
	}
	res := Compute(nodes, edges, Options{MaxDomains: 12, MaxPerRow: 5})
	keptPkgs := 0
	for _, n := range append(append(res.Nodes, res.CompositionRoots...), res.SharedFoundations...) {
		if len(n.ID) >= 9 && n.ID[:9] == "packages/" {
			keptPkgs++
		}
	}
	if keptPkgs < 5 {
		t.Fatalf("expected protected root cap (maxDomains/3) to preserve >=5 core packages/*, got only %d", keptPkgs)
	}
}

func TestWave38FenwickCrossingCounterAndDynamicGapHeight(t *testing.T) {
	upper := []string{"u0", "u1", "u2", "u3", "u4"}
	lower := []string{"l0", "l1", "l2", "l3", "l4"}
	edges := []InputEdge{
		{From: "u0", To: "l4"},
		{From: "u0", To: "l1"},
		{From: "u1", To: "l3"},
		{From: "u2", To: "l0"},
		{From: "u3", To: "l2"},
		{From: "u4", To: "l1"},
	}
	got := countLayerPairCrossings(upper, lower, edges)
	// Brute force reference check
	uPos := map[string]int{"u0": 0, "u1": 1, "u2": 2, "u3": 3, "u4": 4}
	lPos := map[string]int{"l0": 0, "l1": 1, "l2": 2, "l3": 3, "l4": 4}
	want := 0
	for i := range edges {
		for j := i + 1; j < len(edges); j++ {
			ui, vi := uPos[edges[i].From], lPos[edges[i].To]
			uj, vj := uPos[edges[j].From], lPos[edges[j].To]
			if (ui < uj && vi > vj) || (ui > uj && vi < vj) {
				want++
			}
		}
	}
	if got != want {
		t.Fatalf("Fenwick crossing count mismatch: got %d, want %d", got, want)
	}

	// Verify dynamic gap expansion keeps Y gap >= 20 + tracks*8 for dense crossing channels.
	nodes := make([]InputNode, 0, 10)
	for _, id := range append(upper, lower...) {
		nodes = append(nodes, InputNode{ID: id, Weight: 1})
	}
	var dense []InputEdge
	for _, u := range upper {
		for _, l := range lower {
			dense = append(dense, InputEdge{From: u, To: l, Weight: 1})
		}
	}
	res := Compute(nodes, dense, Options{MaxDomains: 20, MaxPerRow: 5, GapY: 24})
	minRow0Y, maxRow1Y := math.MaxFloat64, 0.0
	for _, n := range res.Nodes {
		if n.VisualRow == 0 && n.Y < minRow0Y {
			minRow0Y = n.Y
		}
		if n.VisualRow == 1 && n.Y > maxRow1Y {
			maxRow1Y = n.Y
		}
	}
	if actualGap := maxRow1Y - (minRow0Y + 76); actualGap <= 24 {
		t.Fatalf("expected dynamic Left-Edge gap to expand beyond base GapY=24, got %.1f", actualGap)
	}
}
