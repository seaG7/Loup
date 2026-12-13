package layout

import (
	"fmt"
	"testing"
)

func TestSugiyamaDualHubBeforeTransitiveReductionAndCyclesAndScaleCap(t *testing.T) {
	// 1. Dual Hub Separation BEFORE Transitive Reduction:
	//    A -> B -> C AND A -> C, where B is a Shared Foundation (fan-in >= 55%).
	//    When B is separated BEFORE TR, A -> C MUST remain non-transitive in core Edges!
	nodes := []InputNode{
		{ID: "cmd/app", Weight: 0.5},
		{ID: "svc/a", Weight: 0.4},
		{ID: "svc/c", Weight: 0.3},
		{ID: "svc/d", Weight: 0.2},
		{ID: "svc/e", Weight: 0.2},
		{ID: "shared/model", Weight: 0.9},
	}
	edges := []InputEdge{
		{From: "cmd/app", To: "svc/a", Weight: 1},
		{From: "cmd/app", To: "svc/c", Weight: 1},
		{From: "cmd/app", To: "svc/d", Weight: 1},
		{From: "cmd/app", To: "svc/e", Weight: 1},
		{From: "cmd/app", To: "shared/model", Weight: 1},
		{From: "svc/a", To: "shared/model", Weight: 2},
		{From: "svc/c", To: "shared/model", Weight: 2},
		{From: "svc/d", To: "shared/model", Weight: 2},
		{From: "svc/e", To: "shared/model", Weight: 2},
		{From: "svc/a", To: "svc/c", Weight: 1}, // Must survive!
	}
	res := Compute(nodes, edges, Options{})
	if len(res.SharedFoundations) != 1 || res.SharedFoundations[0].ID != "shared/model" {
		t.Fatalf("expected shared/model in SharedFoundations, got %+v", res.SharedFoundations)
	}
	if len(res.CompositionRoots) != 1 || res.CompositionRoots[0].ID != "cmd/app" {
		t.Fatalf("expected cmd/app in CompositionRoots, got %+v", res.CompositionRoots)
	}
	foundAC := false
	for _, e := range res.Edges {
		if e.From == "svc/a" && e.To == "svc/c" && !e.Transitive {
			foundAC = true
		}
	}
	if !foundAC {
		t.Fatalf("expected svc/a -> svc/c to survive Dual Hub Separation BEFORE TR, got edges=%+v", res.Edges)
	}

	// 2. Transitive Reduction inside core DAG: X -> Y -> Z and X -> Z marks X -> Z as Transitive!
	trNodes := []InputNode{{ID: "x"}, {ID: "y"}, {ID: "z"}}
	trEdges := []InputEdge{{From: "x", To: "y", Weight: 1}, {From: "y", To: "z", Weight: 1}, {From: "x", To: "z", Weight: 1}}
	trRes := Compute(trNodes, trEdges, Options{})
	if len(trRes.Edges) != 2 {
		t.Fatalf("expected 2 non-transitive edges (X->Y, Y->Z), got %+v", trRes.Edges)
	}
	if len(trRes.AllEdges) != 3 {
		t.Fatalf("expected 3 total edges in AllEdges, got %d", len(trRes.AllEdges))
	}

	// 3. Cycles (Tarjan SCC + Feedback-Arc Reversal): every cyclic domain MUST get unique (x, y) coordinates!
	cycNodes := []InputNode{{ID: "a"}, {ID: "b"}, {ID: "c"}}
	cycEdges := []InputEdge{
		{From: "a", To: "b", Weight: 3},
		{From: "b", To: "c", Weight: 2},
		{From: "c", To: "a", Weight: 1},
	}
	cycRes := Compute(cycNodes, cycEdges, Options{})
	if len(cycRes.Cycles) != 1 || len(cycRes.Cycles[0]) != 3 {
		t.Fatalf("expected 1 3-node SCC cycle, got %+v", cycRes.Cycles)
	}
	seenPos := make(map[[2]float64]string)
	for _, n := range cycRes.Nodes {
		pos := [2]float64{n.X, n.Y}
		if prev, dup := seenPos[pos]; dup {
			t.Fatalf("cyclic nodes %q and %q collapsed onto identical coordinates %v!", prev, n.ID, pos)
		}
		seenPos[pos] = n.ID
		if !n.InCycle {
			t.Errorf("expected node %q to be marked InCycle=true", n.ID)
		}
	}

	// 4. Scale Cap > 40 domains collapses tail into `other (+N)` deterministically
	var bigNodes []InputNode
	for i := range 50 {
		bigNodes = append(bigNodes, InputNode{ID: fmt.Sprintf("pkg/mod%02d", i), Weight: float64(50 - i)})
	}
	bigRes := Compute(bigNodes, nil, Options{MaxDomains: 12})
	if bigRes.CollapsedCount != 39 {
		t.Fatalf("expected CollapsedCount=39 for 50 domains capped at 12, got %d", bigRes.CollapsedCount)
	}

	// 5. Wave 7 Red-Team regression: 4-node chorded SCC MUST terminate cleanly with 0 remaining cycles & layered ranks!
	chordNodes := []InputNode{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}}
	chordEdges := []InputEdge{
		{From: "a", To: "b", Weight: 10},
		{From: "b", To: "c", Weight: 10},
		{From: "c", To: "d", Weight: 10},
		{From: "d", To: "a", Weight: 10},
		{From: "c", To: "a", Weight: 1},
	}
	chordRes := Compute(chordNodes, chordEdges, Options{})
	maxLayer := 0
	for _, n := range chordRes.Nodes {
		if n.Layer > maxLayer {
			maxLayer = n.Layer
		}
	}
	if maxLayer == 0 {
		t.Fatalf("chorded 4-node SCC collapsed all nodes to Layer 0! nodes=%+v", chordRes.Nodes)
	}
}
