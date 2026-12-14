package layout

import (
	"math"
	"testing"
)

func TestV3Block3TightSpanLayeringAndNonOverlappingBK(t *testing.T) {
	// Graph: A -> B -> C -> D and X -> D (X has no other target; tight-span should pull X to layer 2 right above D, not layer 0!)
	nodes := []InputNode{
		{ID: "a", Label: "a"},
		{ID: "b", Label: "b"},
		{ID: "c", Label: "c"},
		{ID: "d", Label: "d"},
		{ID: "x", Label: "x"},
	}
	edges := []InputEdge{
		{From: "a", To: "b", Weight: 1},
		{From: "b", To: "c", Weight: 1},
		{From: "c", To: "d", Weight: 1},
		{From: "x", To: "d", Weight: 3},
	}
	res := Compute(nodes, edges, Options{MaxDomains: 20, MaxPerRow: 5})
	byID := make(map[string]LayoutNode)
	for _, n := range res.Nodes {
		byID[n.ID] = n
	}
	if byID["x"].Layer >= byID["d"].Layer {
		t.Fatalf("expected x strictly above d, got x=%d d=%d", byID["x"].Layer, byID["d"].Layer)
	}
	if byID["d"].Layer-byID["x"].Layer != 1 {
		t.Fatalf("expected tight-span layering to pull x to span=1 above d, got x=%d d=%d", byID["x"].Layer, byID["d"].Layer)
	}

	// Verify zero overlapping bounding boxes across all laid-out nodes.
	all := append(append([]LayoutNode{}, res.CompositionRoots...), res.Nodes...)
	all = append(all, res.SharedFoundations...)
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			a, b := all[i], all[j]
			overlapX := a.X < b.X+b.W && b.X < a.X+a.W
			overlapY := a.Y < b.Y+b.H && b.Y < a.Y+a.H
			if overlapX && overlapY {
				t.Fatalf("nodes %s and %s overlap: (%.1f,%.1f,%.1f,%.1f) vs (%.1f,%.1f,%.1f,%.1f)",
					a.ID, b.ID, a.X, a.Y, a.W, a.H, b.X, b.Y, b.W, b.H)
			}
		}
	}
}

func TestV3Block3OrthogonalRoutingStrictSegmentsAndNoTrunkCollision(t *testing.T) {
	nodes := []InputNode{
		{ID: "u1", Label: "u1"},
		{ID: "u2", Label: "u2"},
		{ID: "u3", Label: "u3"},
		{ID: "v1", Label: "v1"},
		{ID: "v2", Label: "v2"},
		{ID: "v3", Label: "v3"},
	}
	edges := []InputEdge{
		{From: "u1", To: "v2", Weight: 2},
		{From: "u2", To: "v1", Weight: 2},
		{From: "u3", To: "v3", Weight: 1},
		{From: "u1", To: "v3", Weight: 1},
		{From: "u2", To: "v3", Weight: 1},
	}
	res := Compute(nodes, edges, Options{MaxDomains: 20, MaxPerRow: 5})
	if len(res.Edges) == 0 {
		t.Fatalf("expected routed edges")
	}

	// Every segment in every orthogonal polyline must be strictly horizontal or strictly vertical.
	type hSeg struct {
		y, x1, x2 float64
		edge      string
	}
	var hSegs []hSeg
	for _, e := range res.Edges {
		if len(e.Points) < 2 {
			t.Fatalf("edge %s->%s missing waypoints", e.From, e.To)
		}
		for i := 0; i < len(e.Points)-1; i++ {
			p1, p2 := e.Points[i], e.Points[i+1]
			dx := math.Abs(p1[0] - p2[0])
			dy := math.Abs(p1[1] - p2[1])
			if dx > 0.5 && dy > 0.5 {
				t.Fatalf("edge %s->%s has non-orthogonal diagonal segment %v -> %v", e.From, e.To, p1, p2)
			}
			if dy <= 0.5 && dx > 1.0 {
				x1, x2 := p1[0], p2[0]
				if x1 > x2 {
					x1, x2 = x2, x1
				}
				hSegs = append(hSegs, hSeg{y: p1[1], x1: x1, x2: x2, edge: e.From + "->" + e.To})
			}
		}
	}

	// Verify Left-Edge channel assignment separated overlapping horizontal trunks onto distinct Y tracks.
	for i := 0; i < len(hSegs); i++ {
		for j := i + 1; j < len(hSegs); j++ {
			a, b := hSegs[i], hSegs[j]
			if math.Abs(a.y-b.y) < 1.0 && a.x1 < b.x2-1.0 && b.x1 < a.x2-1.0 {
				t.Fatalf("horizontal trunk collision at y=%.1f between %s [%.1f..%.1f] and %s [%.1f..%.1f]",
					a.y, a.edge, a.x1, a.x2, b.edge, b.x1, b.x2)
			}
		}
	}
}

func TestV3Block3RedTeamBoundedSideGuttersAndHubRouting(t *testing.T) {
	// 4-layer graph with multiple long-span edges so side gutters exercise >= 4 slots on both sides!
	nodes := []InputNode{
		{ID: "top1", Label: "top1"}, {ID: "top2", Label: "top2"},
		{ID: "m1", Label: "m1"}, {ID: "m2", Label: "m2"},
		{ID: "m3", Label: "m3"}, {ID: "m4", Label: "m4"},
		{ID: "bot1", Label: "bot1"}, {ID: "bot2", Label: "bot2"},
	}
	edges := []InputEdge{
		{From: "top1", To: "m1", Weight: 1},
		{From: "m1", To: "m3", Weight: 1},
		{From: "m3", To: "bot1", Weight: 1},
		{From: "top2", To: "m2", Weight: 1},
		{From: "m2", To: "m4", Weight: 1},
		{From: "m4", To: "bot2", Weight: 1},
		// Multiple long-span jumps (> 1 row)
		{From: "top1", To: "bot1", Weight: 1},
		{From: "top1", To: "bot2", Weight: 1},
		{From: "top2", To: "bot1", Weight: 1},
		{From: "top2", To: "bot2", Weight: 1},
	}
	res := Compute(nodes, edges, Options{MaxDomains: 20, MaxPerRow: 5})
	for _, e := range res.AllEdges {
		for _, pt := range e.Points {
			if pt[0] < 0 || pt[0] > res.Width {
				t.Fatalf("edge %s->%s waypoint X=%.1f outside canvas [0..%.1f]", e.From, e.To, pt[0], res.Width)
			}
		}
	}
}
