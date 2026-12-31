package layout

import (
	"fmt"
	"strings"
	"testing"
)

func TestWave42_MonorepoPerPrefixRollupsAndNoFakeCycles(t *testing.T) {
	var nodes []InputNode
	var edges []InputEdge
	// Build a 24-domain acyclic monorepo across 3 prefixes (`apps/api/*`, `apps/web/*`, `packages/core/*`)
	// where tail domains depend on kept domains AND kept domains depend on OTHER tail domains of the SAME app.
	// Previously, collapsing all tail domains into ONE `other (+N)` node created a fake cycle!
	for i := 1; i <= 8; i++ {
		nodes = append(nodes, InputNode{ID: fmt.Sprintf("apps/api/m%d", i), Weight: float64(20 - i)})
		nodes = append(nodes, InputNode{ID: fmt.Sprintf("apps/web/w%d", i), Weight: float64(18 - i)})
		nodes = append(nodes, InputNode{ID: fmt.Sprintf("packages/core/c%d", i), Weight: float64(16 - i)})
	}
	// Strictly acyclic chain within each prefix: m1 -> m7 -> m2 -> m8 (m7/m8 collapse into apps/api/other)
	edges = append(edges,
		InputEdge{From: "apps/api/m1", To: "apps/api/m7", Weight: 2},
		InputEdge{From: "apps/api/m7", To: "apps/api/m2", Weight: 2},
		InputEdge{From: "apps/api/m2", To: "apps/api/m8", Weight: 2},
		InputEdge{From: "apps/web/w1", To: "apps/web/w7", Weight: 2},
		InputEdge{From: "apps/web/w7", To: "apps/web/w2", Weight: 2},
		InputEdge{From: "apps/web/w2", To: "apps/web/w8", Weight: 2},
	)

	res := Compute(nodes, edges, Options{MaxDomains: 10, MaxPerRow: 5})

	totalRendered := len(res.Nodes) + len(res.CompositionRoots) + len(res.SharedFoundations)
	if totalRendered > 10 {
		t.Fatalf("expected total rendered nodes <= MaxDomains(10), got %d", totalRendered)
	}
	if len(res.Cycles) != 0 {
		t.Fatalf("synthetic rollups MUST NOT fabricate fake cycles, got cycles: %+v", res.Cycles)
	}
	for _, e := range res.AllEdges {
		if e.IsCycle {
			t.Fatalf("expected IsCycle=false for acyclic graph with rollups, got cycle edge %+v", e)
		}
	}
	if len(res.CollapsedByNode) < 2 {
		t.Fatalf("expected per-prefix rollups (>= 2 rollup buckets), got %+v", res.CollapsedByNode)
	}
	hasPrefixRollup := false
	for id, members := range res.CollapsedByNode {
		if strings.Contains(id, "/other (+") && len(members) >= 2 {
			hasPrefixRollup = true
		}
	}
	if !hasPrefixRollup {
		t.Fatalf("expected at least one `<prefix>/other (+N)` rollup, got %+v", res.CollapsedByNode)
	}
	rollupNodes := 0
	for _, n := range res.Nodes {
		if n.IsRollup {
			rollupNodes++
		}
	}
	if rollupNodes != len(res.CollapsedByNode) {
		t.Fatalf("expected %d IsRollup layout nodes, got %d", len(res.CollapsedByNode), rollupNodes)
	}

	// Edge case: MaxDomains=2 must still cap total nodes <= 2 and never panic!
	res2 := Compute(nodes, edges, Options{MaxDomains: 2, MaxPerRow: 5})
	if len(res2.Nodes)+len(res2.CompositionRoots)+len(res2.SharedFoundations) > 2 {
		t.Fatalf("MaxDomains=2 exceeded cap: %d", len(res2.Nodes)+len(res2.CompositionRoots)+len(res2.SharedFoundations))
	}

	// Real cycle between 2 kept domains MUST still be surfaced in res.Cycles alongside rollups!
	cycEdges := append(edges,
		InputEdge{From: "apps/api/m1", To: "apps/api/m2", Weight: 5},
		InputEdge{From: "apps/api/m2", To: "apps/api/m1", Weight: 5},
	)
	resCyc := Compute(nodes, cycEdges, Options{MaxDomains: 10, MaxPerRow: 5})
	if len(resCyc.Cycles) == 0 {
		t.Fatalf("expected real cycle between kept domains apps/api/m1 <-> apps/api/m2 to still surface")
	}
	for _, c := range resCyc.Cycles {
		for _, id := range c {
			if strings.Contains(id, "other (+") {
				t.Fatalf("rollup node %q must NEVER appear in Cycles: %+v", id, resCyc.Cycles)
			}
		}
	}
}
