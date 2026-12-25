package mapgen

import (
	"cmp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
)

// domainSubsystemMap computes a pre-layout subsystem label per domain (matching buildSubsystems
// heuristics: non-trivial top-level prefixes when >=2 groups exist, else 2-phase Leiden clusters)
// so Sugiyama Barycenter keeps subsystem domains contiguous before frames are drawn!
func domainSubsystemMap(g *graph.Graph, domains []string) map[string]string {
	out := make(map[string]string, len(domains))
	if len(domains) < 3 {
		return out
	}
	groupBySep := func(sep byte) (map[string][]string, int) {
		byPre := make(map[string][]string)
		for _, d := range domains {
			if idx := strings.IndexByte(d, sep); idx > 0 {
				pre := d[:idx]
				byPre[pre] = append(byPre[pre], d)
			}
		}
		valid := 0
		for _, list := range byPre {
			if len(list) >= 2 && len(list) < len(domains) {
				valid++
			}
		}
		return byPre, valid
	}
	groupBySlashSegs := func(segs int) (map[string][]string, int) {
		byPre := make(map[string][]string)
		for _, d := range domains {
			parts := strings.Split(d, "/")
			if len(parts) <= segs {
				continue
			}
			pre := strings.Join(parts[:segs], "/")
			if pre != "" {
				byPre[pre] = append(byPre[pre], d)
			}
		}
		valid := 0
		for _, list := range byPre {
			if len(list) >= 2 && len(list) < len(domains) {
				valid++
			}
		}
		return byPre, valid
	}
	if byPrefix, validPrefix := groupBySlashSegs(1); validPrefix >= 2 {
		for pre, list := range byPrefix {
			if len(list) >= 2 && len(list) < len(domains) {
				for _, d := range list {
					out[d] = "sub:" + pre
				}
			}
		}
		return out
	}
	// 2-segment `/` fallback for single-root repos (`src/features/*`, `apps/web/*`, `Assets/Scripts/*`)
	if byPrefix2, validPrefix2 := groupBySlashSegs(2); validPrefix2 >= 2 {
		for pre, list := range byPrefix2 {
			if len(list) >= 2 && len(list) < len(domains) {
				for _, d := range list {
					out[d] = "sub:" + pre
				}
			}
		}
		return out
	}
	// Unity `.asmdef` dot-prefix grouping (`Gameplay.Actions`, `Gameplay.UI` -> `Gameplay.*`)
	if byDot, validDot := groupBySep('.'); validDot >= 1 {
		for pre, list := range byDot {
			if len(list) >= 2 && len(list) < len(domains) {
				for _, d := range list {
					out[d] = "sub:" + pre
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if g == nil {
		return out
	}
	domSet := make(map[string]bool, len(domains))
	for _, d := range domains {
		domSet[d] = true
	}
	// Assign each domain to its dominant Leiden cluster by file count (using g.FileDomain for Unity .asmdef fidelity!)
	votes := make(map[string]map[string]int)
	for _, cl := range g.FunctionalClusters() {
		for _, f := range cl.Files {
			d := g.FileDomain(f)
			if !domSet[d] {
				continue
			}
			if votes[d] == nil {
				votes[d] = make(map[string]int)
			}
			votes[d][cl.ID]++
		}
	}
	for d, m := range votes {
		bestID, bestN := "", -1
		for cid, n := range m {
			if n > bestN || (n == bestN && cid < bestID) {
				bestID, bestN = cid, n
			}
		}
		if bestID != "" {
			out[d] = "cluster:" + bestID
		}
	}
	return out
}

// buildSubsystems groups laid-out core domains into collapsible compound containers.
// Prefers clear directory-prefix groups (>= 2 domains); falls back to pure-Go 2-phase Leiden clusters.
// Enforces geometric non-overlap so NO subsystem frame ever slices across an unrelated domain card!
func buildSubsystems(g *graph.Graph, res layout.Result) []SubsystemFrame {
	if len(res.Nodes) < 3 {
		return nil
	}
	coreSet := make(map[string]bool, len(res.Nodes))
	nodeByID := make(map[string]layout.LayoutNode, len(res.Nodes))
	for _, n := range res.Nodes {
		coreSet[n.ID] = true
		nodeByID[n.ID] = n
	}

	// 1. Try top-level `/` prefix grouping (e.g., internal/*, cmd/*, pkg/*, services/*)
	//    and Unity `.asmdef` dot-prefix grouping (`Gameplay.*`, `Engine.*`)!
	buildPrefixFrames := func(sep byte, suffix string, minGroups int) []SubsystemFrame {
		byPrefix := make(map[string][]string)
		for _, n := range res.Nodes {
			if idx := strings.IndexByte(n.ID, sep); idx > 0 {
				pre := n.ID[:idx]
				byPrefix[pre] = append(byPrefix[pre], n.ID)
			}
		}
		var pf []SubsystemFrame
		for pre, doms := range byPrefix {
			if len(doms) >= 2 && len(doms) < len(res.Nodes) {
				slices.Sort(doms)
				pf = append(pf, SubsystemFrame{
					ID:      "sub:" + pre,
					Label:   pre + suffix,
					Domains: doms,
				})
			}
		}
		if len(pf) >= minGroups {
			slices.SortFunc(pf, func(a, b SubsystemFrame) int { return cmp.Compare(a.ID, b.ID) })
			return filterNonOverlappingSubsystems(pf, res.Nodes, nodeByID)
		}
		return nil
	}
	buildSlashSegFrames := func(segs, minGroups int) []SubsystemFrame {
		byPrefix := make(map[string][]string)
		for _, n := range res.Nodes {
			parts := strings.Split(n.ID, "/")
			if len(parts) <= segs {
				continue
			}
			pre := strings.Join(parts[:segs], "/")
			if pre != "" {
				byPrefix[pre] = append(byPrefix[pre], n.ID)
			}
		}
		var pf []SubsystemFrame
		for pre, doms := range byPrefix {
			if len(doms) >= 2 && len(doms) < len(res.Nodes) {
				slices.Sort(doms)
				pf = append(pf, SubsystemFrame{
					ID:      "sub:" + pre,
					Label:   pre + "/",
					Domains: doms,
				})
			}
		}
		if len(pf) >= minGroups {
			slices.SortFunc(pf, func(a, b SubsystemFrame) int { return cmp.Compare(a.ID, b.ID) })
			return filterNonOverlappingSubsystems(pf, res.Nodes, nodeByID)
		}
		return nil
	}
	if pf := buildSlashSegFrames(1, 2); len(pf) > 0 {
		return pf
	}
	if pf := buildSlashSegFrames(2, 2); len(pf) > 0 {
		return pf
	}
	if pf := buildPrefixFrames('.', ".*", 1); len(pf) > 0 {
		return pf
	}

	// 2. Otherwise project Leiden functional clusters onto core domains.
	if g == nil {
		return nil
	}
	clusters := g.FunctionalClusters()
	var frames []SubsystemFrame
	usedDom := make(map[string]bool)
	for _, cl := range clusters {
		domSet := make(map[string]bool)
		for _, f := range cl.Files {
			d := g.FileDomain(f)
			if coreSet[d] && !usedDom[d] {
				domSet[d] = true
			}
		}
		if len(domSet) < 2 || len(domSet) >= len(res.Nodes) {
			continue
		}
		doms := make([]string, 0, len(domSet))
		for d := range domSet {
			doms = append(doms, d)
			usedDom[d] = true
		}
		slices.Sort(doms)
		lbl := cl.Label
		if lbl == "" {
			lbl = cl.ID
		}
		frames = append(frames, SubsystemFrame{
			ID:      "cluster:" + cl.ID,
			Label:   lbl,
			Domains: doms,
		})
	}
	slices.SortFunc(frames, func(a, b SubsystemFrame) int { return cmp.Compare(a.ID, b.ID) })
	return filterNonOverlappingSubsystems(frames, res.Nodes, nodeByID)
}

type rectBox struct{ x1, y1, x2, y2 float64 }

func boxesOverlap(a, b rectBox) bool {
	return a.x1 < b.x2 && a.x2 > b.x1 && a.y1 < b.y2 && a.y2 > b.y1
}

// filterNonOverlappingSubsystems validates every candidate SubsystemFrame's bounding box against
// all unrelated domain cards and previously accepted frames. If a multi-layer frame encloses an
// unrelated card, it trims to the largest clean single-layer contiguous run (>=2 domains) or suppresses it.
func filterNonOverlappingSubsystems(frames []SubsystemFrame, allCore []layout.LayoutNode, nodeByID map[string]layout.LayoutNode) []SubsystemFrame {
	if len(frames) == 0 {
		return nil
	}
	const pad = 12.0
	const hdrPad = 16.0
	frameBox := func(doms []string) rectBox {
		b := rectBox{x1: 1e9, y1: 1e9, x2: -1e9, y2: -1e9}
		for _, id := range doms {
			n := nodeByID[id]
			b.x1 = min(b.x1, n.X)
			b.y1 = min(b.y1, n.Y)
			b.x2 = max(b.x2, n.X+n.W)
			b.y2 = max(b.y2, n.Y+n.H)
		}
		return rectBox{x1: b.x1 - pad, y1: b.y1 - pad - hdrPad, x2: b.x2 + pad, y2: b.y2 + pad}
	}
	isCleanSubset := func(doms []string, accepted []rectBox) (rectBox, bool) {
		if len(doms) < 2 {
			return rectBox{}, false
		}
		mem := make(map[string]bool, len(doms))
		for _, id := range doms {
			mem[id] = true
		}
		fb := frameBox(doms)
		for _, n := range allCore {
			if mem[n.ID] {
				continue
			}
			nb := rectBox{x1: n.X, y1: n.Y, x2: n.X + n.W, y2: n.Y + n.H}
			if boxesOverlap(fb, nb) {
				return rectBox{}, false
			}
		}
		for _, prev := range accepted {
			if boxesOverlap(fb, prev) {
				return rectBox{}, false
			}
		}
		return fb, true
	}

	var kept []SubsystemFrame
	var keptBoxes []rectBox
	for _, fr := range frames {
		if fb, ok := isCleanSubset(fr.Domains, keptBoxes); ok {
			kept = append(kept, fr)
			keptBoxes = append(keptBoxes, fb)
			continue
		}
		// Try largest clean single-layer subset before giving up on the frame
		byLayer := make(map[int][]string)
		for _, id := range fr.Domains {
			if n, ok := nodeByID[id]; ok {
				byLayer[n.Layer] = append(byLayer[n.Layer], id)
			}
		}
		var bestSub []string
		var bestBox rectBox
		for _, subDoms := range byLayer {
			if len(subDoms) < 2 || len(subDoms) <= len(bestSub) {
				continue
			}
			slices.Sort(subDoms)
			if fb, ok := isCleanSubset(subDoms, keptBoxes); ok {
				bestSub = subDoms
				bestBox = fb
			}
		}
		if len(bestSub) >= 2 {
			fr.Domains = bestSub
			kept = append(kept, fr)
			keptBoxes = append(keptBoxes, bestBox)
		}
	}
	return kept
}
