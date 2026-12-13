// Package layout implements a deterministic pure-Go Sugiyama layered graph layout engine
// (0 internal/* dependencies) with Scale Cap, Dual Hub Separation, Tarjan SCC + Feedback-Arc
// Reversal, Transitive Reduction, and Barycenter Crossing Minimization.
package layout

import (
	"cmp"
	"fmt"
	"math"
	"slices"
)

// NodeRole classifies a domain's structural position in the layered architecture.
type NodeRole string

const (
	RoleNormal           NodeRole = "normal"
	RoleCompositionRoot  NodeRole = "composition_root"
	RoleSharedFoundation NodeRole = "shared_foundation"
)

// InputNode is a single vertex submitted to the Sugiyama layout engine.
type InputNode struct {
	ID     string
	Label  string
	Weight float64 // PageRank centrality or importance score
}

// InputEdge is a directed weighted dependency between two InputNodes.
type InputEdge struct {
	From   string
	To     string
	Weight int
}

// Options tunes scale cap, hub thresholds, row wrapping, and card geometry.
type Options struct {
	MaxDomains int     // Default 40 (collapses tail into `other (+N)`)
	MaxPerRow  int     // Default 5 cards per visual row
	CardW      float64 // Default 196 px
	CardH      float64 // Default 76 px
	GapX       float64 // Default 44 px
	GapY       float64 // Default 68 px
}

// LayoutNode holds deterministic coordinates and role metadata for a laid-out vertex.
type LayoutNode struct {
	ID        string   `json:"id"`
	Label     string   `json:"label"`
	Role      NodeRole `json:"role"`
	Layer     int      `json:"layer"`
	Order     int      `json:"order"`
	X         float64  `json:"x"`
	Y         float64  `json:"y"`
	W         float64  `json:"w"`
	H         float64  `json:"h"`
	InDegree  int      `json:"in_degree"`
	OutDegree int      `json:"out_degree"`
	InCycle   bool     `json:"in_cycle,omitzero"`
}

// LayoutEdge holds routing metadata and classification flags for a directed edge.
type LayoutEdge struct {
	From       string       `json:"from"`
	To         string       `json:"to"`
	Weight     int          `json:"weight"`
	IsCycle    bool         `json:"is_cycle,omitzero"`
	Reversed   bool         `json:"reversed,omitzero"`
	Transitive bool         `json:"transitive,omitzero"`
	Points     [][2]float64 `json:"points,omitempty"`
}

// Result is the complete, deterministic Sugiyama layout output.
type Result struct {
	Nodes             []LayoutNode `json:"nodes"`
	CompositionRoots  []LayoutNode `json:"composition_roots,omitempty"`
	SharedFoundations []LayoutNode `json:"shared_foundations,omitempty"`
	Edges             []LayoutEdge `json:"edges"`     // Primary non-transitive edges among active core nodes
	AllEdges          []LayoutEdge `json:"all_edges"` // Includes transitive & hub-connected edges for UI toggle/isolate
	Cycles            [][]string   `json:"cycles,omitempty"`
	Width             float64      `json:"width"`
	Height            float64      `json:"height"`
	CollapsedCount    int          `json:"collapsed_count,omitzero"`
}

// Compute executes the strict 5-stage deterministic layout pipeline:
// 1. Scale Cap -> 2. Dual Hub Separation (BEFORE TR!) -> 3. Tarjan SCC + Feedback-Arc Reversal
// -> 4. Transitive Reduction -> 5. Sugiyama Layered Layout (Longest-Path + 6-pass Barycenter BEFORE Wrap + Ports).
func Compute(inNodes []InputNode, inEdges []InputEdge, opts Options) Result {
	maxDomains := opts.MaxDomains
	if maxDomains <= 0 {
		maxDomains = 40
	} else if maxDomains == 1 {
		maxDomains = 2
	}
	maxPerRow := opts.MaxPerRow
	if maxPerRow < 1 {
		maxPerRow = 5
	}
	cardW := opts.CardW
	if cardW <= 0 {
		cardW = 196
	}
	cardH := opts.CardH
	if cardH <= 0 {
		cardH = 76
	}
	gapX := opts.GapX
	if gapX <= 0 {
		gapX = 44
	}
	gapY := opts.GapY
	if gapY <= 0 {
		gapY = 68
	}

	if len(inNodes) == 0 {
		return Result{}
	}

	// Deduplicate & normalize nodes and edges deterministically.
	nodeMap := make(map[string]InputNode, len(inNodes))
	for _, n := range inNodes {
		if n.ID == "" {
			continue
		}
		if n.Label == "" {
			n.Label = n.ID
		}
		nodeMap[n.ID] = n
	}
	edgeMap := make(map[[2]string]int, len(inEdges))
	for _, e := range inEdges {
		if e.From == "" || e.To == "" || e.From == e.To {
			continue
		}
		if _, ok := nodeMap[e.From]; !ok {
			continue
		}
		if _, ok := nodeMap[e.To]; !ok {
			continue
		}
		w := max(1, e.Weight)
		edgeMap[[2]string{e.From, e.To}] += w
	}

	// Stage 1: Scale Cap (collapse tail > maxDomains into unique synthetic `other (+N)` node).
	collapsedCount := 0
	if len(nodeMap) > maxDomains {
		deg := make(map[string]int, len(nodeMap))
		for pair, w := range edgeMap {
			deg[pair[0]] += w
			deg[pair[1]] += w
		}
		ranked := make([]InputNode, 0, len(nodeMap))
		for _, n := range nodeMap {
			ranked = append(ranked, n)
		}
		slices.SortFunc(ranked, func(a, b InputNode) int {
			if c := cmp.Compare(b.Weight, a.Weight); c != 0 {
				return c
			}
			if c := cmp.Compare(deg[b.ID], deg[a.ID]); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})
		keep := make(map[string]bool, maxDomains)
		for _, n := range ranked[:maxDomains-1] {
			keep[n.ID] = true
		}
		collapsedCount = len(ranked) - (maxDomains - 1)
		otherLabel := fmt.Sprintf("other (+%d)", collapsedCount)
		otherID := otherLabel
		for keep[otherID] {
			otherID = "__loup_" + otherID
		}

		newNodes := make(map[string]InputNode, maxDomains)
		for id := range keep {
			newNodes[id] = nodeMap[id]
		}
		newNodes[otherID] = InputNode{ID: otherID, Label: otherLabel}

		newEdges := make(map[[2]string]int)
		for pair, w := range edgeMap {
			u, v := pair[0], pair[1]
			if !keep[u] {
				u = otherID
			}
			if !keep[v] {
				v = otherID
			}
			if u != v {
				newEdges[[2]string{u, v}] += w
			}
		}
		nodeMap = newNodes
		edgeMap = newEdges
	}

	allIDs := make([]string, 0, len(nodeMap))
	for id := range nodeMap {
		allIDs = append(allIDs, id)
	}
	slices.Sort(allIDs)

	inDeg := make(map[string]int, len(allIDs))
	outDeg := make(map[string]int, len(allIDs))
	for pair := range edgeMap {
		outDeg[pair[0]]++
		inDeg[pair[1]]++
	}

	// Stage 2: Dual Hub Separation (STRICTLY BEFORE Transitive Reduction!).
	totalN := len(allIDs)
	compRootThresh := max(4, int(math.Ceil(float64(totalN-1)*0.55)))
	sharedThresh := max(3, int(math.Ceil(float64(totalN-1)*0.55)))

	roles := make(map[string]NodeRole, totalN)
	var compRootIDs, sharedIDs, coreIDs []string
	for _, id := range allIDs {
		switch {
		case totalN >= 5 && inDeg[id] >= sharedThresh:
			roles[id] = RoleSharedFoundation
			sharedIDs = append(sharedIDs, id)
		case totalN >= 6 && inDeg[id] == 0 && outDeg[id] >= compRootThresh:
			roles[id] = RoleCompositionRoot
			compRootIDs = append(compRootIDs, id)
		default:
			roles[id] = RoleNormal
			coreIDs = append(coreIDs, id)
		}
	}
	if len(coreIDs) == 0 {
		coreIDs = append(coreIDs, allIDs...)
		compRootIDs, sharedIDs = nil, nil
		for _, id := range allIDs {
			roles[id] = RoleNormal
		}
	}

	coreSet := make(map[string]bool, len(coreIDs))
	for _, id := range coreIDs {
		coreSet[id] = true
	}

	coreEdges := make([]InputEdge, 0, len(edgeMap))
	for pair, w := range edgeMap {
		if coreSet[pair[0]] && coreSet[pair[1]] {
			coreEdges = append(coreEdges, InputEdge{From: pair[0], To: pair[1], Weight: w})
		}
	}
	slices.SortFunc(coreEdges, func(a, b InputEdge) int {
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})

	// Stage 3: Tarjan SCC + Provably Acyclic Feedback-Arc Reversal
	sccs := TarjanSCC(coreIDs, coreEdges)
	sccIndex := make(map[string]int, len(coreIDs))
	inCycleNode := make(map[string]bool)
	for idx, comp := range sccs {
		for _, id := range comp {
			sccIndex[id] = idx + 1
			inCycleNode[id] = true
		}
	}
	dagEdges, reversedSet, cycleEdgeSet := breakCyclesDeterministic(coreIDs, coreEdges, sccIndex)

	// Stage 4: Transitive Reduction on the acyclic core DAG!
	transitiveSet := computeTransitiveEdges(coreIDs, dagEdges)

	primaryDAG := make([]InputEdge, 0, len(dagEdges))
	for _, e := range dagEdges {
		if !transitiveSet[[2]string{e.From, e.To}] {
			primaryDAG = append(primaryDAG, e)
		}
	}

	// Stage 5: Sugiyama Layered Layout (Barycenter BEFORE Wrap so wide layers minimize crossings cleanly!)
	layers := assignLongestPathLayers(coreIDs, primaryDAG)
	orderBarycenter(layers, primaryDAG, 6)
	layers = wrapWideLayers(layers, maxPerRow)

	const padX = 36.0
	const padY = 32.0
	const dockGapY = 52.0

	maxCols := 1
	for _, row := range layers {
		if len(row) > maxCols {
			maxCols = len(row)
		}
	}
	if len(compRootIDs) > maxCols {
		maxCols = min(len(compRootIDs), maxPerRow)
	}
	if len(sharedIDs) > maxCols {
		maxCols = min(len(sharedIDs), maxPerRow)
	}
	canvasW := padX*2 + float64(maxCols)*cardW + float64(max(0, maxCols-1))*gapX
	curY := padY

	posMap := make(map[string]LayoutNode, totalN)
	placeBand := func(ids []string, role NodeRole, layerIdx int) []LayoutNode {
		if len(ids) == 0 {
			return nil
		}
		var out []LayoutNode
		for start := 0; start < len(ids); start += maxPerRow {
			end := min(len(ids), start+maxPerRow)
			chunk := ids[start:end]
			rowW := float64(len(chunk))*cardW + float64(max(0, len(chunk)-1))*gapX
			startX := (canvasW - rowW) / 2
			for i, id := range chunk {
				n := nodeMap[id]
				ln := LayoutNode{
					ID:        id,
					Label:     n.Label,
					Role:      role,
					Layer:     layerIdx,
					Order:     i,
					X:         math.Round(startX + float64(i)*(cardW+gapX)),
					Y:         math.Round(curY),
					W:         cardW,
					H:         cardH,
					InDegree:  inDeg[id],
					OutDegree: outDeg[id],
					InCycle:   inCycleNode[id],
				}
				out = append(out, ln)
				posMap[id] = ln
			}
			curY += cardH + gapY*0.75
		}
		return out
	}

	compRoots := placeBand(compRootIDs, RoleCompositionRoot, -1)
	if len(compRoots) > 0 {
		curY += dockGapY - gapY*0.75
	}

	coreLayoutNodes := make([]LayoutNode, 0, len(coreIDs))
	for layerIdx, row := range layers {
		if len(row) == 0 {
			continue
		}
		rowW := float64(len(row))*cardW + float64(max(0, len(row)-1))*gapX
		startX := (canvasW - rowW) / 2
		for ord, id := range row {
			n := nodeMap[id]
			ln := LayoutNode{
				ID:        id,
				Label:     n.Label,
				Role:      RoleNormal,
				Layer:     layerIdx,
				Order:     ord,
				X:         math.Round(startX + float64(ord)*(cardW+gapX)),
				Y:         math.Round(curY),
				W:         cardW,
				H:         cardH,
				InDegree:  inDeg[id],
				OutDegree: outDeg[id],
				InCycle:   inCycleNode[id],
			}
			coreLayoutNodes = append(coreLayoutNodes, ln)
			posMap[id] = ln
		}
		curY += cardH + gapY
	}

	if len(sharedIDs) > 0 {
		curY += dockGapY - gapY
	}
	sharedFoundations := placeBand(sharedIDs, RoleSharedFoundation, len(layers))
	canvasH := math.Round(curY + padY)

	var primaryOut, allOut []LayoutEdge
	allEdgeKeys := make([][2]string, 0, len(edgeMap))
	for pair := range edgeMap {
		allEdgeKeys = append(allEdgeKeys, pair)
	}
	slices.SortFunc(allEdgeKeys, func(a, b [2]string) int {
		if c := cmp.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return cmp.Compare(a[1], b[1])
	})

	for _, pair := range allEdgeKeys {
		u, v := pair[0], pair[1]
		w := edgeMap[pair]
		isCore := coreSet[u] && coreSet[v]
		isRev := reversedSet[pair]
		isCyc := cycleEdgeSet[pair]
		dagPair := pair
		if isRev {
			dagPair = [2]string{v, u}
		}
		// Never mark a cycle edge transitive (preserves visual cycle clarity in primary view!)
		isTrans := isCore && !isCyc && transitiveSet[dagPair]

		le := LayoutEdge{
			From:       u,
			To:         v,
			Weight:     w,
			IsCycle:    isCyc,
			Reversed:   isRev,
			Transitive: isTrans,
			Points:     computeEdgePorts(posMap[u], posMap[v]),
		}
		allOut = append(allOut, le)
		if isCore && !isTrans {
			primaryOut = append(primaryOut, le)
		}
	}

	return Result{
		Nodes:             coreLayoutNodes,
		CompositionRoots:  compRoots,
		SharedFoundations: sharedFoundations,
		Edges:             primaryOut,
		AllEdges:          allOut,
		Cycles:            sccs,
		Width:             math.Round(canvasW),
		Height:            canvasH,
		CollapsedCount:    collapsedCount,
	}
}

func assignLongestPathLayers(nodes []string, dagEdges []InputEdge) [][]string {
	inDeg := make(map[string]int, len(nodes))
	adj := make(map[string][]string, len(nodes))
	for _, e := range dagEdges {
		adj[e.From] = append(adj[e.From], e.To)
		inDeg[e.To]++
	}
	sorted := slices.Clone(nodes)
	slices.Sort(sorted)

	rank := make(map[string]int, len(nodes))
	var q []string
	for _, n := range sorted {
		if inDeg[n] == 0 {
			q = append(q, n)
		}
	}
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		for _, v := range adj[u] {
			if rank[u]+1 > rank[v] {
				rank[v] = rank[u] + 1
			}
			inDeg[v]--
			if inDeg[v] == 0 {
				q = append(q, v)
			}
		}
	}
	maxRank := 0
	for _, n := range sorted {
		if rank[n] > maxRank {
			maxRank = rank[n]
		}
	}
	layers := make([][]string, maxRank+1)
	for _, n := range sorted {
		layers[rank[n]] = append(layers[rank[n]], n)
	}
	return layers
}

func wrapWideLayers(layers [][]string, maxPerRow int) [][]string {
	if maxPerRow <= 0 {
		return layers
	}
	var out [][]string
	for _, row := range layers {
		if len(row) == 0 {
			continue
		}
		for start := 0; start < len(row); start += maxPerRow {
			end := min(len(row), start+maxPerRow)
			out = append(out, slices.Clone(row[start:end]))
		}
	}
	return out
}

func orderBarycenter(layers [][]string, edges []InputEdge, passes int) {
	if len(layers) <= 1 {
		return
	}
	parents := make(map[string][]string)
	children := make(map[string][]string)
	for _, e := range edges {
		children[e.From] = append(children[e.From], e.To)
		parents[e.To] = append(parents[e.To], e.From)
	}

	sortRow := func(rowIdx int, nbrs map[string][]string, refPos map[string]int) {
		row := layers[rowIdx]
		bary := make(map[string]float64, len(row))
		for i, id := range row {
			sum, cnt := 0.0, 0
			for _, nb := range nbrs[id] {
				if p, ok := refPos[nb]; ok {
					sum += float64(p)
					cnt++
				}
			}
			if cnt > 0 {
				bary[id] = sum / float64(cnt)
			} else {
				bary[id] = float64(i)
			}
		}
		slices.SortFunc(row, func(a, b string) int {
			if c := cmp.Compare(bary[a], bary[b]); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
	}

	buildPos := func(row []string) map[string]int {
		m := make(map[string]int, len(row))
		for i, id := range row {
			m[id] = i
		}
		return m
	}

	for range passes {
		for r := 1; r < len(layers); r++ {
			sortRow(r, parents, buildPos(layers[r-1]))
		}
		for r := len(layers) - 2; r >= 0; r-- {
			sortRow(r, children, buildPos(layers[r+1]))
		}
	}
}

func computeEdgePorts(from, to LayoutNode) [][2]float64 {
	fx := math.Round(from.X + from.W/2)
	tx := math.Round(to.X + to.W/2)
	if from.Y == to.Y {
		// Same-row edge: arc cleanly below both cards instead of cutting through card text!
		fy := math.Round(from.Y + from.H)
		arcY := math.Round(fy + 26)
		return [][2]float64{{fx, fy}, {fx, arcY}, {tx, arcY}, {tx, fy}}
	}
	if from.Y < to.Y {
		fy := math.Round(from.Y + from.H)
		ty := math.Round(to.Y)
		midY := math.Round((fy + ty) / 2)
		return [][2]float64{{fx, fy}, {fx, midY}, {tx, midY}, {tx, ty}}
	}
	// Back-edge (cycle / upward): route cleanly from top to bottom with slight horizontal offset
	fy := math.Round(from.Y)
	ty := math.Round(to.Y + to.H)
	midY := math.Round((fy + ty) / 2)
	return [][2]float64{{fx, fy}, {fx + 14, midY}, {tx + 14, midY}, {tx, ty}}
}
