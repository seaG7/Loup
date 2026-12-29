// Package layout implements a deterministic pure-Go Sugiyama layered graph layout engine
// (0 internal/* dependencies) with Scale Cap, Dual Hub Separation, Tarjan SCC + Feedback-Arc
// Reversal, Transitive Reduction, and Barycenter Crossing Minimization.
package layout

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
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
	ID        string
	Label     string
	Weight    float64 // PageRank centrality or importance score
	Subsystem string  // Optional functional subsystem label (for Barycenter cohesion)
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
	Subsystem string   `json:"subsystem,omitempty"`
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
	CollapsedDomains  []string     `json:"collapsed_domains,omitempty"`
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

	// Stage 1: Scale Cap (protect Composition Roots & manifest entrypoints BEFORE collapsing tail into `other (+N)`!).
	collapsedCount := 0
	var collapsedDomains []string
	if len(nodeMap) > maxDomains {
		deg := make(map[string]int, len(nodeMap))
		rawIn := make(map[string]int, len(nodeMap))
		rawOut := make(map[string]int, len(nodeMap))
		for pair, w := range edgeMap {
			deg[pair[0]] += w
			deg[pair[1]] += w
			rawOut[pair[0]]++
			rawIn[pair[1]]++
		}
		isProtectedRoot := func(id string) bool {
			if rawIn[id] == 0 && rawOut[id] >= 3 {
				return true
			}
			low := strings.ToLower(id)
			return strings.HasPrefix(low, "cmd/") || strings.HasPrefix(low, "apps/") || low == "cmd" || low == "main"
		}
		ranked := make([]InputNode, 0, len(nodeMap))
		for _, n := range nodeMap {
			ranked = append(ranked, n)
		}
		slices.SortFunc(ranked, func(a, b InputNode) int {
			pa, pb := isProtectedRoot(a.ID), isProtectedRoot(b.ID)
			if pa != pb {
				if pa {
					return -1
				}
				return 1
			}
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
		for _, n := range ranked[maxDomains-1:] {
			collapsedDomains = append(collapsedDomains, n.ID)
		}
		slices.Sort(collapsedDomains)
		collapsedCount = len(collapsedDomains)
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

	// Stage 1b: Run Tarjan SCC on the FULL domain graph BEFORE hub separation so cycles involving
	// SharedFoundations or CompositionRoots are ALWAYS recorded and surfaced!
	allInputEdges := make([]InputEdge, 0, len(edgeMap))
	for pair, w := range edgeMap {
		allInputEdges = append(allInputEdges, InputEdge{From: pair[0], To: pair[1], Weight: w})
	}
	slices.SortFunc(allInputEdges, func(a, b InputEdge) int {
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})
	fullSCCs := TarjanSCC(allIDs, allInputEdges)
	fullSCCIdx := make(map[string]int, len(allIDs))
	inCycleNode := make(map[string]bool)
	for idx, comp := range fullSCCs {
		for _, id := range comp {
			fullSCCIdx[id] = idx + 1
			inCycleNode[id] = true
		}
	}
	fullCycleEdgeSet := make(map[[2]string]bool)
	for pair := range edgeMap {
		if fullSCCIdx[pair[0]] > 0 && fullSCCIdx[pair[0]] == fullSCCIdx[pair[1]] {
			fullCycleEdgeSet[pair] = true
		}
	}

	// Stage 2: Adaptive Component-Aware Dual Hub Separation (STRICTLY BEFORE Transitive Reduction!).
	// Computes weakly connected components so multi-stack repos (e.g. frontend + backend) cleanly
	// separate shared foundations & composition roots per stack without global-count dilution.
	totalN := len(allIDs)
	compSizeOf := computeWeakComponentSizes(allIDs, edgeMap)

	roles := make(map[string]NodeRole, totalN)
	var compRootIDs, sharedIDs, coreIDs []string
	for _, id := range allIDs {
		compN := compSizeOf[id]
		sharedThresh := max(4, int(math.Ceil(float64(compN-1)*0.45)))
		compRootThresh := max(4, int(math.Ceil(float64(compN-1)*0.45)))
		switch {
		case compN >= 5 && inDeg[id] >= sharedThresh:
			roles[id] = RoleSharedFoundation
			sharedIDs = append(sharedIDs, id)
		case compN >= 6 && inDeg[id] == 0 && outDeg[id] >= compRootThresh:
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

	// Stage 3: Tarjan SCC + Provably Acyclic Feedback-Arc Reversal on core subgraph for Sugiyama layering
	sccs := TarjanSCC(coreIDs, coreEdges)
	sccIndex := make(map[string]int, len(coreIDs))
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

	// Stage 5: Sugiyama v2 Compound-Aware Layered Layout:
	//   5a. Pivot-capped Gansner Network Simplex Layering (minimizes total weighted edge span)
	//   5b. Virtual Dummy Nodes + Subsystem-Cohesive Barycenter + Adjacent-Transpose
	//   5c. Dynamic Side Gutter sizing + Brandes–Köpf horizontal alignment (keeping dummies alive when unwrapped!)
	layers := assignTightSpanLayers(coreIDs, primaryDAG)
	subsystemOf := make(map[string]string, len(coreIDs))
	for _, id := range coreIDs {
		if sub := nodeMap[id].Subsystem; sub != "" {
			subsystemOf[id] = sub
		}
	}
	orderedLayers, withDummies, stepEdges, dummySet := orderSugiyamaWithDummies(layers, primaryDAG, subsystemOf, 6)
	wasWrapped := false
	for _, row := range orderedLayers {
		if len(row) > maxPerRow {
			wasWrapped = true
			break
		}
	}
	layers = wrapWideLayers(orderedLayers, maxPerRow)

	// Precompute dynamic side-gutter width BEFORE finalizing padX & canvasW so bus tracks never wrap/collide!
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

	layerOf := make(map[string]int, totalN)
	posFracOf := make(map[string]float64, totalN)
	for i, id := range compRootIDs {
		layerOf[id] = -1
		posFracOf[id] = (float64(i%maxPerRow) + 0.5) / float64(min(len(compRootIDs), maxPerRow))
	}
	for li, row := range layers {
		for ord, id := range row {
			layerOf[id] = li
			posFracOf[id] = (float64(ord) + 0.5) / float64(max(1, len(row)))
		}
	}
	for i, id := range sharedIDs {
		layerOf[id] = len(layers)
		posFracOf[id] = (float64(i%maxPerRow) + 0.5) / float64(min(len(sharedIDs), maxPerRow))
	}
	leftBusCount, rightBusCount := 0, 0
	for _, pair := range allEdgeKeys {
		lu, lv := layerOf[pair[0]], layerOf[pair[1]]
		if lu != lv && absInt(lu-lv) > 1 {
			if (posFracOf[pair[0]]+posFracOf[pair[1]])/2 < 0.5 {
				leftBusCount++
			} else {
				rightBusCount++
			}
		}
	}
	maxSideBus := max(leftBusCount, rightBusCount)
	padX := min(220.0, max(36.0, 18.0+float64(maxSideBus)*6.0))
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
					Subsystem: n.Subsystem,
					Layer:     layerIdx,
					Order:     i,
					X:         roundTenth(startX + float64(i)*(cardW+gapX)),
					Y:         roundTenth(curY),
					W:         roundTenth(cardW),
					H:         roundTenth(cardH),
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

	var bkX map[string]float64
	if !wasWrapped && len(dummySet) > 0 && dummiesFitCanvas(withDummies, dummySet, cardW, gapX, padX, canvasW) {
		bkX = assignBKCoordinates(withDummies, stepEdges, dummySet, cardW, gapX, padX, canvasW)
	} else {
		bkX = assignBKCoordinates(layers, primaryDAG, nil, cardW, gapX, padX, canvasW)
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
			nx := roundTenth(startX + float64(ord)*(cardW+gapX))
			if aligned, ok := bkX[id]; ok {
				nx = roundTenth(aligned)
			}
			ln := LayoutNode{
				ID:        id,
				Label:     n.Label,
				Role:      RoleNormal,
				Subsystem: n.Subsystem,
				Layer:     layerIdx,
				Order:     ord,
				X:         nx,
				Y:         roundTenth(curY),
				W:         roundTenth(cardW),
				H:         roundTenth(cardH),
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
	for _, pair := range allEdgeKeys {
		u, v := pair[0], pair[1]
		w := edgeMap[pair]
		isCore := coreSet[u] && coreSet[v]
		isRev := reversedSet[pair]
		isCyc := cycleEdgeSet[pair] || fullCycleEdgeSet[pair]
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
		}
		allOut = append(allOut, le)
	}

	// Stage 6: True Orthogonal Polyline Routing + Left-Edge Channel Assignment (coordinated bus arms + dedicated U-ports!)
	allOut = routeEdgesOrthogonal(allOut, posMap, canvasW, padX)
	for _, le := range allOut {
		if coreSet[le.From] && coreSet[le.To] && !le.Transitive {
			primaryOut = append(primaryOut, le)
		}
	}

	return Result{
		Nodes:             coreLayoutNodes,
		CompositionRoots:  compRoots,
		SharedFoundations: sharedFoundations,
		Edges:             primaryOut,
		AllEdges:          allOut,
		Cycles:            fullSCCs,
		Width:             math.Round(canvasW),
		Height:            canvasH,
		CollapsedCount:    collapsedCount,
		CollapsedDomains:  collapsedDomains,
	}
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

func spreadPortX(n LayoutNode, idx, total int) float64 {
	if total <= 1 {
		return math.Round(n.X + n.W/2)
	}
	const margin = 18.0
	span := max(0.0, n.W-2*margin)
	return math.Round(n.X + margin + span*float64(idx)/float64(total-1))
}

func computeWeakComponentSizes(allIDs []string, edgeMap map[[2]string]int) map[string]int {
	adj := make(map[string][]string, len(allIDs))
	for pair := range edgeMap {
		adj[pair[0]] = append(adj[pair[0]], pair[1])
		adj[pair[1]] = append(adj[pair[1]], pair[0])
	}
	compSize := make(map[string]int, len(allIDs))
	visited := make(map[string]bool, len(allIDs))
	for _, start := range allIDs {
		if visited[start] {
			continue
		}
		visited[start] = true
		comp := []string{start}
		for head := 0; head < len(comp); head++ {
			u := comp[head]
			for _, v := range adj[u] {
				if !visited[v] {
					visited[v] = true
					comp = append(comp, v)
				}
			}
		}
		sz := len(comp)
		for _, id := range comp {
			compSize[id] = sz
		}
	}
	return compSize
}

func dummiesFitCanvas(layers [][]string, dummySet map[string]bool, cardW, gapX, padX, canvasW float64) bool {
	avail := canvasW - 2*padX
	dummyStep := max(12.0, gapX*0.35)
	for _, row := range layers {
		if len(row) == 0 {
			continue
		}
		w := 0.0
		if !dummySet[row[len(row)-1]] {
			w = cardW
		}
		for i := 1; i < len(row); i++ {
			prevD := dummySet[row[i-1]]
			curD := dummySet[row[i]]
			switch {
			case prevD:
				w += dummyStep
			case curD:
				w += cardW + dummyStep
			default:
				w += cardW + gapX
			}
		}
		if w > avail+1.0 {
			return false
		}
	}
	return true
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
