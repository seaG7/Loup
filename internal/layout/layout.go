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
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	Role        NodeRole `json:"role"`
	Subsystem   string   `json:"subsystem,omitempty"`
	Layer       int      `json:"layer"`        // Logical topological rank (-1 roots, 0..K-1 core, K shared foundations)
	LogicalRank int      `json:"logical_rank"` // Explicit alias for topological rank (mirrors Layer)
	VisualRow   int      `json:"visual_row"`   // Physical wrapped visual row (0..totalRows-1)
	Order       int      `json:"order"`
	X           float64  `json:"x"`
	Y           float64  `json:"y"`
	W           float64  `json:"w"`
	H           float64  `json:"h"`
	InDegree    int      `json:"in_degree"`
	OutDegree   int      `json:"out_degree"`
	InCycle     bool     `json:"in_cycle,omitzero"`
	IsRollup    bool     `json:"is_rollup,omitzero"`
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
	CollapsedCount    int                 `json:"collapsed_count,omitzero"`
	CollapsedDomains  []string            `json:"collapsed_domains,omitempty"`
	CollapsedByNode   map[string][]string `json:"collapsed_by_node,omitempty"`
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

	// Stage 1: Scale Cap (protect Composition Roots & manifest entrypoints BEFORE collapsing tail into
	// per-prefix `<prefix>/other (+N)` rollups so monorepo apps never merge into one fake mega-node!).
	collapsedCount := 0
	var collapsedDomains []string
	var collapsedByNode map[string][]string
	rollupSet := make(map[string]bool)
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
		isProtectedCandidate := func(id string) bool {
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
		// Cap protected roots at maxDomains/3 so 40+ apps/* never crowd out core packages/* into rollups!
		maxProtected := max(1, maxDomains/3)
		var rootCands []InputNode
		for _, n := range ranked {
			if isProtectedCandidate(n.ID) {
				rootCands = append(rootCands, n)
			}
		}
		slices.SortFunc(rootCands, func(a, b InputNode) int {
			if c := cmp.Compare(b.Weight, a.Weight); c != 0 {
				return c
			}
			if c := cmp.Compare(deg[b.ID], deg[a.ID]); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})
		protectedSet := make(map[string]bool, min(len(rootCands), maxProtected))
		for _, n := range rootCands[:min(len(rootCands), maxProtected)] {
			protectedSet[n.ID] = true
		}
		slices.SortFunc(ranked, func(a, b InputNode) int {
			pa, pb := protectedSet[a.ID], protectedSet[b.ID]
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

		// Discover up to 4 per-prefix rollup groups from the tail (`apps/api/other (+N)`), folding
		// singletons into a shared `other (+M)` bucket while guaranteeing len(newNodes) <= maxDomains!
		maxRollups := min(4, max(1, maxDomains/3))
		baseTail := ranked[maxDomains-1:]
		preCounts := make(map[string]int)
		for _, n := range baseTail {
			if p := rollupPrefixOf(n.ID); p != "" {
				preCounts[p]++
			}
		}
		var candPrefixes []string
		for p, cnt := range preCounts {
			if cnt >= 2 {
				candPrefixes = append(candPrefixes, p)
			}
		}
		slices.SortFunc(candPrefixes, func(a, b string) int {
			if c := cmp.Compare(preCounts[b], preCounts[a]); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
		if len(candPrefixes) > maxRollups {
			candPrefixes = candPrefixes[:maxRollups]
		}
		chosenPrefixSet := make(map[string]bool, len(candPrefixes))
		for _, p := range candPrefixes {
			chosenPrefixSet[p] = true
		}
		hasRemainder := false
		for _, n := range baseTail {
			if !chosenPrefixSet[rollupPrefixOf(n.ID)] {
				hasRemainder = true
				break
			}
		}
		if hasRemainder && len(candPrefixes) >= maxRollups {
			// Reserve 1 slot for global `other (+M)` when remainders exist.
			drop := candPrefixes[len(candPrefixes)-1]
			candPrefixes = candPrefixes[:len(candPrefixes)-1]
			delete(chosenPrefixSet, drop)
		}
		rollupSlots := len(candPrefixes)
		if hasRemainder || rollupSlots == 0 {
			rollupSlots++
		}
		keepCount := max(1, maxDomains-rollupSlots)
		keep := make(map[string]bool, keepCount)
		for _, n := range ranked[:keepCount] {
			keep[n.ID] = true
		}
		tailNodes := ranked[keepCount:]

		byPrefix := make(map[string][]string, len(candPrefixes))
		var remainder []string
		for _, n := range tailNodes {
			p := rollupPrefixOf(n.ID)
			if chosenPrefixSet[p] {
				byPrefix[p] = append(byPrefix[p], n.ID)
			} else {
				remainder = append(remainder, n.ID)
			}
		}
		// If demoting extra tail nodes introduced a remainder when none existed before, merge the
		// smallest prefix into `remainder` so total nodes stay strictly <= maxDomains!
		if len(remainder) > 0 && !hasRemainder && len(candPrefixes) > 0 && keepCount+len(candPrefixes)+1 > maxDomains {
			drop := candPrefixes[len(candPrefixes)-1]
			candPrefixes = candPrefixes[:len(candPrefixes)-1]
			remainder = append(remainder, byPrefix[drop]...)
			delete(byPrefix, drop)
		}

		newNodes := make(map[string]InputNode, maxDomains)
		for id := range keep {
			newNodes[id] = nodeMap[id]
		}
		collapsedByNode = make(map[string][]string, len(candPrefixes)+1)
		memberToRollup := make(map[string]string, len(tailNodes))
		registerRollup := func(prefix string, members []string) {
			if len(members) == 0 {
				return
			}
			slices.Sort(members)
			label := fmt.Sprintf("other (+%d)", len(members))
			if prefix != "" {
				label = fmt.Sprintf("%s/other (+%d)", prefix, len(members))
			}
			rid := label
			for keep[rid] || rollupSet[rid] {
				rid = "__loup_" + rid
			}
			rollupSet[rid] = true
			newNodes[rid] = InputNode{ID: rid, Label: label}
			collapsedByNode[rid] = members
			for _, m := range members {
				memberToRollup[m] = rid
				collapsedDomains = append(collapsedDomains, m)
			}
		}
		for _, p := range candPrefixes {
			registerRollup(p, byPrefix[p])
		}
		if len(remainder) > 0 {
			registerRollup("", remainder)
		}
		slices.Sort(collapsedDomains)
		collapsedCount = len(collapsedDomains)

		newEdges := make(map[[2]string]int)
		for pair, w := range edgeMap {
			u, v := pair[0], pair[1]
			if !keep[u] {
				u = memberToRollup[u]
			}
			if !keep[v] {
				v = memberToRollup[v]
			}
			if u != "" && v != "" && u != v {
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

	// Stage 1b: Run Tarjan SCC strictly on REAL (non-rollup) domains BEFORE hub separation so cycles
	// involving SharedFoundations or CompositionRoots are ALWAYS recorded while synthetic `other (+N)`
	// rollups NEVER fabricate false cross-app cycles!
	realIDs := make([]string, 0, len(allIDs))
	for _, id := range allIDs {
		if !rollupSet[id] {
			realIDs = append(realIDs, id)
		}
	}
	realInputEdges := make([]InputEdge, 0, len(edgeMap))
	for pair, w := range edgeMap {
		if rollupSet[pair[0]] || rollupSet[pair[1]] {
			continue
		}
		realInputEdges = append(realInputEdges, InputEdge{From: pair[0], To: pair[1], Weight: w})
	}
	slices.SortFunc(realInputEdges, func(a, b InputEdge) int {
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})
	fullSCCs := TarjanSCC(realIDs, realInputEdges)
	fullSCCIdx := make(map[string]int, len(realIDs))
	inCycleNode := make(map[string]bool)
	for idx, comp := range fullSCCs {
		for _, id := range comp {
			fullSCCIdx[id] = idx + 1
			inCycleNode[id] = true
		}
	}
	fullCycleEdgeSet := make(map[[2]string]bool)
	for pair := range edgeMap {
		if rollupSet[pair[0]] || rollupSet[pair[1]] {
			continue
		}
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
		case !rollupSet[id] && compN >= 5 && inDeg[id] >= sharedThresh:
			roles[id] = RoleSharedFoundation
			sharedIDs = append(sharedIDs, id)
		case !rollupSet[id] && compN >= 6 && inDeg[id] == 0 && outDeg[id] >= compRootThresh:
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

	// Stage 3: Tarjan SCC + Provably Acyclic Feedback-Arc Reversal on core subgraph for Sugiyama layering.
	// Note: rollup-induced back-edges are reversed internally for acyclic layering ONLY; they NEVER
	// set `inCycleNode` or `IsCycle` (which strictly reflect real non-rollup cycles from Stage 1b!).
	sccs := TarjanSCC(coreIDs, coreEdges)
	sccIndex := make(map[string]int, len(coreIDs))
	for idx, comp := range sccs {
		for _, id := range comp {
			sccIndex[id] = idx + 1
		}
	}
	dagEdges, reversedSet, _ := breakCyclesDeterministic(coreIDs, coreEdges, sccIndex)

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
	// Separate LogicalRank (true topological rank 0..len(orderedLayers)-1) from VisualRow (wrapped physical row)!
	type wrappedRow struct {
		logicalRank int
		ids         []string
	}
	wrappedCore := make([]wrappedRow, 0, len(orderedLayers))
	logicalRankOf := make(map[string]int, len(coreIDs))
	for lr, row := range orderedLayers {
		if len(row) == 0 {
			continue
		}
		for _, id := range row {
			logicalRankOf[id] = lr
		}
		for start := 0; start < len(row); start += maxPerRow {
			end := min(len(row), start+maxPerRow)
			wrappedCore = append(wrappedCore, wrappedRow{logicalRank: lr, ids: slices.Clone(row[start:end])})
		}
	}
	numLogicalRanks := len(orderedLayers)
	layers = make([][]string, len(wrappedCore))
	for i, wr := range wrappedCore {
		layers[i] = wr.ids
	}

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

	// Assign contiguous physical VisualRow indices across CompositionRoots -> WrappedCore -> SharedFoundations.
	visualRowOf := make(map[string]int, totalN)
	posFracOf := make(map[string]float64, totalN)
	nextRow := 0
	var compRootRows [][]string
	for start := 0; start < len(compRootIDs); start += maxPerRow {
		chunk := compRootIDs[start:min(len(compRootIDs), start+maxPerRow)]
		compRootRows = append(compRootRows, chunk)
		for i, id := range chunk {
			visualRowOf[id] = nextRow
			posFracOf[id] = (float64(i) + 0.5) / float64(max(1, len(chunk)))
		}
		nextRow++
	}
	coreRowStart := nextRow
	for _, wr := range wrappedCore {
		for ord, id := range wr.ids {
			visualRowOf[id] = nextRow
			posFracOf[id] = (float64(ord) + 0.5) / float64(max(1, len(wr.ids)))
		}
		nextRow++
	}
	sharedRowStart := nextRow
	var sharedRows [][]string
	for start := 0; start < len(sharedIDs); start += maxPerRow {
		chunk := sharedIDs[start:min(len(sharedIDs), start+maxPerRow)]
		sharedRows = append(sharedRows, chunk)
		for i, id := range chunk {
			visualRowOf[id] = nextRow
			posFracOf[id] = (float64(i) + 0.5) / float64(max(1, len(chunk)))
		}
		nextRow++
	}
	totalVisualRows := nextRow

	leftBusCount, rightBusCount := 0, 0
	for _, pair := range allEdgeKeys {
		ru, rv := visualRowOf[pair[0]], visualRowOf[pair[1]]
		if ru != rv && absInt(ru-rv) > 1 {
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

	// Phase 1: Assign X coordinates and VisualRow/LogicalRank (Y coordinates finalized AFTER Left-Edge channel sizing!).
	posMap := make(map[string]LayoutNode, totalN)
	compRoots := make([]LayoutNode, 0, len(compRootIDs))
	for ri, chunk := range compRootRows {
		rowW := float64(len(chunk))*cardW + float64(max(0, len(chunk)-1))*gapX
		startX := (canvasW - rowW) / 2
		for i, id := range chunk {
			n := nodeMap[id]
			ln := LayoutNode{
				ID:          id,
				Label:       n.Label,
				Role:        RoleCompositionRoot,
				Subsystem:   n.Subsystem,
				Layer:       -1,
				LogicalRank: -1,
				VisualRow:   ri,
				Order:       i,
				X:           roundTenth(startX + float64(i)*(cardW+gapX)),
				W:           roundTenth(cardW),
				H:           roundTenth(cardH),
				InDegree:    inDeg[id],
				OutDegree:   outDeg[id],
				InCycle:     inCycleNode[id],
				IsRollup:    rollupSet[id],
			}
			compRoots = append(compRoots, ln)
			posMap[id] = ln
		}
	}

	var bkX map[string]float64
	if !wasWrapped && len(dummySet) > 0 && dummiesFitCanvas(withDummies, dummySet, cardW, gapX, padX, canvasW) {
		bkX = assignBKCoordinates(withDummies, stepEdges, dummySet, cardW, gapX, padX, canvasW)
	} else {
		bkX = assignBKCoordinates(layers, primaryDAG, nil, cardW, gapX, padX, canvasW)
	}
	coreLayoutNodes := make([]LayoutNode, 0, len(coreIDs))
	for wi, wr := range wrappedCore {
		row := wr.ids
		if len(row) == 0 {
			continue
		}
		rowW := float64(len(row))*cardW + float64(max(0, len(row)-1))*gapX
		startX := (canvasW - rowW) / 2
		vRow := coreRowStart + wi
		for ord, id := range row {
			n := nodeMap[id]
			nx := roundTenth(startX + float64(ord)*(cardW+gapX))
			if aligned, ok := bkX[id]; ok {
				nx = roundTenth(aligned)
			}
			ln := LayoutNode{
				ID:          id,
				Label:       n.Label,
				Role:        RoleNormal,
				Subsystem:   n.Subsystem,
				Layer:       wr.logicalRank,
				LogicalRank: wr.logicalRank,
				VisualRow:   vRow,
				Order:       ord,
				X:           nx,
				W:           roundTenth(cardW),
				H:           roundTenth(cardH),
				InDegree:    inDeg[id],
				OutDegree:   outDeg[id],
				InCycle:     inCycleNode[id],
				IsRollup:    rollupSet[id],
			}
			coreLayoutNodes = append(coreLayoutNodes, ln)
			posMap[id] = ln
		}
	}

	sharedFoundations := make([]LayoutNode, 0, len(sharedIDs))
	for ri, chunk := range sharedRows {
		rowW := float64(len(chunk))*cardW + float64(max(0, len(chunk)-1))*gapX
		startX := (canvasW - rowW) / 2
		vRow := sharedRowStart + ri
		for i, id := range chunk {
			n := nodeMap[id]
			ln := LayoutNode{
				ID:          id,
				Label:       n.Label,
				Role:        RoleSharedFoundation,
				Subsystem:   n.Subsystem,
				Layer:       numLogicalRanks,
				LogicalRank: numLogicalRanks,
				VisualRow:   vRow,
				Order:       i,
				X:           roundTenth(startX + float64(i)*(cardW+gapX)),
				W:           roundTenth(cardW),
				H:           roundTenth(cardH),
				InDegree:    inDeg[id],
				OutDegree:   outDeg[id],
				InCycle:     inCycleNode[id],
				IsRollup:    rollupSet[id],
			}
			sharedFoundations = append(sharedFoundations, ln)
			posMap[id] = ln
		}
	}

	var primaryOut, allOut []LayoutEdge
	for _, pair := range allEdgeKeys {
		u, v := pair[0], pair[1]
		w := edgeMap[pair]
		isCore := coreSet[u] && coreSet[v]
		isRev := reversedSet[pair]
		isCyc := fullCycleEdgeSet[pair]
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

	// Stage 6: Two-Phase Orthogonal Channel Sizing + Left-Edge Assignment BEFORE finalizing Y coordinates!
	// Every inter-row corridor grows dynamically to max(baseGapY, 20 + tracks*8) keyed strictly by gapIdx!
	baseGapY := make([]float64, totalVisualRows)
	for r := range totalVisualRows {
		switch {
		case r < coreRowStart-1:
			baseGapY[r] = gapY * 0.75
		case coreRowStart > 0 && r == coreRowStart-1:
			baseGapY[r] = max(dockGapY, gapY*0.75)
		case r >= sharedRowStart:
			baseGapY[r] = gapY * 0.75
		case len(sharedRows) > 0 && r == sharedRowStart-1:
			baseGapY[r] = max(dockGapY, gapY)
		default:
			baseGapY[r] = gapY
		}
	}
	plan := planOrthogonalChannels(allOut, posMap, canvasW, padX)

	rowY := make([]float64, totalVisualRows)
	curY := padY
	for r := range totalVisualRows {
		rowY[r] = roundTenth(curY)
		tracks := plan.trackCount[r]
		effGap := baseGapY[r]
		if tracks > 0 {
			effGap = max(effGap, 20.0+float64(tracks)*orthoTrackPitch)
		}
		if r < totalVisualRows-1 {
			curY += cardH + effGap
		} else {
			curY += cardH + max(padY, 20.0+float64(tracks)*orthoTrackPitch)
		}
	}
	canvasH := math.Round(curY)

	for i := range compRoots {
		compRoots[i].Y = rowY[compRoots[i].VisualRow]
		posMap[compRoots[i].ID] = compRoots[i]
	}
	for i := range coreLayoutNodes {
		coreLayoutNodes[i].Y = rowY[coreLayoutNodes[i].VisualRow]
		posMap[coreLayoutNodes[i].ID] = coreLayoutNodes[i]
	}
	for i := range sharedFoundations {
		sharedFoundations[i].Y = rowY[sharedFoundations[i].VisualRow]
		posMap[sharedFoundations[i].ID] = sharedFoundations[i]
	}

	allOut = emitOrthogonalPolylines(allOut, posMap, plan, rowY, cardH)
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
		CollapsedByNode:   collapsedByNode,
	}
}

func rollupPrefixOf(id string) string {
	parts := strings.Split(strings.Trim(id, "/"), "/")
	if len(parts) >= 3 {
		return parts[0] + "/" + parts[1]
	}
	if len(parts) == 2 {
		return parts[0]
	}
	return ""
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
