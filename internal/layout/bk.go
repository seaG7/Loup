package layout

import (
	"cmp"
	"fmt"
	"math"
	"slices"
)

const dummyPrefix = "__loup_dummy__"

// orderSugiyamaWithDummies inserts virtual dummy nodes on multi-layer edges (`span > 1`),
// runs Barycenter (with gentle subsystem cohesion bias) + Adjacent-Transpose crossing minimization
// with best-crossing checkpointing, and returns BOTH the stripped real-node layers AND the
// dummy-enriched layers/stepEdges so Brandes–Köpf can align long edges cleanly when unwrapped.
func orderSugiyamaWithDummies(layers [][]string, dagEdges []InputEdge, subsystemOf map[string]string, passes int) ([][]string, [][]string, []InputEdge, map[string]bool) {
	if len(layers) <= 1 {
		return layers, layers, dagEdges, nil
	}
	rankOf := make(map[string]int)
	work := make([][]string, len(layers))
	for li, row := range layers {
		work[li] = slices.Clone(row)
		for _, id := range row {
			rankOf[id] = li
		}
	}

	// 1. Subdivide multi-layer edges with virtual dummy nodes so every edge spans strictly 1 layer!
	var stepEdges []InputEdge
	dummySet := make(map[string]bool)
	dummyCounter := 0
	for _, e := range dagEdges {
		ru, okU := rankOf[e.From]
		rv, okV := rankOf[e.To]
		if !okU || !okV || rv <= ru {
			continue
		}
		if rv-ru == 1 {
			stepEdges = append(stepEdges, e)
			continue
		}
		prev := e.From
		for r := ru + 1; r < rv; r++ {
			did := fmt.Sprintf("%s%d", dummyPrefix, dummyCounter)
			dummyCounter++
			for _, exists := rankOf[did]; exists; _, exists = rankOf[did] {
				did = fmt.Sprintf("%s%d", dummyPrefix, dummyCounter)
				dummyCounter++
			}
			dummySet[did] = true
			work[r] = append(work[r], did)
			rankOf[did] = r
			stepEdges = append(stepEdges, InputEdge{From: prev, To: did, Weight: e.Weight})
			prev = did
		}
		stepEdges = append(stepEdges, InputEdge{From: prev, To: e.To, Weight: e.Weight})
	}

	parents := make(map[string][]string)
	children := make(map[string][]string)
	for _, e := range stepEdges {
		children[e.From] = append(children[e.From], e.To)
		parents[e.To] = append(parents[e.To], e.From)
	}

	best := cloneLayers(work)
	bestCross := countTotalCrossings(work, stepEdges)
	bestSubBreaks := countSubsystemBreaks(work, subsystemOf, dummySet)

	buildPos := func(row []string) map[string]int {
		m := make(map[string]int, len(row))
		for i, id := range row {
			m[id] = i
		}
		return m
	}
	sortRow := func(rowIdx int, nbrs map[string][]string, refPos map[string]int) {
		row := work[rowIdx]
		rawBary := make(map[string]float64, len(row))
		subSum := make(map[string]float64)
		subCnt := make(map[string]int)
		for i, id := range row {
			sum, cnt := 0.0, 0
			for _, nb := range nbrs[id] {
				if p, ok := refPos[nb]; ok {
					sum += float64(p)
					cnt++
				}
			}
			b := float64(i)
			if cnt > 0 {
				b = sum / float64(cnt)
			}
			rawBary[id] = b
			if sub := subsystemOf[id]; sub != "" && !dummySet[id] {
				subSum[sub] += b
				subCnt[sub]++
			}
		}
		bary := make(map[string]float64, len(row))
		for _, id := range row {
			b := rawBary[id]
			if sub := subsystemOf[id]; sub != "" && !dummySet[id] && subCnt[sub] > 1 {
				// Gentle subsystem cohesion pull keeps same-subsystem domains contiguous on ties/near-ties
				subAvg := subSum[sub] / float64(subCnt[sub])
				b = 0.85*b + 0.15*subAvg
			}
			bary[id] = b
		}
		slices.SortFunc(row, func(a, b string) int {
			if c := cmp.Compare(bary[a], bary[b]); c != 0 {
				return c
			}
			if sa, sb := subsystemOf[a], subsystemOf[b]; sa != sb {
				return cmp.Compare(sa, sb)
			}
			return cmp.Compare(a, b)
		})
	}

	// 2. Barycenter sweeps + adjacent-transpose local swap with crossing-count checkpoint!
	for range max(4, passes) {
		for r := 1; r < len(work); r++ {
			sortRow(r, parents, buildPos(work[r-1]))
		}
		transposeSweep(work, stepEdges, subsystemOf, dummySet)
		c := countTotalCrossings(work, stepEdges)
		sb := countSubsystemBreaks(work, subsystemOf, dummySet)
		if c < bestCross || (c == bestCross && sb < bestSubBreaks) {
			bestCross = c
			bestSubBreaks = sb
			best = cloneLayers(work)
		}
		for r := len(work) - 2; r >= 0; r-- {
			sortRow(r, children, buildPos(work[r+1]))
		}
		transposeSweep(work, stepEdges, subsystemOf, dummySet)
		c = countTotalCrossings(work, stepEdges)
		sb = countSubsystemBreaks(work, subsystemOf, dummySet)
		if c < bestCross || (c == bestCross && sb < bestSubBreaks) {
			bestCross = c
			bestSubBreaks = sb
			best = cloneLayers(work)
		}
		if bestCross == 0 && bestSubBreaks == 0 {
			break
		}
	}

	// 3. Strip virtual dummy nodes from the best checkpointed ordering (using exact dummySet!)
	out := make([][]string, len(best))
	for li, row := range best {
		for _, id := range row {
			if !dummySet[id] {
				out[li] = append(out[li], id)
			}
		}
	}
	return out, best, stepEdges, dummySet
}

func countSubsystemBreaks(layers [][]string, subsystemOf map[string]string, dummySet map[string]bool) int {
	if len(subsystemOf) == 0 {
		return 0
	}
	breaks := 0
	for _, row := range layers {
		seen := make(map[string]bool)
		prevSub := ""
		for _, id := range row {
			if dummySet[id] {
				continue
			}
			sub := subsystemOf[id]
			if sub == "" {
				prevSub = ""
				continue
			}
			if sub != prevSub && seen[sub] {
				breaks++
			}
			seen[sub] = true
			prevSub = sub
		}
	}
	return breaks
}

func transposeSweep(layers [][]string, stepEdges []InputEdge, subsystemOf map[string]string, dummySet map[string]bool) {
	// Pre-group edges by upper layer index for fast O(row) local crossing deltas
	edgesByLayer := make([][]InputEdge, len(layers))
	rankOf := make(map[string]int)
	for li, row := range layers {
		for _, id := range row {
			rankOf[id] = li
		}
	}
	for _, e := range stepEdges {
		if ru, ok := rankOf[e.From]; ok && ru < len(layers)-1 && rankOf[e.To] == ru+1 {
			edgesByLayer[ru] = append(edgesByLayer[ru], e)
		}
	}

	layerCross := func(r int) int {
		tot := 0
		if r > 0 {
			tot += countLayerPairCrossings(layers[r-1], layers[r], edgesByLayer[r-1])
		}
		if r < len(layers)-1 {
			tot += countLayerPairCrossings(layers[r], layers[r+1], edgesByLayer[r])
		}
		return tot
	}

	rowSubBreaks := func(row []string) int {
		if len(subsystemOf) == 0 {
			return 0
		}
		seen := make(map[string]bool)
		prev := ""
		b := 0
		for _, id := range row {
			if dummySet[id] {
				continue
			}
			sub := subsystemOf[id]
			if sub == "" {
				prev = ""
				continue
			}
			if sub != prev && seen[sub] {
				b++
			}
			seen[sub] = true
			prev = sub
		}
		return b
	}

	for pass := 0; pass < 3; pass++ {
		improved := false
		for r, row := range layers {
			for i := 0; i < len(row)-1; i++ {
				before := layerCross(r)
				beforeSub := rowSubBreaks(row)
				row[i], row[i+1] = row[i+1], row[i]
				after := layerCross(r)
				afterSub := rowSubBreaks(row)
				if after < before || (after == before && afterSub < beforeSub) {
					improved = true
				} else {
					row[i], row[i+1] = row[i+1], row[i]
				}
			}
		}
		if !improved {
			break
		}
	}
}

func countTotalCrossings(layers [][]string, stepEdges []InputEdge) int {
	rankOf := make(map[string]int)
	for li, row := range layers {
		for _, id := range row {
			rankOf[id] = li
		}
	}
	byL := make([][]InputEdge, len(layers))
	for _, e := range stepEdges {
		if ru, ok := rankOf[e.From]; ok && ru < len(layers)-1 && rankOf[e.To] == ru+1 {
			byL[ru] = append(byL[ru], e)
		}
	}
	total := 0
	for r := 0; r < len(layers)-1; r++ {
		total += countLayerPairCrossings(layers[r], layers[r+1], byL[r])
	}
	return total
}

func countLayerPairCrossings(upper, lower []string, edges []InputEdge) int {
	if len(edges) <= 1 {
		return 0
	}
	uPos := make(map[string]int, len(upper))
	for i, id := range upper {
		uPos[id] = i
	}
	lPos := make(map[string]int, len(lower))
	for i, id := range lower {
		lPos[id] = i
	}
	type pair struct{ u, v int }
	ps := make([]pair, 0, len(edges))
	for _, e := range edges {
		up, okU := uPos[e.From]
		lp, okL := lPos[e.To]
		if okU && okL {
			ps = append(ps, pair{up, lp})
		}
	}
	if len(ps) <= 1 {
		return 0
	}
	// Barth-Mutzel-Junger O(E log E) bilayer crossing counter via Fenwick Tree (BIT).
	slices.SortFunc(ps, func(a, b pair) int {
		if c := cmp.Compare(a.u, b.u); c != 0 {
			return c
		}
		return cmp.Compare(a.v, b.v)
	})
	size := len(lower) + 1
	bit := make([]int, size+1)
	crossings := 0
	for seen, p := range ps {
		idx := p.v + 1
		// Count earlier edges with v <= p.v
		le := 0
		for i := idx; i > 0; i -= i & -i {
			le += bit[i]
		}
		crossings += seen - le
		for i := idx; i <= size; i += i & -i {
			bit[i]++
		}
	}
	return crossings
}

func cloneLayers(layers [][]string) [][]string {
	cp := make([][]string, len(layers))
	for i, r := range layers {
		cp[i] = slices.Clone(r)
	}
	return cp
}

// assignBKCoordinates implements Brandes–Köpf 4-pass biased horizontal alignment (UL, UR, DL, DR)
// combined via balanced average-of-medians, keeping every real node overlap-free (`>= cardW + gapX`)
// and centered cleanly within `canvasW` so parent-child edges run straight vertically!
// When dummySet is non-nil (unwrapped layers), virtual dummy nodes stay alive as lightweight spacers
// so long multi-layer edges keep straight alignment without pushing real cards off canvas.
func assignBKCoordinates(layers [][]string, dagEdges []InputEdge, dummySet map[string]bool, cardW, gapX, padX, canvasW float64) map[string]float64 {
	if len(layers) == 0 {
		return nil
	}
	step := cardW + gapX
	dummyStep := max(12.0, gapX*0.35)
	parents := make(map[string][]string)
	children := make(map[string][]string)
	for _, e := range dagEdges {
		children[e.From] = append(children[e.From], e.To)
		parents[e.To] = append(parents[e.To], e.From)
	}

	nodeGapAfter := func(prevID, curID string) float64 {
		prevDummy := dummySet[prevID]
		curDummy := dummySet[curID]
		if prevDummy && curDummy {
			return dummyStep
		}
		if prevDummy {
			return dummyStep
		}
		if curDummy {
			return cardW + dummyStep
		}
		return step
	}
	nodeWidth := func(id string) float64 {
		if dummySet[id] {
			return 0
		}
		return cardW
	}

	// Build 4 biased passes: (topDown, leftToRight)
	runPass := func(topDown, leftToRight bool) map[string]float64 {
		xs := make(map[string]float64)
		// Seed initial grid x positions
		for _, row := range layers {
			if len(row) == 0 {
				continue
			}
			totalW := nodeWidth(row[len(row)-1])
			for i := 1; i < len(row); i++ {
				totalW += nodeGapAfter(row[i-1], row[i])
			}
			cur := max(padX, (canvasW-totalW)/2)
			for i, id := range row {
				xs[id] = cur
				if i+1 < len(row) {
					cur += nodeGapAfter(id, row[i+1])
				}
			}
		}
		// Sweep layers pulling each node toward the median X of its aligned neighbors while preserving order & spacing!
		rStart, rEnd, rDelta := 1, len(layers), 1
		nbrs := parents
		if !topDown {
			rStart, rEnd, rDelta = len(layers)-2, -1, -1
			nbrs = children
		}
		for pass := 0; pass < 2; pass++ {
			for r := rStart; r != rEnd; r += rDelta {
				row := layers[r]
				if len(row) == 0 {
					continue
				}
				desired := make([]float64, len(row))
				for i, id := range row {
					var nx []float64
					for _, nb := range nbrs[id] {
						if x, ok := xs[nb]; ok {
							nx = append(nx, x)
						}
					}
					if len(nx) == 0 {
						desired[i] = xs[id]
					} else {
						slices.Sort(nx)
						desired[i] = nx[len(nx)/2]
					}
				}
				if leftToRight {
					for i := range row {
						minX := padX
						if i > 0 {
							minX = desired[i-1] + nodeGapAfter(row[i-1], row[i])
						}
						if desired[i] < minX {
							desired[i] = minX
						}
					}
					for i := len(row) - 1; i >= 0; i-- {
						limit := canvasW - padX - nodeWidth(row[i])
						if i < len(row)-1 {
							limit = desired[i+1] - nodeGapAfter(row[i], row[i+1])
						}
						if desired[i] > limit {
							desired[i] = limit
						}
					}
				} else {
					for i := len(row) - 1; i >= 0; i-- {
						limit := canvasW - padX - nodeWidth(row[i])
						if i < len(row)-1 {
							limit = desired[i+1] - nodeGapAfter(row[i], row[i+1])
						}
						if desired[i] > limit {
							desired[i] = limit
						}
					}
					for i := range row {
						minX := padX
						if i > 0 {
							minX = desired[i-1] + nodeGapAfter(row[i-1], row[i])
						}
						if desired[i] < minX {
							desired[i] = minX
						}
					}
				}
				for i, id := range row {
					xs[id] = desired[i]
				}
			}
		}
		return xs
	}

	pUL := runPass(true, true)
	pUR := runPass(true, false)
	pDL := runPass(false, true)
	pDR := runPass(false, false)

	// Combine 4 passes via average of the 2 inner medians, then enforce strict min-spacing on REAL nodes!
	finalX := make(map[string]float64)
	for _, row := range layers {
		var realIDs []string
		for _, id := range row {
			if !dummySet[id] {
				realIDs = append(realIDs, id)
			}
		}
		if len(realIDs) == 0 {
			continue
		}
		vals := make([]float64, len(realIDs))
		for i, id := range realIDs {
			v := []float64{pUL[id], pUR[id], pDL[id], pDR[id]}
			slices.Sort(v)
			vals[i] = math.Round((v[1] + v[2]) / 2.0)
		}
		for i := range vals {
			minX := padX
			if i > 0 {
				minX = vals[i-1] + step
			}
			if vals[i] < minX {
				vals[i] = minX
			}
		}
		maxRight := canvasW - padX - cardW
		for i := len(vals) - 1; i >= 0; i-- {
			limit := maxRight
			if i < len(vals)-1 {
				limit = vals[i+1] - step
			}
			if vals[i] > limit {
				vals[i] = limit
			}
		}
		for i, id := range realIDs {
			finalX[id] = math.Round(max(padX, vals[i]))
		}
	}
	return finalX
}
