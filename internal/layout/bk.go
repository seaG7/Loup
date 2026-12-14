package layout

import (
	"cmp"
	"fmt"
	"math"
	"slices"
)

const dummyPrefix = "__loup_dummy__"

// orderSugiyamaWithDummies inserts virtual dummy nodes on multi-layer edges (`span > 1`),
// runs Barycenter + Adjacent-Transpose crossing minimization with best-crossing checkpointing,
// and strips virtual dummy nodes while preserving the optimal ordering of real nodes.
func orderSugiyamaWithDummies(layers [][]string, dagEdges []InputEdge, passes int) [][]string {
	if len(layers) <= 1 {
		return layers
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

	buildPos := func(row []string) map[string]int {
		m := make(map[string]int, len(row))
		for i, id := range row {
			m[id] = i
		}
		return m
	}
	sortRow := func(rowIdx int, nbrs map[string][]string, refPos map[string]int) {
		row := work[rowIdx]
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

	// 2. Barycenter sweeps + adjacent-transpose local swap with crossing-count checkpoint!
	for range max(4, passes) {
		for r := 1; r < len(work); r++ {
			sortRow(r, parents, buildPos(work[r-1]))
		}
		transposeSweep(work, stepEdges)
		if c := countTotalCrossings(work, stepEdges); c < bestCross {
			bestCross = c
			best = cloneLayers(work)
		}
		for r := len(work) - 2; r >= 0; r-- {
			sortRow(r, children, buildPos(work[r+1]))
		}
		transposeSweep(work, stepEdges)
		if c := countTotalCrossings(work, stepEdges); c < bestCross {
			bestCross = c
			best = cloneLayers(work)
		}
		if bestCross == 0 {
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
	return out
}

func transposeSweep(layers [][]string, stepEdges []InputEdge) {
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

	for pass := 0; pass < 3; pass++ {
		improved := false
		for r, row := range layers {
			for i := 0; i < len(row)-1; i++ {
				before := layerCross(r)
				row[i], row[i+1] = row[i+1], row[i]
				after := layerCross(r)
				if after < before {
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
	crossings := 0
	for i := 0; i < len(ps); i++ {
		for j := i + 1; j < len(ps); j++ {
			if (ps[i].u < ps[j].u && ps[i].v > ps[j].v) || (ps[i].u > ps[j].u && ps[i].v < ps[j].v) {
				crossings++
			}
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
// combined via balanced average-of-medians, keeping every row overlap-free (`>= cardW + gapX`)
// and centered cleanly within `canvasW` so parent-child edges run straight vertically!
func assignBKCoordinates(layers [][]string, dagEdges []InputEdge, cardW, gapX, padX, canvasW float64) map[string]float64 {
	if len(layers) == 0 {
		return nil
	}
	step := cardW + gapX
	parents := make(map[string][]string)
	children := make(map[string][]string)
	for _, e := range dagEdges {
		children[e.From] = append(children[e.From], e.To)
		parents[e.To] = append(parents[e.To], e.From)
	}

	// Build 4 biased passes: (topDown, leftToRight)
	runPass := func(topDown, leftToRight bool) map[string]float64 {
		xs := make(map[string]float64)
		// Seed initial grid x positions
		for _, row := range layers {
			rowW := float64(len(row))*cardW + float64(max(0, len(row)-1))*gapX
			startX := (canvasW - rowW) / 2
			for i, id := range row {
				xs[id] = startX + float64(i)*step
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
							minX = desired[i-1] + step
						}
						if desired[i] < minX {
							desired[i] = minX
						}
					}
					// Clamp right edge inside canvasW
					maxRight := canvasW - padX - cardW
					for i := len(row) - 1; i >= 0; i-- {
						limit := maxRight
						if i < len(row)-1 {
							limit = desired[i+1] - step
						}
						if desired[i] > limit {
							desired[i] = limit
						}
					}
				} else {
					maxRight := canvasW - padX - cardW
					for i := len(row) - 1; i >= 0; i-- {
						limit := maxRight
						if i < len(row)-1 {
							limit = desired[i+1] - step
						}
						if desired[i] > limit {
							desired[i] = limit
						}
					}
					for i := range row {
						minX := padX
						if i > 0 {
							minX = desired[i-1] + step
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

	// Combine 4 passes via average of the 2 inner medians, then enforce strict min-spacing per row!
	finalX := make(map[string]float64)
	for _, row := range layers {
		if len(row) == 0 {
			continue
		}
		vals := make([]float64, len(row))
		for i, id := range row {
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
		for i, id := range row {
			finalX[id] = math.Round(max(padX, vals[i]))
		}
	}
	return finalX
}
