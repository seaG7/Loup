package layout

import (
	"cmp"
	"math"
	"slices"
)

const orthoTrackPitch = 8.0

// orthoInterval represents one horizontal trunk segment inside an inter-row channel for Left-Edge track assignment.
// segKey encodes `edgeIdx*2` (primary / bus-exit segment) or `edgeIdx*2+1` (bus-entry segment).
type orthoInterval struct {
	segKey int
	x1     float64
	x2     float64
}

type orthoEdgeMeta struct {
	from, to LayoutNode
	sameRow  bool
	downward bool
	useBus   bool
}

type orthoEdgeGeom struct {
	meta     orthoEdgeMeta
	fx, tx   float64
	sideX    float64
	chanGap  int
	exitGap  int
	enterGap int
	hasChan  bool
}

type orthoPlan struct {
	geoms      []orthoEdgeGeom
	trackOf    map[int]int
	trackCount map[int]int // keyed strictly by physical gapIdx (corridor immediately below VisualRow == gapIdx)
}

func roundTenth(v float64) float64 {
	return math.Round(v*10) / 10
}

func roundPts(pts [][2]float64) [][2]float64 {
	for i := range pts {
		pts[i][0] = roundTenth(pts[i][0])
		pts[i][1] = roundTenth(pts[i][1])
	}
	return pts
}

// planOrthogonalChannels runs BEFORE Y-coordinates are finalized:
//  1. Allocates card-side ports (top vs bottom; dedicated bottom ports for same-row U-channels)
//  2. Classifies multi-row bus jumps strictly by `abs(VisualRow_from - VisualRow_to) > 1`
//     (so adjacent-row 1-hop edges NEVER get forced into side gutters when a row gap grows!)
//  3. Assigns every horizontal trunk and bus exit/entry arm into Left-Edge channels keyed strictly by `gapIdx`.
func planOrthogonalChannels(edges []LayoutEdge, posMap map[string]LayoutNode, canvasW, padX float64) orthoPlan {
	if len(edges) == 0 {
		return orthoPlan{
			trackOf:    make(map[int]int),
			trackCount: make(map[int]int),
		}
	}

	type portSlot struct {
		edgeIdx int
		isFrom  bool
		otherX  float64
		sameRow bool
		otherID string
	}
	topPorts := make(map[string][]portSlot, len(posMap))
	botPorts := make(map[string][]portSlot, len(posMap))

	metas := make([]orthoEdgeMeta, len(edges))
	for i, e := range edges {
		fn := posMap[e.From]
		tn := posMap[e.To]
		sameRow := fn.VisualRow == tn.VisualRow
		downward := tn.VisualRow > fn.VisualRow
		useBus := !sameRow && absInt(fn.VisualRow-tn.VisualRow) > 1
		metas[i] = orthoEdgeMeta{from: fn, to: tn, sameRow: sameRow, downward: downward, useBus: useBus}

		fcx := fn.X + fn.W/2
		tcx := tn.X + tn.W/2
		if sameRow {
			botPorts[e.From] = append(botPorts[e.From], portSlot{edgeIdx: i, isFrom: true, otherX: tcx, sameRow: true, otherID: e.To})
			botPorts[e.To] = append(botPorts[e.To], portSlot{edgeIdx: i, isFrom: false, otherX: fcx, sameRow: true, otherID: e.From})
		} else if downward {
			botPorts[e.From] = append(botPorts[e.From], portSlot{edgeIdx: i, isFrom: true, otherX: tcx, otherID: e.To})
			topPorts[e.To] = append(topPorts[e.To], portSlot{edgeIdx: i, isFrom: false, otherX: fcx, otherID: e.From})
		} else {
			topPorts[e.From] = append(topPorts[e.From], portSlot{edgeIdx: i, isFrom: true, otherX: tcx, otherID: e.To})
			botPorts[e.To] = append(botPorts[e.To], portSlot{edgeIdx: i, isFrom: false, otherX: fcx, otherID: e.From})
		}
	}

	sortPorts := func(m map[string][]portSlot) {
		for id, list := range m {
			slices.SortFunc(list, func(a, b portSlot) int {
				if c := cmp.Compare(a.otherX, b.otherX); c != 0 {
					return c
				}
				if a.sameRow != b.sameRow {
					if a.sameRow {
						return 1
					}
					return -1
				}
				if c := cmp.Compare(a.otherID, b.otherID); c != 0 {
					return c
				}
				return cmp.Compare(a.edgeIdx, b.edgeIdx)
			})
			m[id] = list
		}
	}
	sortPorts(topPorts)
	sortPorts(botPorts)

	fromPortX := make([]float64, len(edges))
	toPortX := make([]float64, len(edges))
	assignSideX := func(m map[string][]portSlot) {
		for id, list := range m {
			n := posMap[id]
			for idx, slot := range list {
				px := spreadPortX(n, idx, len(list))
				if slot.isFrom {
					fromPortX[slot.edgeIdx] = px
				} else {
					toPortX[slot.edgeIdx] = px
				}
			}
		}
	}
	assignSideX(topPorts)
	assignSideX(botPorts)

	// Strictly key channel buckets by physical gapIdx (corridor immediately below VisualRow == gapIdx).
	channelBuckets := make(map[int][]orthoInterval)
	addBucket := func(gapIdx, segKey int, x1, x2 float64) {
		lo, hi := min(x1, x2), max(x1, x2)
		channelBuckets[gapIdx] = append(channelBuckets[gapIdx], orthoInterval{segKey: segKey, x1: lo, x2: hi})
	}

	geoms := make([]orthoEdgeGeom, len(edges))
	leftSlot := 0
	rightSlot := 0
	const gutterStep = 6.0
	gutterMinLeft := 6.0
	gutterMaxLeft := max(gutterMinLeft+4.0, padX-10.0)
	gutterMinRight := min(canvasW-10.0, canvasW-padX+10.0)
	gutterMaxRight := max(gutterMinRight+4.0, canvasW-6.0)

	for i := range edges {
		m := metas[i]
		fn, tn := m.from, m.to
		fx, tx := math.Round(fromPortX[i]), math.Round(toPortX[i])

		g := orthoEdgeGeom{meta: m, fx: fx, tx: tx}
		if m.useBus {
			if (fx+tx)/2 < canvasW/2 {
				span := max(1.0, gutterMaxLeft-gutterMinLeft)
				nSlots := max(1, int(span/gutterStep)+1)
				g.sideX = math.Round(gutterMaxLeft - float64(leftSlot%nSlots)*gutterStep)
				g.sideX = max(gutterMinLeft, min(gutterMaxLeft, g.sideX))
				leftSlot++
			} else {
				span := max(1.0, gutterMaxRight-gutterMinRight)
				nSlots := max(1, int(span/gutterStep)+1)
				g.sideX = math.Round(gutterMinRight + float64(rightSlot%nSlots)*gutterStep)
				g.sideX = max(gutterMinRight, min(gutterMaxRight, g.sideX))
				rightSlot++
			}
			if m.downward {
				g.exitGap = fn.VisualRow
				g.enterGap = tn.VisualRow - 1
			} else {
				g.exitGap = fn.VisualRow - 1
				g.enterGap = tn.VisualRow
			}
			addBucket(g.exitGap, i*2, fx, g.sideX)
			addBucket(g.enterGap, i*2+1, tx, g.sideX)
		} else {
			if m.sameRow {
				g.chanGap = fn.VisualRow
			} else if m.downward {
				g.chanGap = fn.VisualRow
			} else {
				g.chanGap = tn.VisualRow
			}
			if math.Abs(fx-tx) > 4 || m.sameRow {
				g.hasChan = true
				addBucket(g.chanGap, i*2, fx, tx)
			}
		}
		geoms[i] = g
	}

	trackOf := make(map[int]int, len(edges)*2)
	trackCount := make(map[int]int, len(channelBuckets))
	for gapIdx, items := range channelBuckets {
		slices.SortFunc(items, func(a, b orthoInterval) int {
			if c := cmp.Compare(a.x1, b.x1); c != 0 {
				return c
			}
			if c := cmp.Compare(a.x2, b.x2); c != 0 {
				return c
			}
			return cmp.Compare(a.segKey, b.segKey)
		})
		var trackEnds []float64
		for _, it := range items {
			placed := -1
			for t, endX := range trackEnds {
				if it.x1 >= endX+12.0 {
					placed = t
					trackEnds[t] = it.x2
					break
				}
			}
			if placed < 0 {
				placed = len(trackEnds)
				trackEnds = append(trackEnds, it.x2)
			}
			trackOf[it.segKey] = placed
		}
		trackCount[gapIdx] = len(trackEnds)
	}

	return orthoPlan{
		geoms:      geoms,
		trackOf:    trackOf,
		trackCount: trackCount,
	}
}

// emitOrthogonalPolylines converts a pre-sized orthoPlan into crisp orthogonal polylines using
// finalized dynamic rowY coordinates so every horizontal track has >= orthoTrackPitch vertical clearance.
func emitOrthogonalPolylines(edges []LayoutEdge, posMap map[string]LayoutNode, plan orthoPlan, rowY []float64, cardH float64) []LayoutEdge {
	if len(edges) == 0 {
		return edges
	}
	resolveTrackY := func(gapIdx, segKey int) float64 {
		if len(rowY) == 0 {
			return 0
		}
		gapIdx = max(0, min(gapIdx, len(rowY)-1))
		tracks := max(1, plan.trackCount[gapIdx])
		tIdx := plan.trackOf[segKey]
		minY := rowY[gapIdx] + cardH + 10.0
		var maxY float64
		if gapIdx+1 < len(rowY) {
			maxY = rowY[gapIdx+1] - 10.0
		} else {
			maxY = minY + float64(max(0, tracks-1))*orthoTrackPitch
		}
		spanH := max(0.0, maxY-minY)
		usedH := float64(tracks-1) * orthoTrackPitch
		if usedH <= spanH {
			startY := minY + (spanH-usedH)/2.0
			return math.Round(startY + float64(tIdx)*orthoTrackPitch)
		}
		frac := float64(tIdx+1) / float64(tracks+1)
		return math.Round(minY + spanH*frac)
	}

	out := slices.Clone(edges)
	for i := range out {
		g := plan.geoms[i]
		fn := posMap[out[i].From]
		tn := posMap[out[i].To]
		fx, tx := g.fx, g.tx

		if g.meta.sameRow {
			fy := roundTenth(fn.Y + fn.H)
			ty := roundTenth(tn.Y + tn.H)
			trackY := resolveTrackY(g.chanGap, i*2)
			out[i].Points = roundPts([][2]float64{
				{fx, fy},
				{fx, trackY},
				{tx, trackY},
				{tx, ty},
			})
			continue
		}

		if g.meta.useBus {
			fy := roundTenth(fn.Y + fn.H)
			ty := roundTenth(tn.Y)
			if !g.meta.downward {
				fy = roundTenth(fn.Y)
				ty = roundTenth(tn.Y + tn.H)
			}
			exitY := resolveTrackY(g.exitGap, i*2)
			enterY := resolveTrackY(g.enterGap, i*2+1)
			out[i].Points = roundPts([][2]float64{
				{fx, fy},
				{fx, exitY},
				{g.sideX, exitY},
				{g.sideX, enterY},
				{tx, enterY},
				{tx, ty},
			})
			continue
		}

		fy := roundTenth(fn.Y + fn.H)
		ty := roundTenth(tn.Y)
		if !g.meta.downward {
			fy = roundTenth(fn.Y)
			ty = roundTenth(tn.Y + tn.H)
		}
		if !g.hasChan {
			midX := math.Round((fx + tx) / 2)
			out[i].Points = roundPts([][2]float64{
				{midX, fy},
				{midX, ty},
			})
		} else {
			trackY := resolveTrackY(g.chanGap, i*2)
			out[i].Points = roundPts([][2]float64{
				{fx, fy},
				{fx, trackY},
				{tx, trackY},
				{tx, ty},
			})
		}
	}
	return out
}
