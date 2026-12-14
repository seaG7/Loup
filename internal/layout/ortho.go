package layout

import (
	"cmp"
	"math"
	"slices"
)

const orthoTrackPitch = 8.0

// orthoInterval represents one horizontal trunk segment inside an inter-layer channel for Left-Edge track assignment.
type orthoInterval struct {
	edgeIdx int
	x1      float64
	x2      float64
}

// routeEdgesOrthogonal assigns every layout edge deterministic orthogonal polyline waypoints using
// Left-Edge Channel Assignment (`8px` horizontal track pitch between rows, zero overlapping trunks!),
// crisp straight vertical lines when ports align, and bounded side-gutter bus routing for multi-layer jumps.
func routeEdgesOrthogonal(edges []LayoutEdge, posMap map[string]LayoutNode, outPortIdx, inPortIdx map[[2]string][2]int, canvasW, padX float64) []LayoutEdge {
	if len(edges) == 0 {
		return edges
	}

	channelBuckets := make(map[int][]orthoInterval)
	type chanBounds struct {
		minY float64
		maxY float64
	}
	bucketBounds := make(map[int]chanBounds)

	type edgeGeom struct {
		from, to LayoutNode
		fx, tx   float64
		sameRow  bool
		downward bool
		useBus   bool
		chanKey  int
		chanMinY float64
		chanMaxY float64
	}
	geoms := make([]edgeGeom, len(edges))

	for i, e := range edges {
		fn := posMap[e.From]
		tn := posMap[e.To]
		pair := [2]string{e.From, e.To}
		op := outPortIdx[pair]
		ip := inPortIdx[pair]
		fx := spreadPortX(fn, op[0], op[1])
		tx := spreadPortX(tn, ip[0], ip[1])

		sameRow := math.Abs(fn.Y-tn.Y) < 4
		downward := tn.Y > fn.Y
		vertGap := math.Abs(tn.Y - fn.Y)
		// Multi-layer long-span edges (including hub edges that span > 1 visual row!) route via bounded side gutters
		// so trunks NEVER slice straight through intermediate layer cards.
		useBus := !sameRow && vertGap > fn.H+96

		var minY, maxY float64
		if sameRow {
			minY = fn.Y + fn.H + 10
			maxY = fn.Y + fn.H + 44
		} else if downward {
			minY = fn.Y + fn.H + 10
			maxY = tn.Y - 10
		} else {
			minY = tn.Y + tn.H + 10
			maxY = fn.Y - 10
		}
		if maxY < minY {
			mid := (minY + maxY) / 2
			minY, maxY = mid, mid
		}
		// Canonical row-gap key based on upper boundary Y (rounded to 16px) so same-row and downward edges
		// below the same row share exact canonical bounds!
		cKey := int(math.Round(minY / 16.0))
		geoms[i] = edgeGeom{
			from: fn, to: tn, fx: fx, tx: tx,
			sameRow: sameRow, downward: downward, useBus: useBus,
			chanKey: cKey, chanMinY: minY, chanMaxY: maxY,
		}
		if !useBus && (math.Abs(fx-tx) > 4 || sameRow) {
			lo, hi := min(fx, tx), max(fx, tx)
			channelBuckets[cKey] = append(channelBuckets[cKey], orthoInterval{edgeIdx: i, x1: lo, x2: hi})
			if cur, ok := bucketBounds[cKey]; !ok {
				bucketBounds[cKey] = chanBounds{minY: minY, maxY: maxY}
			} else {
				// Intersect bounds so every track in the channel stays safely clear of all adjacent cards.
				nMin := max(cur.minY, minY)
				nMax := min(cur.maxY, maxY)
				if nMax >= nMin {
					bucketBounds[cKey] = chanBounds{minY: nMin, maxY: nMax}
				}
			}
		}
	}

	// Greedy Left-Edge Channel Assignment per horizontal channel: non-overlapping [x1, x2] share the same track!
	trackOf := make(map[int]int, len(edges))
	trackCount := make(map[int]int, len(channelBuckets))
	for cKey, items := range channelBuckets {
		slices.SortFunc(items, func(a, b orthoInterval) int {
			if c := cmp.Compare(a.x1, b.x1); c != 0 {
				return c
			}
			if c := cmp.Compare(a.x2, b.x2); c != 0 {
				return c
			}
			return cmp.Compare(a.edgeIdx, b.edgeIdx)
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
			trackOf[it.edgeIdx] = placed
		}
		trackCount[cKey] = len(trackEnds)
	}

	out := slices.Clone(edges)
	leftSlot := 0
	rightSlot := 0
	const gutterStep = 6.0
	gutterMinLeft := 6.0
	gutterMaxLeft := max(gutterMinLeft+4.0, padX-8.0)
	gutterMinRight := min(canvasW-10.0, canvasW-padX+8.0)
	gutterMaxRight := max(gutterMinRight+4.0, canvasW-6.0)

	for i := range out {
		g := geoms[i]
		fn, tn := g.from, g.to
		fx, tx := math.Round(g.fx), math.Round(g.tx)

		// Compute canonical track Y inside the shared horizontal channel (`8px` pitch)
		cb := bucketBounds[g.chanKey]
		if cb.maxY == 0 && cb.minY == 0 {
			cb = chanBounds{minY: g.chanMinY, maxY: g.chanMaxY}
		}
		tracks := max(1, trackCount[g.chanKey])
		tIdx := trackOf[i]
		spanH := cb.maxY - cb.minY
		usedH := float64(tracks-1) * orthoTrackPitch
		var trackY float64
		if usedH <= spanH {
			startY := cb.minY + (spanH-usedH)/2.0
			trackY = math.Round(startY + float64(tIdx)*orthoTrackPitch)
		} else {
			frac := float64(tIdx+1) / float64(tracks+1)
			trackY = math.Round(cb.minY + spanH*frac)
		}

		// Case 1: Same-row horizontal connection -> crisp bottom U-channel
		if g.sameRow {
			fy := math.Round(fn.Y + fn.H)
			ty := math.Round(tn.Y + tn.H)
			out[i].Points = [][2]float64{
				{fx, fy},
				{fx, trackY},
				{tx, trackY},
				{tx, ty},
			}
			continue
		}

		// Case 2: Multi-layer long-span edge (> 1 row jump, including hubs!) -> bounded side-gutter bus with staggered exit/entry tracks!
		if g.useBus {
			fy := math.Round(fn.Y + fn.H)
			ty := math.Round(tn.Y)
			if !g.downward {
				fy = math.Round(fn.Y)
				ty = math.Round(tn.Y + tn.H)
			}
			var sideX float64
			var slotIdx int
			if (fx+tx)/2 < canvasW/2 {
				slotIdx = leftSlot
				leftSlot++
				span := max(1.0, gutterMaxLeft-gutterMinLeft)
				nSlots := max(1, int(span/gutterStep)+1)
				sideX = math.Round(gutterMaxLeft - float64(slotIdx%nSlots)*gutterStep)
				sideX = max(gutterMinLeft, min(gutterMaxLeft, sideX))
			} else {
				slotIdx = rightSlot
				rightSlot++
				span := max(1.0, gutterMaxRight-gutterMinRight)
				nSlots := max(1, int(span/gutterStep)+1)
				sideX = math.Round(gutterMinRight + float64(slotIdx%nSlots)*gutterStep)
				sideX = max(gutterMinRight, min(gutterMaxRight, sideX))
			}
			// Stagger exit/enter Y by slot so multiple gutter edges leaving/entering the same row never stack horizontally!
			yOff := 10.0 + float64(slotIdx%4)*orthoTrackPitch
			exitY := math.Round(fy + yOff)
			enterY := math.Round(ty - yOff)
			if !g.downward {
				exitY = math.Round(fy - yOff)
				enterY = math.Round(ty + yOff)
			}
			out[i].Points = [][2]float64{
				{fx, fy},
				{fx, exitY},
				{sideX, exitY},
				{sideX, enterY},
				{tx, enterY},
				{tx, ty},
			}
			continue
		}

		// Case 3: Standard adjacent-layer orthogonal polyline
		fy := math.Round(fn.Y + fn.H)
		ty := math.Round(tn.Y)
		if !g.downward {
			fy = math.Round(fn.Y)
			ty = math.Round(tn.Y + tn.H)
		}
		if math.Abs(fx-tx) <= 4 {
			midX := math.Round((fx + tx) / 2)
			out[i].Points = [][2]float64{
				{midX, fy},
				{midX, ty},
			}
		} else {
			out[i].Points = [][2]float64{
				{fx, fy},
				{fx, trackY},
				{tx, trackY},
				{tx, ty},
			}
		}
	}
	return out
}
