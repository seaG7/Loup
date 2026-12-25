package layout

import (
	"cmp"
	"math"
	"slices"
)

const orthoTrackPitch = 8.0

// orthoInterval represents one horizontal trunk segment inside an inter-layer channel for Left-Edge track assignment.
// segKey encodes `edgeIdx*2` (primary / bus-exit segment) or `edgeIdx*2+1` (bus-entry segment).
type orthoInterval struct {
	segKey int
	x1     float64
	x2     float64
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

// routeEdgesOrthogonal assigns every layout edge deterministic orthogonal polyline waypoints using:
//  1. Physical card-side port allocation (top edge vs bottom edge; dedicated bottom ports for same-row U-channels!)
//  2. Dynamic side-gutter bus routing for multi-layer jumps (`abs(fn.Layer - tn.Layer) > 1`)
//  3. Unified Left-Edge Channel Assignment (`8px` pitch) coordinating BOTH adjacent-layer trunks AND bus exit/entry arms!
func routeEdgesOrthogonal(edges []LayoutEdge, posMap map[string]LayoutNode, canvasW, padX float64) []LayoutEdge {
	if len(edges) == 0 {
		return edges
	}

	// 1. Classify edge attachment sides (top vs bottom) per node so same-row U-channels NEVER share ports with downward edges!
	type portSlot struct {
		edgeIdx int
		isFrom  bool
		otherX  float64
		sameRow bool
		otherID string
	}
	topPorts := make(map[string][]portSlot, len(posMap))
	botPorts := make(map[string][]portSlot, len(posMap))

	type edgeMeta struct {
		from, to LayoutNode
		sameRow  bool
		downward bool
		useBus   bool
	}
	metas := make([]edgeMeta, len(edges))
	for i, e := range edges {
		fn := posMap[e.From]
		tn := posMap[e.To]
		sameRow := math.Abs(fn.Y-tn.Y) < 4
		downward := tn.Y > fn.Y
		vertGap := math.Abs(tn.Y - fn.Y)
		useBus := !sameRow && (absInt(fn.Layer-tn.Layer) > 1 || vertGap > fn.H+96)
		metas[i] = edgeMeta{from: fn, to: tn, sameRow: sameRow, downward: downward, useBus: useBus}

		fcx := fn.X + fn.W/2
		tcx := tn.X + tn.W/2
		if sameRow {
			// Same-row U-channel attaches strictly to bottom edge of BOTH endpoints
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

	// 2. Assign side-gutter X slots for bus edges and register ALL horizontal segments
	//    (adjacent-layer trunks, same-row U-channels, AND bus exit/entry arms!) into one unified Left-Edge channel allocator!
	channelBuckets := make(map[int][]orthoInterval)
	type chanBounds struct {
		minY float64
		maxY float64
	}
	bucketBounds := make(map[int]chanBounds)
	addBucket := func(segKey int, x1, x2, minY, maxY float64) int {
		if maxY < minY {
			mid := (minY + maxY) / 2
			minY, maxY = mid, mid
		}
		cKey := int(math.Round(minY / 16.0))
		lo, hi := min(x1, x2), max(x1, x2)
		channelBuckets[cKey] = append(channelBuckets[cKey], orthoInterval{segKey: segKey, x1: lo, x2: hi})
		if cur, ok := bucketBounds[cKey]; !ok {
			bucketBounds[cKey] = chanBounds{minY: minY, maxY: maxY}
		} else {
			nMin := max(cur.minY, minY)
			nMax := min(cur.maxY, maxY)
			if nMax >= nMin {
				bucketBounds[cKey] = chanBounds{minY: nMin, maxY: nMax}
			}
		}
		return cKey
	}

	type edgeGeom struct {
		meta      edgeMeta
		fx, tx    float64
		sideX     float64
		chanKey   int
		chanMinY  float64
		chanMaxY  float64
		exitKey   int
		exitMinY  float64
		exitMaxY  float64
		enterKey  int
		enterMinY float64
		enterMaxY float64
	}
	geoms := make([]edgeGeom, len(edges))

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

		g := edgeGeom{meta: m, fx: fx, tx: tx}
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
				g.exitMinY = fn.Y + fn.H + 10
				g.exitMaxY = fn.Y + fn.H + 46
				g.enterMinY = tn.Y - 46
				g.enterMaxY = tn.Y - 10
			} else {
				g.exitMinY = fn.Y - 46
				g.exitMaxY = fn.Y - 10
				g.enterMinY = tn.Y + tn.H + 10
				g.enterMaxY = tn.Y + tn.H + 46
			}
			g.exitKey = addBucket(i*2, fx, g.sideX, g.exitMinY, g.exitMaxY)
			g.enterKey = addBucket(i*2+1, tx, g.sideX, g.enterMinY, g.enterMaxY)
		} else {
			if m.sameRow {
				g.chanMinY = fn.Y + fn.H + 10
				g.chanMaxY = fn.Y + fn.H + 46
			} else if m.downward {
				g.chanMinY = fn.Y + fn.H + 10
				g.chanMaxY = tn.Y - 10
			} else {
				g.chanMinY = tn.Y + tn.H + 10
				g.chanMaxY = fn.Y - 10
			}
			if math.Abs(fx-tx) > 4 || m.sameRow {
				g.chanKey = addBucket(i*2, fx, tx, g.chanMinY, g.chanMaxY)
			}
		}
		geoms[i] = g
	}

	// 3. Greedy Left-Edge Channel Assignment per horizontal channel: non-overlapping [x1, x2] share the same track!
	trackOf := make(map[int]int, len(edges)*2)
	trackCount := make(map[int]int, len(channelBuckets))
	for cKey, items := range channelBuckets {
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
		trackCount[cKey] = len(trackEnds)
	}

	resolveTrackY := func(cKey, segKey int, fallbackMin, fallbackMax float64) float64 {
		cb := bucketBounds[cKey]
		if cb.maxY == 0 && cb.minY == 0 {
			cb = chanBounds{minY: fallbackMin, maxY: fallbackMax}
		}
		tracks := max(1, trackCount[cKey])
		tIdx := trackOf[segKey]
		spanH := max(0.0, cb.maxY-cb.minY)
		usedH := float64(tracks-1) * orthoTrackPitch
		if usedH <= spanH {
			startY := cb.minY + (spanH-usedH)/2.0
			return math.Round(startY + float64(tIdx)*orthoTrackPitch)
		}
		frac := float64(tIdx+1) / float64(tracks+1)
		return math.Round(cb.minY + spanH*frac)
	}

	// 4. Emit crisp orthogonal polylines
	out := slices.Clone(edges)
	for i := range out {
		g := geoms[i]
		fn, tn := g.meta.from, g.meta.to
		fx, tx := g.fx, g.tx

		// Case 1: Same-row horizontal connection -> crisp bottom U-channel with dedicated bottom ports
		if g.meta.sameRow {
			fy := roundTenth(fn.Y + fn.H)
			ty := roundTenth(tn.Y + tn.H)
			trackY := resolveTrackY(g.chanKey, i*2, g.chanMinY, g.chanMaxY)
			out[i].Points = roundPts([][2]float64{
				{fx, fy},
				{fx, trackY},
				{tx, trackY},
				{tx, ty},
			})
			continue
		}

		// Case 2: Multi-layer long-span edge -> dynamic side-gutter bus with Left-Edge coordinated exit/entry arms!
		if g.meta.useBus {
			fy := roundTenth(fn.Y + fn.H)
			ty := roundTenth(tn.Y)
			if !g.meta.downward {
				fy = roundTenth(fn.Y)
				ty = roundTenth(tn.Y + tn.H)
			}
			exitY := resolveTrackY(g.exitKey, i*2, g.exitMinY, g.exitMaxY)
			enterY := resolveTrackY(g.enterKey, i*2+1, g.enterMinY, g.enterMaxY)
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

		// Case 3: Standard adjacent-layer orthogonal polyline
		fy := roundTenth(fn.Y + fn.H)
		ty := roundTenth(tn.Y)
		if !g.meta.downward {
			fy = roundTenth(fn.Y)
			ty = roundTenth(tn.Y + tn.H)
		}
		if math.Abs(fx-tx) <= 4 {
			midX := math.Round((fx + tx) / 2)
			out[i].Points = roundPts([][2]float64{
				{midX, fy},
				{midX, ty},
			})
		} else {
			trackY := resolveTrackY(g.chanKey, i*2, g.chanMinY, g.chanMaxY)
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
