package mapgen

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
	"github.com/seaG7/Loup/internal/model"
)

const maxMapIRBytes = 1400 * 1024 // Default JSON cap leaving headroom for HTML/CSS/JS shell inside 1.50 MiB total

// SubsystemFrame groups domains into a collapsible compound container on the Overview canvas.
type SubsystemFrame struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Domains []string `json:"domains"`
}

// SymbolEdgeIR is a Level-2 call/inheritance edge between symbols inside or touching a domain.
type SymbolEdgeIR struct {
	FromFile string `json:"from_file"`
	FromSym  string `json:"from_sym"`
	ToFile   string `json:"to_file"`
	ToSym    string `json:"to_sym"`
	Kind     string `json:"kind"`
}

// FlowStepEdge is one ordered directed hop in a FlowTrace walkthrough.
type FlowStepEdge struct {
	Step  int    `json:"step"`
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

// commonDomainDirPrefix returns the longest shared POSIX directory prefix across all files
// in a domain (e.g. "Assets/Scripts/Gameplay" for a Unity .asmdef domain), or "" if none.
func commonDomainDirPrefix(files []FileCard) string {
	var parts []string
	for _, f := range files {
		p := strings.TrimPrefix(strings.ReplaceAll(f.Path, `\`, "/"), "./")
		dir := path.Dir(p)
		if dir == "." || dir == "/" || dir == "" {
			return ""
		}
		segs := strings.Split(dir, "/")
		if parts == nil {
			parts = segs
			continue
		}
		n := min(len(parts), len(segs))
		k := 0
		for k < n && parts[k] == segs[k] {
			k++
		}
		parts = parts[:k]
		if len(parts) == 0 {
			return ""
		}
	}
	return strings.Join(parts, "/")
}

// normalizeIDEScheme strictly allowlists supported local IDE URI schemes.
func normalizeIDEScheme(ide string) string {
	switch strings.ToLower(strings.TrimSpace(ide)) {
	case "cursor":
		return "cursor"
	case "zed":
		return "zed"
	case "idea", "intellij", "goland", "webstorm":
		return "idea"
	default:
		return "vscode"
	}
}

// buildSymbolEdgesByDomain extracts Level-2 call/inheritance edges for ALL visible domains
// (removing the silent top-8 domain cliff; progressive shedding in capMapIRSize enforces the 1.50 MiB HTML budget).
func buildSymbolEdgesByDomain(g *graph.Graph, scope string, changedDoms map[string]bool, domCent map[string]float64) map[string][]SymbolEdgeIR {
	if g == nil {
		return nil
	}
	allowed := make(map[string]bool, len(domCent))
	if scope != "" {
		sc := strings.Trim(strings.TrimSpace(scope), "/")
		for d := range domCent {
			if d == sc || strings.HasPrefix(d, sc+"/") || strings.HasPrefix(d, sc+".") {
				allowed[d] = true
			}
		}
	} else {
		for d := range domCent {
			allowed[d] = true
		}
	}
	for d := range changedDoms {
		allowed[d] = true
	}

	out := make(map[string][]SymbolEdgeIR)
	seen := make(map[string]map[string]bool)
	for _, e := range g.Edges {
		if e.Kind != model.EdgeCalls && e.Kind != model.EdgeExtends {
			continue
		}
		u := g.Nodes[e.From]
		v := g.Nodes[e.To]
		if u.File == "" || v.File == "" || u.Name == "" || v.Name == "" {
			continue
		}
		if astcore.IsTestFile(u.File) || astcore.IsTestFile(v.File) {
			continue
		}
		du := g.FileDomain(u.File)
		dv := g.FileDomain(v.File)
		kind := "calls"
		if e.Kind == model.EdgeExtends {
			kind = "extends"
		}
		edge := SymbolEdgeIR{
			FromFile: u.File,
			FromSym:  u.Name,
			ToFile:   v.File,
			ToSym:    v.Name,
			Kind:     kind,
		}
		key := u.File + "#" + u.Name + "->" + v.File + "#" + v.Name + ":" + kind
		for _, d := range []string{du, dv} {
			if !allowed[d] {
				continue
			}
			if seen[d] == nil {
				seen[d] = make(map[string]bool)
			}
			if seen[d][key] {
				continue
			}
			seen[d][key] = true
			out[d] = append(out[d], edge)
		}
	}
	for d, list := range out {
		slices.SortFunc(list, func(a, b SymbolEdgeIR) int {
			// Prioritize intra-domain symbol call edges so progressive capping (48 -> 24 -> 12)
			// keeps Level-1 drill-down edges before cross-domain fanout!
			aIntra := g.FileDomain(a.FromFile) == d && g.FileDomain(a.ToFile) == d
			bIntra := g.FileDomain(b.FromFile) == d && g.FileDomain(b.ToFile) == d
			if aIntra != bIntra {
				if aIntra {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(a.FromFile, b.FromFile); c != 0 {
				return c
			}
			if c := cmp.Compare(a.FromSym, b.FromSym); c != 0 {
				return c
			}
			if c := cmp.Compare(a.ToFile, b.ToFile); c != 0 {
				return c
			}
			return cmp.Compare(a.ToSym, b.ToSym)
		})
		if len(list) > 120 {
			list = list[:120]
		}
		out[d] = list
	}
	return out
}

// computeDiffEdges compares baseGraph and headGraph domain edges to surface +NEW and -REMOVED edges.
func computeDiffEdges(baseGraph, headGraph *graph.Graph, visible map[string]bool) (added [][2]string, removed [][2]string) {
	if baseGraph == nil || headGraph == nil {
		return nil, nil
	}
	_, baseEdges := baseGraph.DomainEdges()
	_, headEdges := headGraph.DomainEdges()
	for pair := range headEdges {
		if baseEdges[pair] == 0 && (len(visible) == 0 || (visible[pair[0]] && visible[pair[1]])) {
			added = append(added, pair)
		}
	}
	for pair := range baseEdges {
		if headEdges[pair] == 0 && (len(visible) == 0 || (visible[pair[0]] && visible[pair[1]])) {
			removed = append(removed, pair)
		}
	}
	sortPairs := func(ps [][2]string) {
		slices.SortFunc(ps, func(a, b [2]string) int {
			if c := cmp.Compare(a[0], b[0]); c != 0 {
				return c
			}
			return cmp.Compare(a[1], b[1])
		})
	}
	sortPairs(added)
	sortPairs(removed)
	return added, removed
}

// buildFlowSteps computes ordered FlowStepEdge hops from seed domains along the domain dependency graph.
func buildFlowSteps(seedDoms []string, allowedDoms map[string]bool, domAdj map[string][]string) []FlowStepEdge {
	if len(seedDoms) == 0 {
		return nil
	}
	visited := make(map[string]bool, len(seedDoms))
	q := make([]string, 0, len(seedDoms))
	for _, d := range seedDoms {
		if allowedDoms[d] && !visited[d] {
			visited[d] = true
			q = append(q, d)
		}
	}
	slices.Sort(q)
	var steps []FlowStepEdge
	stepNum := 1
	for len(q) > 0 && len(steps) < 16 {
		var next []string
		for _, u := range q {
			if len(steps) >= 16 {
				break
			}
			for _, v := range domAdj[u] {
				if !allowedDoms[v] || visited[v] {
					continue
				}
				visited[v] = true
				steps = append(steps, FlowStepEdge{
					Step:  stepNum,
					From:  u,
					To:    v,
					Label: path.Base(u) + " -> " + path.Base(v),
				})
				stepNum++
				next = append(next, v)
				if len(steps) >= 16 {
					break
				}
			}
		}
		q = next
	}
	return steps
}

// buildEdgeEvidence collects up to 5 concrete cross-domain imports/calls per domain edge
// (`"from -> to"` -> `["a.go:Foo -> b.go:Bar", ...]`) so clicking any edge in Map Studio v4
// explains *why* the dependency exists!
func buildEdgeEvidence(g *graph.Graph, edges []layout.LayoutEdge) map[string][]string {
	if g == nil || len(edges) == 0 {
		return nil
	}
	want := make(map[[2]string]bool, len(edges))
	for _, e := range edges {
		if e.From != "" && e.To != "" && e.From != e.To {
			want[[2]string{e.From, e.To}] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	type evItem struct {
		priority int // 0 = symbol call/extends, 1 = file import
		label    string
	}
	byPair := make(map[[2]string][]evItem)
	seen := make(map[[2]string]map[string]bool)
	addEv := func(pair [2]string, prio int, lbl string) {
		if !want[pair] || lbl == "" {
			return
		}
		if seen[pair] == nil {
			seen[pair] = make(map[string]bool)
		}
		if seen[pair][lbl] {
			return
		}
		seen[pair][lbl] = true
		byPair[pair] = append(byPair[pair], evItem{priority: prio, label: lbl})
	}
	for _, e := range g.Edges {
		u := g.Nodes[e.From]
		v := g.Nodes[e.To]
		if u.File == "" || v.File == "" || astcore.IsTestFile(u.File) || astcore.IsTestFile(v.File) {
			continue
		}
		switch e.Kind {
		case model.EdgeCalls, model.EdgeExtends:
			du := g.FileDomain(u.File)
			dv := g.FileDomain(v.File)
			if du != "" && dv != "" && du != dv {
				arrow := " -> "
				if e.Kind == model.EdgeExtends {
					arrow = " extends "
				}
				lbl := path.Base(u.File) + ":" + u.Name + arrow + path.Base(v.File) + ":" + v.Name
				addEv([2]string{du, dv}, 0, lbl)
			}
		case model.EdgeImports, model.EdgeTypeImports:
			if u.Kind != model.NodeFile || v.Kind != model.NodeFile {
				continue
			}
			du := u.Domain
			if du == "" {
				du = g.FileDomain(u.File)
			}
			dv := v.Domain
			if dv == "" {
				dv = g.FileDomain(v.File)
			}
			if du != "" && dv != "" && du != dv {
				lbl := u.File + " -> " + v.File
				addEv([2]string{du, dv}, 1, lbl)
			}
		}
	}
	if len(byPair) == 0 {
		return nil
	}
	out := make(map[string][]string, len(byPair))
	for pair, items := range byPair {
		slices.SortFunc(items, func(a, b evItem) int {
			if c := cmp.Compare(a.priority, b.priority); c != 0 {
				return c
			}
			return cmp.Compare(a.label, b.label)
		})
		n := min(len(items), 5)
		list := make([]string, n)
		for i := range n {
			list[i] = items[i].label
		}
		out[pair[0]+" -> "+pair[1]] = list
	}
	return out
}

// estimateMapIRBytes provides an O(N) incremental size estimate so capMapIRSize avoids
// up to 9 redundant full json.Marshal passes on large repositories.
func estimateMapIRBytes(ir *MapIR) int {
	est := 512 + len(ir.RepoName) + len(ir.RepoRoot) + len(ir.DegradedNotice) + len(ir.MetricsCachedFrom)
	est += (len(ir.Edges) + len(ir.AllEdges)) * 120
	est += len(ir.ChangedFiles)*48 + len(ir.ImpactedTests)*48 + len(ir.CoChanges)*110 + len(ir.Flows)*180 + len(ir.Subsystems)*80
	for k, evs := range ir.EdgeEvidence {
		est += len(k) + 16
		for _, s := range evs {
			est += len(s) + 6
		}
	}
	countCards := func(cards []DomainCard) {
		for i := range cards {
			c := &cards[i]
			est += 220 + len(c.ID) + len(c.Label) + len(c.Summary) + len(c.Owner)
			est += len(c.SymbolEdges) * 105
			est += len(c.InternalEdges)*64 + len(c.ExtInEdges)*56 + len(c.ExtOutEdges)*56
			est += len(c.KBNotes)*96 + len(c.SigDeltas)*64 + len(c.Rules)*24
			for j := range c.Files {
				f := &c.Files[j]
				est += 110 + len(f.Path) + len(f.TopSymbols)*20 + len(f.Routes)*28 + len(f.Tables)*16
			}
		}
	}
	countCards(ir.Nodes)
	countCards(ir.CompositionRoots)
	countCards(ir.SharedFoundations)
	if ir.Health != nil {
		est += 1024 + len(ir.Health.RuleHealth)*96 + len(ir.Health.WeeklyTrend)*64
	}
	return est
}

// capMapIRSize enforces the strict map JSON payload cap via deterministic incremental shedding
// (estimating bytes before marshaling to avoid repeated full json.Marshal passes) and sets
// an explicit DegradedNotice whenever detail is shed.
func capMapIRSize(ir MapIR, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = maxMapIRBytes
	}
	if estimateMapIRBytes(&ir) <= maxBytes*3/2 {
		raw, err := json.Marshal(ir)
		if err != nil {
			return nil, fmt.Errorf("marshal map IR: %w", err)
		}
		if len(raw) <= maxBytes {
			return raw, nil
		}
	}

	// Copy card slices before progressive mutation so caller's slices are untouched.
	cloneCards := func(src []DomainCard) []DomainCard {
		dst := make([]DomainCard, len(src))
		copy(dst, src)
		return dst
	}
	ir.Nodes = cloneCards(ir.Nodes)
	ir.CompositionRoots = cloneCards(ir.CompositionRoots)
	ir.SharedFoundations = cloneCards(ir.SharedFoundations)

	allCardSlices := func() [][]DomainCard {
		return [][]DomainCard{ir.Nodes, ir.CompositionRoots, ir.SharedFoundations}
	}
	tryMarshalIfFits := func() ([]byte, bool, error) {
		if estimateMapIRBytes(&ir) > maxBytes*3/2 {
			return nil, false, nil
		}
		raw, err := json.Marshal(ir)
		if err != nil {
			return nil, false, fmt.Errorf("marshal map IR: %w", err)
		}
		return raw, len(raw) <= maxBytes, nil
	}

	// Stage 1: progressively trim SymbolEdges (48 -> 24 -> 12 -> untouched-only -> all).
	for _, capN := range []int{48, 24, 12} {
		trimmedAny := false
		for _, sl := range allCardSlices() {
			for i := range sl {
				if len(sl[i].SymbolEdges) > capN {
					sl[i].SymbolEdges = sl[i].SymbolEdges[:capN]
					ir.SymbolEdgesTrimmed = true
					trimmedAny = true
				}
			}
		}
		if trimmedAny {
			ir.DegradedNotice = fmt.Sprintf("Trimmed symbol call edges (cap %d/domain) to stay within offline size budget.", capN)
			if raw, ok, err := tryMarshalIfFits(); err != nil || ok {
				return raw, err
			}
		}
	}
	for _, sl := range allCardSlices() {
		for i := range sl {
			if sl[i].DiffStatus == "" && len(sl[i].SymbolEdges) > 0 {
				sl[i].SymbolEdges = nil
				ir.SymbolEdgesTrimmed = true
			}
		}
	}
	if ir.SymbolEdgesTrimmed {
		ir.DegradedNotice = "Omitted untouched-domain symbol call edges to stay within offline size budget."
	}
	if raw, ok, err := tryMarshalIfFits(); err != nil || ok {
		return raw, err
	}
	for _, sl := range allCardSlices() {
		for i := range sl {
			if len(sl[i].SymbolEdges) > 0 {
				sl[i].SymbolEdges = nil
				ir.SymbolEdgesTrimmed = true
			}
		}
	}
	if ir.SymbolEdgesTrimmed {
		ir.DegradedNotice = "Omitted symbol call edges to stay within offline size budget."
	}
	if raw, ok, err := tryMarshalIfFits(); err != nil || ok {
		return raw, err
	}

	// Stage 2: trim TopSymbols & cap Files to top 15 + InternalEdges to 25 + EdgeEvidence to 2.
	if len(ir.EdgeEvidence) > 0 {
		trimmedEv := make(map[string][]string, len(ir.EdgeEvidence))
		for k, v := range ir.EdgeEvidence {
			trimmedEv[k] = v[:min(len(v), 2)]
		}
		ir.EdgeEvidence = trimmedEv
	}
	for _, sl := range allCardSlices() {
		for i := range sl {
			if len(sl[i].InternalEdges) > 25 {
				sl[i].InternalEdges = sl[i].InternalEdges[:25]
			}
			if len(sl[i].Files) > 15 {
				sl[i].TruncatedFiles += len(sl[i].Files) - 15
				fc := make([]FileCard, 15)
				copy(fc, sl[i].Files[:15])
				sl[i].Files = fc
			} else if len(sl[i].Files) > 0 {
				fc := make([]FileCard, len(sl[i].Files))
				copy(fc, sl[i].Files)
				sl[i].Files = fc
			}
			for j := range sl[i].Files {
				if len(sl[i].Files[j].TopSymbols) > 4 {
					sl[i].Files[j].TopSymbols = sl[i].Files[j].TopSymbols[:4]
				}
				if len(sl[i].Files[j].TopSymbolLines) > 4 {
					sl[i].Files[j].TopSymbolLines = sl[i].Files[j].TopSymbolLines[:4]
				}
			}
		}
	}
	ir.DegradedNotice = "Trimmed file lists (top 15/domain) and symbol previews to stay within offline size budget."
	if raw, ok, err := tryMarshalIfFits(); err != nil || ok {
		return raw, err
	}

	// Stage 3: shed remaining file detail, EdgeEvidence & KB summaries.
	ir.EdgeEvidence = nil
	for _, sl := range allCardSlices() {
		for i := range sl {
			sl[i].InternalEdges = nil
			for j := range sl[i].Files {
				sl[i].Files[j].TopSymbols = nil
				sl[i].Files[j].TopSymbolLines = nil
				sl[i].Files[j].Routes = nil
				sl[i].Files[j].Tables = nil
			}
			if len(sl[i].Files) > 8 {
				sl[i].TruncatedFiles += len(sl[i].Files) - 8
				sl[i].Files = sl[i].Files[:8]
			}
			if len(sl[i].KBNotes) > 0 {
				notes := make([]KBNoteRef, len(sl[i].KBNotes))
				copy(notes, sl[i].KBNotes)
				for j := range notes {
					notes[j].Summary = ""
				}
				sl[i].KBNotes = notes
			}
		}
	}
	ir.DegradedNotice = "Trimmed edge evidence, drill-down edges, and file metadata to stay within offline size budget."
	if raw, ok, err := tryMarshalIfFits(); err != nil || ok {
		return raw, err
	}

	// Stage 4: shed non-essential metadata slices (remaining Files, KBNotes, SigDeltas, Rules, Flows, CoChanges).
	ir.ImpactedTests = nil
	ir.CoChanges = nil
	ir.Flows = nil
	ir.Subsystems = nil
	for _, sl := range allCardSlices() {
		for i := range sl {
			sl[i].TruncatedFiles += len(sl[i].Files)
			sl[i].Files = nil
			sl[i].ExtInEdges = nil
			sl[i].ExtOutEdges = nil
			sl[i].CollapsedDomains = nil
			sl[i].KBNotes = nil
			sl[i].SigDeltas = nil
			sl[i].Rules = nil
			sl[i].Summary = ""
		}
	}
	ir.DegradedNotice = "Domain-only overview mode: drill-down files and flows shed to fit offline size budget."
	if raw, ok, err := tryMarshalIfFits(); err != nil || ok {
		return raw, err
	}

	// Stage 5: drop transitive/non-primary edges from AllEdges, ChangedFiles & Health detail.
	ir.AllEdges = slices.Clone(ir.Edges)
	ir.DiffAddedEdges = nil
	ir.DiffRemovedEdges = nil
	ir.ChangedFiles = nil
	ir.Health = nil
	ir.DegradedNotice = "Minimal overview mode: transitive edges and metrics shed to fit offline size budget."
	if raw, ok, err := tryMarshalIfFits(); err != nil || ok {
		return raw, err
	}

	// Stage 6: simplify edge polylines to 2 endpoints, then cap edges if still over budget.
	simplifyEdges := func(es []layout.LayoutEdge) []layout.LayoutEdge {
		cp := slices.Clone(es)
		for i := range cp {
			if len(cp[i].Points) > 2 {
				cp[i].Points = [][2]float64{cp[i].Points[0], cp[i].Points[len(cp[i].Points)-1]}
			}
		}
		return cp
	}
	ir.Edges = simplifyEdges(ir.Edges)
	ir.AllEdges = ir.Edges
	ir.DegradedNotice = "Simplified edge geometry to fit offline size budget."
	raw, err := json.Marshal(ir)
	if err != nil {
		return nil, fmt.Errorf("marshal capped map IR: %w", err)
	}
	if len(raw) > maxBytes {
		ir.Edges = nil
		ir.AllEdges = nil
		ir.DegradedNotice = "Node-only fallback: edges omitted to fit offline size budget."
		raw, err = json.Marshal(ir)
		if err != nil {
			return nil, fmt.Errorf("marshal minimal map IR: %w", err)
		}
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("map IR (%d bytes) exceeds hard cap %d bytes even after progressive shedding", len(raw), maxBytes)
	}
	return raw, nil
}

func buildFlowsForMap(g *graph.Graph, res layout.Result, limit int) []FlowTrace {
	var routes []model.Node
	for _, n := range g.Nodes {
		if n.Kind == model.NodeRoute {
			routes = append(routes, n)
		}
	}
	slices.SortFunc(routes, func(a, b model.Node) int { return cmp.Compare(a.Name, b.Name) })
	if len(routes) > limit {
		routes = routes[:limit]
	}

	// Build call-weighted domain transitions & file-level call adjacency so Flow Tracer
	// follows real execution call chains (EdgeCalls prioritized over raw EdgeImports, never blind alphabetical BFS!).
	callFileOut := make(map[uint32]map[uint32]int)
	callDomWeight := make(map[[2]string]int)
	for _, e := range g.Edges {
		if e.Kind != model.EdgeCalls && e.Kind != model.EdgeExtends {
			continue
		}
		u := g.Nodes[e.From]
		v := g.Nodes[e.To]
		if u.File == "" || v.File == "" || astcore.IsTestFile(u.File) || astcore.IsTestFile(v.File) {
			continue
		}
		ufid, okU := g.FileNodeID(u.File)
		vfid, okV := g.FileNodeID(v.File)
		if !okU || !okV || ufid == vfid {
			continue
		}
		if callFileOut[ufid] == nil {
			callFileOut[ufid] = make(map[uint32]int)
		}
		callFileOut[ufid][vfid]++
		du := g.Nodes[ufid].Domain
		dv := g.Nodes[vfid].Domain
		if du != "" && dv != "" && du != dv {
			callDomWeight[[2]string{du, dv}]++
		}
	}
	domCent := g.DomainCentrality()
	domAdj := make(map[string][]string)
	for _, e := range res.AllEdges {
		if e.From != "" && e.To != "" && e.From != e.To && !slices.Contains(domAdj[e.From], e.To) {
			domAdj[e.From] = append(domAdj[e.From], e.To)
		}
	}
	for d := range domAdj {
		slices.SortFunc(domAdj[d], func(a, b string) int {
			wa := callDomWeight[[2]string{d, a}]
			wb := callDomWeight[[2]string{d, b}]
			if c := cmp.Compare(wb, wa); c != 0 {
				return c
			}
			if c := cmp.Compare(domCent[b], domCent[a]); c != 0 {
				return c
			}
			return cmp.Compare(a, b)
		})
	}

	traceFromFiles := func(seeds []uint32) ([]string, []string, []FlowStepEdge) {
		doms := make(map[string]bool)
		tbls := make(map[string]bool)
		visited := make(map[uint32]bool, len(seeds))
		var seedDoms []string
		var q []uint32
		for _, fid := range seeds {
			if !visited[fid] {
				visited[fid] = true
				q = append(q, fid)
				if d := g.Nodes[fid].Domain; d != "" && !slices.Contains(seedDoms, d) {
					seedDoms = append(seedDoms, d)
				}
			}
		}
		hops := 0
		for len(q) > 0 && hops < 3 {
			var next []uint32
			for _, u := range q {
				un := g.Nodes[u]
				if un.Domain != "" {
					doms[un.Domain] = true
				}
				for _, e := range g.OutEdges(u, model.EdgeQueries) {
					if g.Nodes[e.To].Kind == model.NodeTable {
						tbls[g.Nodes[e.To].Name] = true
					}
				}
				// Prefer real EdgeCalls file targets first, falling back to EdgeImports when no unvisited call targets exist.
				addedFromCalls := 0
				if callTargets := callFileOut[u]; len(callTargets) > 0 {
					type tgt struct {
						id uint32
						w  int
					}
					ranked := make([]tgt, 0, len(callTargets))
					for vid, w := range callTargets {
						ranked = append(ranked, tgt{id: vid, w: w})
					}
					slices.SortFunc(ranked, func(a, b tgt) int {
						if c := cmp.Compare(b.w, a.w); c != 0 {
							return c
						}
						return cmp.Compare(g.Nodes[a.id].File, g.Nodes[b.id].File)
					})
					for _, t := range ranked {
						if !visited[t.id] {
							visited[t.id] = true
							next = append(next, t.id)
							addedFromCalls++
						}
					}
				}
				if addedFromCalls == 0 {
					for _, e := range g.OutEdges(u, model.EdgeImports) {
						if g.Nodes[e.To].Kind == model.NodeFile && !visited[e.To] {
							visited[e.To] = true
							next = append(next, e.To)
						}
					}
				}
			}
			q = next
			hops++
		}
		domList := make([]string, 0, len(doms))
		for d := range doms {
			domList = append(domList, d)
		}
		slices.Sort(domList)
		tblList := make([]string, 0, len(tbls))
		for tb := range tbls {
			tblList = append(tblList, tb)
		}
		slices.Sort(tblList)
		steps := buildFlowSteps(seedDoms, doms, domAdj)
		return domList, tblList, steps
	}

	var out []FlowTrace
	for _, rn := range routes {
		var seeds []uint32
		if rn.File != "" {
			if fid, ok := g.FileNodeID(rn.File); ok {
				seeds = append(seeds, fid)
			}
		}
		for _, e := range g.OutEdges(rn.ID, model.EdgeHandles) {
			if g.Nodes[e.To].Kind == model.NodeFile {
				seeds = append(seeds, e.To)
			}
		}
		domList, tblList, steps := traceFromFiles(seeds)
		if len(domList) > 0 {
			out = append(out, FlowTrace{
				ID:      rn.CanonicalID,
				Label:   rn.Name,
				Domains: domList,
				Steps:   steps,
				Tables:  tblList,
			})
		}
	}
	if len(out) > 0 {
		return out
	}

	var entryDoms []string
	seenDom := make(map[string]bool)
	for _, r := range res.CompositionRoots {
		if !seenDom[r.ID] {
			seenDom[r.ID] = true
			entryDoms = append(entryDoms, r.ID)
		}
	}
	for _, n := range res.Nodes {
		if (n.Layer == 0 || strings.HasPrefix(n.ID, "cmd/")) && n.OutDegree > 0 && !seenDom[n.ID] {
			seenDom[n.ID] = true
			entryDoms = append(entryDoms, n.ID)
		}
	}
	slices.Sort(entryDoms)
	if len(entryDoms) > limit {
		entryDoms = entryDoms[:limit]
	}

	filesInDom := make(map[string][]uint32)
	for _, n := range g.Nodes {
		if n.Kind == model.NodeFile && !astcore.IsTestFile(n.File) && seenDom[n.Domain] {
			filesInDom[n.Domain] = append(filesInDom[n.Domain], n.ID)
		}
	}
	for _, d := range entryDoms {
		domList, tblList, steps := traceFromFiles(filesInDom[d])
		if len(domList) >= 2 {
			out = append(out, FlowTrace{
				ID:      "entry:" + d,
				Label:   "entry: " + d,
				Domains: domList,
				Steps:   steps,
				Tables:  tblList,
			})
		}
	}
	return out
}
