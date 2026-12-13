// Package mapgen builds the zero-CDN, zero-daemon, file://-safe interactive Architecture Map
// (`<git-dir>/loup/map.html`) on top of Layer 3 `internal/layout` and `internal/graph`.
// Layer 5 isolation: never imports sibling Layer 5 packages (view/docs/verify/review/digest) or Layers 6-8.
package mapgen

import (
	"cmp"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/layout"
	"github.com/seaG7/Loup/internal/model"
)

// Input carries pre-computed repository signals assembled by Layer 8 `cmd/loup`
// so `internal/mapgen` stays strictly isolated from analytics/review/verify!
type Input struct {
	RepoName       string
	Scope          string
	MaxDomains     int
	Graph          *graph.Graph
	Files          []*astcore.FileFacts
	Notes          []model.KBNote
	Rules          []model.RuleSpec
	Config         config.Config
	Codeowners     *gitrepo.Codeowners
	ChangedFiles   []string
	SigDeltas      map[string][]string // file -> ["BEFORE -> AFTER", ...]
	ReworkByDomain map[string]float64  // domain -> 14d rework ratio [0..1]
	HiddenCoChange []CoChangeArc
}

// CoChangeArc is a non-import temporal coupling pair shown on the Health & Hotspots lens.
type CoChangeArc struct {
	FromDomain string  `json:"from"`
	ToDomain   string  `json:"to"`
	FileA      string  `json:"file_a"`
	FileB      string  `json:"file_b"`
	Prob       float64 `json:"prob"`
	Lift       float64 `json:"lift"`
}

// MapIR is the compact JSON payload embedded inside map.html (strictly json.Marshal-escaped).
type MapIR struct {
	RepoName          string               `json:"repo_name"`
	Scope             string               `json:"scope,omitempty"`
	Width             float64              `json:"width"`
	Height            float64              `json:"height"`
	CollapsedCount    int                  `json:"collapsed_count,omitempty"`
	Nodes             []DomainCard         `json:"nodes"`
	CompositionRoots  []DomainCard         `json:"composition_roots,omitempty"`
	SharedFoundations []DomainCard         `json:"shared_foundations,omitempty"`
	Edges             []layout.LayoutEdge  `json:"edges"`
	AllEdges          []layout.LayoutEdge  `json:"all_edges"`
	Cycles            [][]string           `json:"cycles,omitempty"`
	CoChanges         []CoChangeArc        `json:"co_changes,omitempty"`
	Flows             []FlowTrace          `json:"flows,omitempty"`
	HasDiff           bool                 `json:"has_diff,omitempty"`
}

// DomainCard merges deterministic Sugiyama geometry with drill-down metadata, KB notes, diff status, and health.
type DomainCard struct {
	ID            string         `json:"id"`
	Label         string         `json:"label"`
	Role          string         `json:"role"`
	Layer         int            `json:"layer"`
	X             float64        `json:"x"`
	Y             float64        `json:"y"`
	W             float64        `json:"w"`
	H             float64        `json:"h"`
	InDegree      int            `json:"in_degree"`
	OutDegree     int            `json:"out_degree"`
	InCycle       bool           `json:"in_cycle,omitempty"`
	FileCount     int            `json:"file_count"`
	TotalLOC      int            `json:"total_loc"`
	ToxicFiles    []string       `json:"toxic_files,omitempty"`
	ReworkRate    float64        `json:"rework_rate,omitempty"`
	Summary       string         `json:"summary,omitempty"`
	Owner         string         `json:"owner,omitempty"`
	DiffStatus    string         `json:"diff_status,omitempty"` // "" | "changed" | "hop1" | "hop2"
	SigDeltas     []string       `json:"sig_deltas,omitempty"`
	Rules         []string       `json:"rules,omitempty"`
	KBNotes       []KBNoteRef    `json:"kb_notes,omitempty"`
	Files         []FileCard     `json:"files,omitempty"`
	InternalEdges [][2]string    `json:"internal_edges,omitempty"`
}

type KBNoteRef struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	File    string `json:"file"`
	Status  string `json:"status"`
	Summary string `json:"summary,omitempty"`
}

type FileCard struct {
	Path      string   `json:"path"`
	Lang      string   `json:"lang"`
	LOC       int      `json:"loc"`
	Exports   int      `json:"exports"`
	Routes    []string `json:"routes,omitempty"`
	Tables    []string `json:"tables,omitempty"`
	Changed   bool     `json:"changed,omitempty"`
	Oversized bool     `json:"oversized,omitempty"`
}

type FlowTrace struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Domains []string `json:"domains"`
	Tables  []string `json:"tables,omitempty"`
}

// BuildIR constructs the complete Sugiyama-laid-out MapIR from indexed graph + repository signals.
func BuildIR(in Input) MapIR {
	if in.Graph == nil {
		return MapIR{RepoName: in.RepoName}
	}
	maxDomains := cmp.Or(in.MaxDomains, 40)
	domains, domEdges := in.Graph.DomainEdges()
	if in.Scope != "" {
		domains, domEdges = filterScopeDomains(domains, domEdges, in.Scope)
	}
	if len(domains) == 0 {
		return MapIR{RepoName: in.RepoName, Scope: in.Scope}
	}

	domCent := in.Graph.DomainCentrality()
	inNodes := make([]layout.InputNode, 0, len(domains))
	for _, d := range domains {
		inNodes = append(inNodes, layout.InputNode{ID: d, Label: d, Weight: domCent[d]})
	}
	inEdges := make([]layout.InputEdge, 0, len(domEdges))
	for pair, w := range domEdges {
		inEdges = append(inEdges, layout.InputEdge{From: pair[0], To: pair[1], Weight: w})
	}
	res := layout.Compute(inNodes, inEdges, layout.Options{
		MaxDomains: maxDomains,
		MaxPerRow:  5,
	})

	// Diff & Blast Radius domain classification
	changedFileSet := make(map[string]bool, len(in.ChangedFiles))
	changedDomSet := make(map[string]bool)
	for _, f := range in.ChangedFiles {
		nf := strings.ReplaceAll(filepath.ToSlash(f), `\`, "/")
		changedFileSet[nf] = true
		changedDomSet[graph.InferDomain(nf)] = true
	}
	hop1DomSet := make(map[string]bool)
	hop2DomSet := make(map[string]bool)
	if len(in.ChangedFiles) > 0 {
		for _, f := range in.Graph.BlastRadius(in.ChangedFiles, 1) {
			d := graph.InferDomain(f)
			if !changedDomSet[d] {
				hop1DomSet[d] = true
			}
		}
		for _, f := range in.Graph.BlastRadius(in.ChangedFiles, 2) {
			d := graph.InferDomain(f)
			if !changedDomSet[d] && !hop1DomSet[d] {
				hop2DomSet[d] = true
			}
		}
	}

	// Group files by domain for Level-1 Drill-Down
	filesByDom := make(map[string][]FileCard)
	locByDom := make(map[string]int)
	toxicByDom := make(map[string][]string)
	sigByDom := make(map[string][]string)
	for _, f := range in.Files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		d := graph.InferDomain(f.Path)
		expCount := 0
		for _, s := range f.Symbols {
			if s.Exported {
				expCount++
			}
		}
		var rts, tbls []string
		for _, r := range f.Routes {
			rts = append(rts, strings.TrimSpace(r.Method+" "+r.Path))
		}
		for _, tb := range f.Tables {
			tbls = append(tbls, tb.Name)
		}
		oversized := f.LineCount > 800
		if oversized {
			toxicByDom[d] = append(toxicByDom[d], f.Path)
		}
		locByDom[d] += f.LineCount
		filesByDom[d] = append(filesByDom[d], FileCard{
			Path:      f.Path,
			Lang:      string(f.Lang),
			LOC:       f.LineCount,
			Exports:   expCount,
			Routes:    rts,
			Tables:    tbls,
			Changed:   changedFileSet[f.Path],
			Oversized: oversized,
		})
		if deltas := in.SigDeltas[f.Path]; len(deltas) > 0 {
			sigByDom[d] = append(sigByDom[d], deltas...)
		}
	}
	for d := range filesByDom {
		slices.SortFunc(filesByDom[d], func(a, b FileCard) int {
			if c := cmp.Compare(b.LOC, a.LOC); c != 0 {
				return c
			}
			return cmp.Compare(a.Path, b.Path)
		})
	}

	// Internal file-level edges per domain (for Level-1 Drill-Down)
	intEdgesByDom := make(map[string][][2]string)
	intEdgeSeen := make(map[string]map[[2]string]bool)
	for _, e := range in.Graph.Edges {
		if e.Kind != model.EdgeImports {
			continue
		}
		u := in.Graph.Nodes[e.From]
		v := in.Graph.Nodes[e.To]
		if u.Kind != model.NodeFile || v.Kind != model.NodeFile || u.Domain != v.Domain || u.File == v.File {
			continue
		}
		if astcore.IsTestFile(u.File) || astcore.IsTestFile(v.File) {
			continue
		}
		d := u.Domain
		if intEdgeSeen[d] == nil {
			intEdgeSeen[d] = make(map[[2]string]bool)
		}
		pair := [2]string{u.File, v.File}
		if !intEdgeSeen[d][pair] {
			intEdgeSeen[d][pair] = true
			intEdgesByDom[d] = append(intEdgesByDom[d], pair)
		}
	}

	// Rules & KB notes mapped to domains
	rulesByDom := make(map[string][]string)
	for _, r := range in.Rules {
		for _, sc := range r.Scope {
			pre := strings.TrimSuffix(strings.TrimSuffix(strings.ReplaceAll(sc, `\`, "/"), "**"), "/")
			if pre == "" {
				continue
			}
			d := graph.InferDomain(pre + "/x")
			if !slices.Contains(rulesByDom[d], r.ID) {
				rulesByDom[d] = append(rulesByDom[d], r.ID)
			}
		}
	}
	kbByDom := make(map[string][]KBNoteRef)
	for _, n := range in.Notes {
		ref := KBNoteRef{ID: n.ID, Title: n.Title, File: n.File, Status: n.Status, Summary: n.Summary}
		seenD := make(map[string]bool)
		for _, ap := range n.AppliesPaths {
			pre := strings.TrimSuffix(strings.TrimSuffix(strings.ReplaceAll(ap, `\`, "/"), "**"), "/")
			if pre != "" {
				d := graph.InferDomain(pre + "/x")
				if !seenD[d] {
					seenD[d] = true
					kbByDom[d] = append(kbByDom[d], ref)
				}
			}
		}
		for _, as := range n.AppliesSyms {
			if fp, _, ok := strings.Cut(as, "#"); ok {
				d := graph.InferDomain(fp)
				if !seenD[d] {
					seenD[d] = true
					kbByDom[d] = append(kbByDom[d], ref)
				}
			}
		}
	}

	buildCard := func(ln layout.LayoutNode) DomainCard {
		d := ln.ID
		diffStatus := ""
		switch {
		case changedDomSet[d]:
			diffStatus = "changed"
		case hop1DomSet[d]:
			diffStatus = "hop1"
		case hop2DomSet[d]:
			diffStatus = "hop2"
		}
		owner := ""
		summary := ""
		if meta, ok := in.Config.Domains[d]; ok {
			summary = meta.Summary
			owner = meta.Owner
		}
		if owner == "" && in.Codeowners != nil {
			if owners := in.Codeowners.OwnersFor(d + "/x"); len(owners) > 0 {
				owner = strings.Join(owners, ", ")
			}
		}
		fcs := filesByDom[d]
		if len(fcs) > 40 {
			fcs = fcs[:40]
		}
		ie := intEdgesByDom[d]
		if len(ie) > 60 {
			ie = ie[:60]
		}
		return DomainCard{
			ID:            ln.ID,
			Label:         ln.Label,
			Role:          string(ln.Role),
			Layer:         ln.Layer,
			X:             ln.X,
			Y:             ln.Y,
			W:             ln.W,
			H:             ln.H,
			InDegree:      ln.InDegree,
			OutDegree:     ln.OutDegree,
			InCycle:       ln.InCycle,
			FileCount:     len(filesByDom[d]),
			TotalLOC:      locByDom[d],
			ToxicFiles:    toxicByDom[d],
			ReworkRate:    in.ReworkByDomain[d],
			Summary:       summary,
			Owner:         owner,
			DiffStatus:    diffStatus,
			SigDeltas:     sigByDom[d],
			Rules:         rulesByDom[d],
			KBNotes:       kbByDom[d],
			Files:         fcs,
			InternalEdges: ie,
		}
	}

	cards := make([]DomainCard, len(res.Nodes))
	for i, n := range res.Nodes {
		cards[i] = buildCard(n)
	}
	roots := make([]DomainCard, len(res.CompositionRoots))
	for i, n := range res.CompositionRoots {
		roots[i] = buildCard(n)
	}
	foundations := make([]DomainCard, len(res.SharedFoundations))
	for i, n := range res.SharedFoundations {
		foundations[i] = buildCard(n)
	}

	// Build Flow Tracer entries from indexed HTTP/CLI routes (capped at <= 25 flows)
	flows := buildFlowsForMap(in.Graph, 25)

	return MapIR{
		RepoName:          in.RepoName,
		Scope:             in.Scope,
		Width:             res.Width,
		Height:            res.Height,
		CollapsedCount:    res.CollapsedCount,
		Nodes:             cards,
		CompositionRoots:  roots,
		SharedFoundations: foundations,
		Edges:             res.Edges,
		AllEdges:          res.AllEdges,
		Cycles:            res.Cycles,
		CoChanges:         in.HiddenCoChange,
		Flows:             flows,
		HasDiff:           len(in.ChangedFiles) > 0,
	}
}

func buildFlowsForMap(g *graph.Graph, limit int) []FlowTrace {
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

	var out []FlowTrace
	for _, rn := range routes {
		doms := make(map[string]bool)
		tbls := make(map[string]bool)
		var q []uint32
		visited := make(map[uint32]bool)
		if rn.File != "" {
			if fid, ok := g.FileNodeID(rn.File); ok {
				visited[fid] = true
				q = append(q, fid)
			}
		}
		for _, e := range g.OutEdges(rn.ID, model.EdgeHandles) {
			if g.Nodes[e.To].Kind == model.NodeFile && !visited[e.To] {
				visited[e.To] = true
				q = append(q, e.To)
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
				for _, e := range g.OutEdges(u, model.EdgeImports) {
					if g.Nodes[e.To].Kind == model.NodeFile && !visited[e.To] {
						visited[e.To] = true
						next = append(next, e.To)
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
		if len(domList) > 0 {
			out = append(out, FlowTrace{
				ID:      rn.CanonicalID,
				Label:   rn.Name,
				Domains: domList,
				Tables:  tblList,
			})
		}
	}
	return out
}

func filterScopeDomains(domains []string, edges map[[2]string]int, scope string) ([]string, map[[2]string]int) {
	scope = strings.Trim(strings.TrimSpace(scope), "/")
	inScope := make(map[string]bool)
	keep := make(map[string]bool)
	for _, d := range domains {
		if d == scope || strings.HasPrefix(d, scope+"/") {
			inScope[d] = true
			keep[d] = true
		}
	}
	for pair := range edges {
		if inScope[pair[0]] {
			keep[pair[1]] = true
		}
		if inScope[pair[1]] {
			keep[pair[0]] = true
		}
	}
	var outD []string
	for _, d := range domains {
		if keep[d] {
			outD = append(outD, d)
		}
	}
	outE := make(map[[2]string]int)
	for pair, w := range edges {
		if keep[pair[0]] && keep[pair[1]] {
			outE[pair] = w
		}
	}
	return outD, outE
}

// RenderHTML embeds the JSON IR into the self-contained, CSP-hardened, zero-XSS, zero-CDN map.html template.
func RenderHTML(ir MapIR) (string, error) {
	rawJSON, err := json.Marshal(ir)
	if err != nil {
		return "", fmt.Errorf("marshal map IR: %w", err)
	}
	// Go's json.Marshal already escapes <, >, & to \u003c, \u003e, \u0026;
	// additionally escape JS line-separator runes U+2028/U+2029 for strict script-block safety!
	safeJSON := strings.ReplaceAll(string(rawJSON), "\u2028", `\u2028`)
	safeJSON = strings.ReplaceAll(safeJSON, "\u2029", `\u2029`)

	title := html.EscapeString(cmp.Or(ir.RepoName, "Repository"))
	// Single-pass replacement prevents RepoName containing `__LOUP_MAP_JSON__` from hijacking JSON substitution!
	repl := strings.NewReplacer(
		"__LOUP_TITLE__", title,
		"__LOUP_MAP_JSON__", safeJSON,
	)
	return repl.Replace(mapHTMLTemplate), nil
}

// WriteFile renders and atomically writes the standalone offline map HTML to outPath.
func WriteFile(outPath string, ir MapIR) error {
	page, err := RenderHTML(ir)
	if err != nil {
		return err
	}
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "map-*.html.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.WriteString(page); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	var lastErr error
	for range 5 {
		if err := os.Rename(tmp, outPath); err == nil {
			return nil
		} else {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return lastErr
}
