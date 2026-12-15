// Package mapgen builds the zero-CDN, zero-daemon, file://-safe interactive Architecture Map
// (`<git-dir>/loup/map.html`) on top of Layer 3 `internal/layout` and `internal/graph`.
// Layer 5 isolation: never imports sibling Layer 5 packages (view/docs/verify/review/digest) or Layers 6-8.
package mapgen

import (
	"cmp"
	"html"
	"math"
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
	RepoRoot       string
	NoAbsPaths     bool
	IDE            string // vscode | cursor | zed | idea
	Scope          string
	MaxDomains     int
	Graph          *graph.Graph
	BaseGraph      *graph.Graph // Optional base-ref graph for +NEW/-REMOVED diff edges
	Files          []*astcore.FileFacts
	Notes          []model.KBNote
	Rules          []model.RuleSpec
	Config         config.Config
	Codeowners     *gitrepo.Codeowners
	ChangedFiles   []string
	ImpactedTests  []string
	SigDeltas      map[string][]string // file -> ["BEFORE -> AFTER", ...]
	ReworkByDomain map[string]float64  // domain -> 14d rework ratio [0..1]
	BusFactorByDom map[string]int      // domain -> bus factor (>=1)
	HiddenCoChange []CoChangeArc
	Health         *StudioHealth // Optional unified Studio KPIs + tuning proposals (populated by Layer 8)
}

// StudioProposal is a plain serializable tuning proposal card for Lens 3 of map.html.
type StudioProposal struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Evidence string `json:"evidence,omitempty"`
	ApplyCmd string `json:"apply_cmd,omitempty"`
}

// StudioWeekPoint is one weekly ROI bucket for the 8-week sparkline in map.html#metrics.
type StudioWeekPoint struct {
	Week           string  `json:"week"`
	FirstGreenRate float64 `json:"first_green_rate"`
	Sessions       int     `json:"sessions"`
}

// StudioCountItem is a labeled count row (failure taxonomy or suppression pressure).
type StudioCountItem struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

// StudioRuleHealth is one rule telemetry row in map.html#metrics.
type StudioRuleHealth struct {
	RuleID     string `json:"rule_id"`
	Fired      int    `json:"fired"`
	Fixed      int    `json:"fixed"`
	Overridden int    `json:"overridden"`
	Status     string `json:"status,omitempty"`
}

// StudioHealth carries unified offline Studio KPIs and proposals into Layer-5 mapgen without DAG violations.
type StudioHealth struct {
	FirstGreenRate      float64            `json:"first_green_rate,omitempty"`
	TotalSessions       int                `json:"total_sessions,omitempty"`
	MeanTriesToGreen    float64            `json:"mean_tries_to_green,omitempty"`
	OverallReworkRate   float64            `json:"overall_rework_rate,omitempty"`
	ASTCloneRatio       float64            `json:"ast_clone_ratio,omitempty"`
	LoopBreaks          int                `json:"loop_breaks,omitempty"`
	PreCICatches        int                `json:"pre_ci_catches,omitempty"`
	TokensSaved         int                `json:"tokens_saved,omitempty"`
	Digest1ShotRate     float64            `json:"digest_1shot_rate,omitempty"`
	WeeklyTrend         []StudioWeekPoint  `json:"weekly_trend,omitempty"`
	FailureTaxonomy     []StudioCountItem  `json:"failure_taxonomy,omitempty"`
	SuppressionPressure []StudioCountItem  `json:"suppression_pressure,omitempty"`
	RuleHealth          []StudioRuleHealth `json:"rule_health,omitempty"`
	Proposals           []StudioProposal   `json:"proposals,omitempty"`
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
	RepoName          string              `json:"repo_name"`
	RepoRoot          string              `json:"repo_root,omitempty"`
	IDE               string              `json:"ide,omitempty"`
	Scope             string              `json:"scope,omitempty"`
	Width             float64             `json:"width"`
	Height            float64             `json:"height"`
	CollapsedCount    int                 `json:"collapsed_count,omitempty"`
	Nodes             []DomainCard        `json:"nodes"`
	CompositionRoots  []DomainCard        `json:"composition_roots,omitempty"`
	SharedFoundations []DomainCard        `json:"shared_foundations,omitempty"`
	Subsystems        []SubsystemFrame    `json:"subsystems,omitempty"`
	Edges             []layout.LayoutEdge `json:"edges"`
	AllEdges          []layout.LayoutEdge `json:"all_edges"`
	DiffAddedEdges    [][2]string         `json:"diff_added_edges,omitempty"`
	DiffRemovedEdges  [][2]string         `json:"diff_removed_edges,omitempty"`
	ImpactedTests     []string            `json:"impacted_tests,omitempty"`
	Cycles            [][]string          `json:"cycles,omitempty"`
	CoChanges         []CoChangeArc       `json:"co_changes,omitempty"`
	Flows              []FlowTrace         `json:"flows,omitempty"`
	HasDiff            bool                `json:"has_diff,omitempty"`
	SymbolEdgesTrimmed bool                `json:"symbol_edges_trimmed,omitempty"`
	Health             *StudioHealth       `json:"health,omitempty"`
}

// DomainCard merges deterministic Sugiyama geometry with drill-down metadata, KB notes, diff status, and health.
type DomainCard struct {
	ID             string         `json:"id"`
	Label          string         `json:"label"`
	Role           string         `json:"role"`
	Layer          int            `json:"layer"`
	X              float64        `json:"x"`
	Y              float64        `json:"y"`
	W              float64        `json:"w"`
	H              float64        `json:"h"`
	InDegree       int            `json:"in_degree"`
	OutDegree      int            `json:"out_degree"`
	InCycle        bool           `json:"in_cycle,omitempty"`
	FileCount      int            `json:"file_count"`
	TestCount      int            `json:"test_count,omitempty"`
	TotalLOC       int            `json:"total_loc"`
	MaxComplexity  int            `json:"max_complexity,omitempty"`
	MaxNesting     int            `json:"max_nesting,omitempty"`
	CodeHealth     float64        `json:"code_health,omitempty"`
	HealthTier     string         `json:"health_tier,omitempty"`
	BusFactor      int            `json:"bus_factor,omitempty"`
	TruncatedFiles int            `json:"truncated_files,omitempty"`
	ToxicFiles     []string       `json:"toxic_files,omitempty"`
	ReworkRate     float64        `json:"rework_rate,omitempty"`
	Summary        string         `json:"summary,omitempty"`
	Owner          string         `json:"owner,omitempty"`
	DiffStatus     string         `json:"diff_status,omitempty"` // "" | "changed" | "hop1" | "hop2"
	SigDeltas      []string       `json:"sig_deltas,omitempty"`
	Rules          []string       `json:"rules,omitempty"`
	KBNotes        []KBNoteRef    `json:"kb_notes,omitempty"`
	Files          []FileCard     `json:"files,omitempty"`
	InternalEdges  [][2]string    `json:"internal_edges,omitempty"`
	ExtInEdges     [][2]string    `json:"ext_in_edges,omitempty"`
	ExtOutEdges    [][2]string    `json:"ext_out_edges,omitempty"`
	SymbolEdges    []SymbolEdgeIR `json:"symbol_edges,omitempty"`
}

type KBNoteRef struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	File    string `json:"file"`
	Status  string `json:"status"`
	Summary string `json:"summary,omitempty"`
}

type FileCard struct {
	Path       string   `json:"path"`
	Lang       string   `json:"lang"`
	LOC        int      `json:"loc"`
	Exports    int      `json:"exports"`
	Complexity int      `json:"complexity,omitempty"`
	Nesting    int      `json:"nesting,omitempty"`
	CodeHealth float64  `json:"code_health,omitempty"`
	HealthTier string   `json:"health_tier,omitempty"`
	Dependents int      `json:"dependents,omitempty"`
	TopSymbols []string `json:"top_symbols,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	Tables     []string `json:"tables,omitempty"`
	Changed    bool     `json:"changed,omitempty"`
	Oversized  bool     `json:"oversized,omitempty"`
}

type FlowTrace struct {
	ID      string         `json:"id"`
	Label   string         `json:"label"`
	Domains []string       `json:"domains"`
	Steps   []FlowStepEdge `json:"steps,omitempty"`
	Tables  []string       `json:"tables,omitempty"`
}

// BuildIR constructs the complete Sugiyama-laid-out MapIR from indexed graph + repository signals.
func BuildIR(in Input) MapIR {
	if in.Graph == nil {
		return MapIR{RepoName: in.RepoName, Health: in.Health}
	}
	maxDomains := cmp.Or(in.MaxDomains, 40)
	domains, domEdges := in.Graph.DomainEdges()
	if in.Scope != "" {
		domains, domEdges = filterScopeDomains(domains, domEdges, in.Scope)
	}
	if len(domains) == 0 {
		return MapIR{RepoName: in.RepoName, Scope: in.Scope, Health: in.Health}
	}

	domCent := in.Graph.DomainCentrality()
	domSub := domainSubsystemMap(in.Graph, domains)
	inNodes := make([]layout.InputNode, 0, len(domains))
	for _, d := range domains {
		inNodes = append(inNodes, layout.InputNode{ID: d, Label: d, Weight: domCent[d], Subsystem: domSub[d]})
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

	// Group files by domain for Level-1 Drill-Down + compute Layer-2 Code Health & ranked top-12 exports.
	filesByDom := make(map[string][]FileCard)
	testCountByDom := make(map[string]int)
	locByDom := make(map[string]int)
	healthWeightedSum := make(map[string]float64)
	healthWeight := make(map[string]float64)
	maxCompByDom := make(map[string]int)
	maxNestByDom := make(map[string]int)
	toxicByDom := make(map[string][]string)
	sigByDom := make(map[string][]string)
	for _, f := range in.Files {
		if f == nil {
			continue
		}
		d := graph.InferDomain(f.Path)
		if astcore.IsTestFile(f.Path) {
			testCountByDom[d]++
			continue
		}
		fh := astcore.ComputeFileHealth(f)
		type rankedSym struct {
			name    string
			callers int
			line    int
		}
		var expSyms []rankedSym
		for _, s := range f.Symbols {
			if s.Exported {
				callers := len(in.Graph.CallersOfSymbol(f.Path, s.Name))
				expSyms = append(expSyms, rankedSym{name: s.Name, callers: callers, line: s.StartLine})
			}
		}
		slices.SortFunc(expSyms, func(a, b rankedSym) int {
			if c := cmp.Compare(b.callers, a.callers); c != 0 {
				return c
			}
			if c := cmp.Compare(a.line, b.line); c != 0 {
				return c
			}
			return cmp.Compare(a.name, b.name)
		})
		expCount := len(expSyms)
		topN := min(expCount, 12)
		topSyms := make([]string, 0, topN)
		for i := range topN {
			topSyms = append(topSyms, expSyms[i].name)
		}
		if fh.MaxComplexity > maxCompByDom[d] {
			maxCompByDom[d] = fh.MaxComplexity
		}
		if fh.MaxNesting > maxNestByDom[d] {
			maxNestByDom[d] = fh.MaxNesting
		}
		deps := 0
		if fid, ok := in.Graph.FileNodeID(f.Path); ok {
			deps = len(in.Graph.InEdges(fid, model.EdgeImports))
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
		w := float64(max(1, f.LineCount))
		healthWeightedSum[d] += fh.Score * w
		healthWeight[d] += w
		filesByDom[d] = append(filesByDom[d], FileCard{
			Path:       f.Path,
			Lang:       string(f.Lang),
			LOC:        f.LineCount,
			Exports:    expCount,
			Complexity: fh.MaxComplexity,
			Nesting:    fh.MaxNesting,
			CodeHealth: fh.Score,
			HealthTier: fh.Tier,
			Dependents: deps,
			TopSymbols: topSyms,
			Routes:     rts,
			Tables:     tbls,
			Changed:    changedFileSet[f.Path],
			Oversized:  oversized,
		})
		if deltas := in.SigDeltas[f.Path]; len(deltas) > 0 {
			sigByDom[d] = append(sigByDom[d], deltas...)
		}
	}
	symEdgesByDom := buildSymbolEdgesByDomain(in.Graph, in.Scope, changedDomSet, domCent)
	fileCent := in.Graph.FileCentrality()
	for d := range filesByDom {
		slices.SortFunc(filesByDom[d], func(a, b FileCard) int {
			if a.Changed != b.Changed {
				if a.Changed {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(fileCent[b.Path], fileCent[a.Path]); c != 0 {
				return c
			}
			if c := cmp.Compare(b.LOC, a.LOC); c != 0 {
				return c
			}
			return cmp.Compare(a.Path, b.Path)
		})
	}

	// Internal file-level edges & external boundary edges per domain (for Level-1 Drill-Down):
	// Synthesizes intra-domain edges from BOTH file imports AND symbol call/extends edges so
	// Go/Java/C# packages with zero intra-package file imports get rich drill-down call graphs!
	intEdgesByDom := make(map[string][][2]string)
	intEdgeSeen := make(map[string]map[[2]string]bool)
	extInByDom := make(map[string][][2]string)  // [extDomain, localFile]
	extOutByDom := make(map[string][][2]string) // [localFile, extDomain]
	extInSeen := make(map[string]map[[2]string]bool)
	extOutSeen := make(map[string]map[[2]string]bool)
	addIntEdge := func(d, fromFile, toFile string) {
		if fromFile == "" || toFile == "" || fromFile == toFile || astcore.IsTestFile(fromFile) || astcore.IsTestFile(toFile) {
			return
		}
		if intEdgeSeen[d] == nil {
			intEdgeSeen[d] = make(map[[2]string]bool)
		}
		pair := [2]string{fromFile, toFile}
		if !intEdgeSeen[d][pair] {
			intEdgeSeen[d][pair] = true
			intEdgesByDom[d] = append(intEdgesByDom[d], pair)
		}
	}
	addExtEdge := func(fromDom, fromFile, toDom, toFile string) {
		if fromDom == "" || toDom == "" || fromDom == toDom || astcore.IsTestFile(fromFile) || astcore.IsTestFile(toFile) {
			return
		}
		if extOutSeen[fromDom] == nil {
			extOutSeen[fromDom] = make(map[[2]string]bool)
		}
		outP := [2]string{fromFile, toDom}
		if !extOutSeen[fromDom][outP] {
			extOutSeen[fromDom][outP] = true
			extOutByDom[fromDom] = append(extOutByDom[fromDom], outP)
		}
		if extInSeen[toDom] == nil {
			extInSeen[toDom] = make(map[[2]string]bool)
		}
		inP := [2]string{fromDom, toFile}
		if !extInSeen[toDom][inP] {
			extInSeen[toDom][inP] = true
			extInByDom[toDom] = append(extInByDom[toDom], inP)
		}
	}
	for _, e := range in.Graph.Edges {
		u := in.Graph.Nodes[e.From]
		v := in.Graph.Nodes[e.To]
		switch e.Kind {
		case model.EdgeImports, model.EdgeTypeImports:
			if u.Kind != model.NodeFile || v.Kind != model.NodeFile {
				continue
			}
			if u.Domain == v.Domain {
				addIntEdge(u.Domain, u.File, v.File)
			} else {
				addExtEdge(u.Domain, u.File, v.Domain, v.File)
			}
		case model.EdgeCalls, model.EdgeExtends:
			if u.File == "" || v.File == "" || u.File == v.File {
				continue
			}
			du := graph.InferDomain(u.File)
			dv := graph.InferDomain(v.File)
			if du == dv {
				addIntEdge(du, u.File, v.File)
			} else {
				addExtEdge(du, u.File, dv, v.File)
			}
		}
	}

	// Rules & KB notes mapped to domains
	domainFromPattern := func(raw string) string {
		norm := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"), "./")
		isDirGlob := strings.HasSuffix(norm, "/") || strings.HasSuffix(norm, "/**") || strings.HasSuffix(norm, "/*")
		pre := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(norm, "**"), "*"), "/")
		if pre == "" {
			return ""
		}
		if isDirGlob {
			return graph.InferDomain(pre + "/x")
		}
		return graph.InferDomain(pre)
	}
	rulesByDom := make(map[string][]string)
	for _, r := range in.Rules {
		for _, sc := range r.Scope {
			d := domainFromPattern(sc)
			if d == "" {
				continue
			}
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
			if d := domainFromPattern(ap); d != "" {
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
		// Aggregate real metrics for synthetic `other (+N)` collapsed-tail cards so they NEVER render `0 files | 0 LOC`!
		if len(res.CollapsedDomains) > 0 && strings.HasPrefix(ln.Label, "other (+") && len(filesByDom[d]) == 0 {
			var aggFiles []FileCard
			var aggToxic []string
			aggTests, aggLOC, aggMaxC, aggMaxN := 0, 0, 0, 0
			aggHW, aggHS, aggRework := 0.0, 0.0, 0.0
			reworkCnt := 0
			for _, cd := range res.CollapsedDomains {
				aggFiles = append(aggFiles, filesByDom[cd]...)
				aggTests += testCountByDom[cd]
				aggLOC += locByDom[cd]
				aggMaxC = max(aggMaxC, maxCompByDom[cd])
				aggMaxN = max(aggMaxN, maxNestByDom[cd])
				aggToxic = append(aggToxic, toxicByDom[cd]...)
				aggHW += healthWeight[cd]
				aggHS += healthWeightedSum[cd]
				if r, ok := in.ReworkByDomain[cd]; ok {
					aggRework += r
					reworkCnt++
				}
			}
			domHealth := 10.0
			if aggHW > 0 {
				domHealth = math.Round((aggHS/aggHW)*10) / 10
			}
			healthTier := "green"
			if domHealth < 5.0 {
				healthTier = "red"
			} else if domHealth < 8.0 {
				healthTier = "yellow"
			}
			avgRework := 0.0
			if reworkCnt > 0 {
				avgRework = aggRework / float64(reworkCnt)
			}
			trunc := 0
			if len(aggFiles) > 40 {
				trunc = len(aggFiles) - 40
				aggFiles = aggFiles[:40]
			}
			return DomainCard{
				ID:             ln.ID,
				Label:          ln.Label,
				Role:           string(ln.Role),
				Layer:          ln.Layer,
				X:              ln.X,
				Y:              ln.Y,
				W:              ln.W,
				H:              ln.H,
				InDegree:       ln.InDegree,
				OutDegree:      ln.OutDegree,
				InCycle:        ln.InCycle,
				FileCount:      len(aggFiles) + trunc,
				TestCount:      aggTests,
				TotalLOC:       aggLOC,
				MaxComplexity:  aggMaxC,
				MaxNesting:     aggMaxN,
				CodeHealth:     domHealth,
				HealthTier:     healthTier,
				TruncatedFiles: trunc,
				ToxicFiles:     aggToxic,
				ReworkRate:     avgRework,
				Summary:        "Collapsed domains: " + strings.Join(res.CollapsedDomains, ", "),
				Files:          aggFiles,
			}
		}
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
		truncated := 0
		if len(fcs) > 40 {
			truncated = len(fcs) - 40
			fcs = fcs[:40]
		}
		ie := intEdgesByDom[d]
		// Deterministic sort by target centrality/dependents descending, then lexicographic before capping at 60!
		slices.SortFunc(ie, func(a, b [2]string) int {
			if c := cmp.Compare(fileCent[b[1]], fileCent[a[1]]); c != 0 {
				return c
			}
			if c := cmp.Compare(a[0], b[0]); c != 0 {
				return c
			}
			return cmp.Compare(a[1], b[1])
		})
		if len(ie) > 60 {
			ie = ie[:60]
		}
		extIn := extInByDom[d]
		slices.SortFunc(extIn, func(a, b [2]string) int {
			if c := cmp.Compare(fileCent[b[1]], fileCent[a[1]]); c != 0 {
				return c
			}
			if c := cmp.Compare(a[0], b[0]); c != 0 {
				return c
			}
			return cmp.Compare(a[1], b[1])
		})
		if len(extIn) > 24 {
			extIn = extIn[:24]
		}
		extOut := extOutByDom[d]
		slices.SortFunc(extOut, func(a, b [2]string) int {
			if c := cmp.Compare(fileCent[b[0]], fileCent[a[0]]); c != 0 {
				return c
			}
			if c := cmp.Compare(a[0], b[0]); c != 0 {
				return c
			}
			return cmp.Compare(a[1], b[1])
		})
		if len(extOut) > 24 {
			extOut = extOut[:24]
		}
		domHealth := 10.0
		if healthWeight[d] > 0 {
			domHealth = math.Round((healthWeightedSum[d]/healthWeight[d])*10) / 10
		}
		healthTier := "green"
		if domHealth < 5.0 {
			healthTier = "red"
		} else if domHealth < 8.0 {
			healthTier = "yellow"
		}
		return DomainCard{
			ID:             ln.ID,
			Label:          ln.Label,
			Role:           string(ln.Role),
			Layer:          ln.Layer,
			X:              ln.X,
			Y:              ln.Y,
			W:              ln.W,
			H:              ln.H,
			InDegree:       ln.InDegree,
			OutDegree:      ln.OutDegree,
			InCycle:        ln.InCycle,
			FileCount:      len(filesByDom[d]),
			TestCount:      testCountByDom[d],
			TotalLOC:       locByDom[d],
			MaxComplexity:  maxCompByDom[d],
			MaxNesting:     maxNestByDom[d],
			CodeHealth:     domHealth,
			HealthTier:     healthTier,
			BusFactor:      in.BusFactorByDom[d],
			TruncatedFiles: truncated,
			ToxicFiles:     toxicByDom[d],
			ReworkRate:     in.ReworkByDomain[d],
			Summary:        summary,
			Owner:          owner,
			DiffStatus:     diffStatus,
			SigDeltas:      sigByDom[d],
			Rules:          rulesByDom[d],
			KBNotes:        kbByDom[d],
			Files:          fcs,
			InternalEdges:  ie,
			ExtInEdges:     extIn,
			ExtOutEdges:    extOut,
			SymbolEdges:    symEdgesByDom[d],
		}
	}

	cards := make([]DomainCard, len(res.Nodes))
	visibleDoms := make(map[string]bool, len(res.Nodes)+len(res.CompositionRoots)+len(res.SharedFoundations))
	for i, n := range res.Nodes {
		cards[i] = buildCard(n)
		visibleDoms[n.ID] = true
	}
	roots := make([]DomainCard, len(res.CompositionRoots))
	for i, n := range res.CompositionRoots {
		roots[i] = buildCard(n)
		visibleDoms[n.ID] = true
	}
	foundations := make([]DomainCard, len(res.SharedFoundations))
	for i, n := range res.SharedFoundations {
		foundations[i] = buildCard(n)
		visibleDoms[n.ID] = true
	}

	// Build Flow Tracer entries with ordered FlowStepEdge hops.
	flows := buildFlowsForMap(in.Graph, res, 25)
	subsystems := buildSubsystems(in.Graph, res)
	diffAdded, diffRemoved := computeDiffEdges(in.BaseGraph, in.Graph, visibleDoms)
	repoRoot := ""
	if !in.NoAbsPaths && strings.TrimSpace(in.RepoRoot) != "" {
		repoRoot = filepath.ToSlash(strings.TrimSpace(in.RepoRoot))
	}

	return MapIR{
		RepoName:          in.RepoName,
		RepoRoot:          repoRoot,
		IDE:               normalizeIDEScheme(in.IDE),
		Scope:             in.Scope,
		Width:             res.Width,
		Height:            res.Height,
		CollapsedCount:    res.CollapsedCount,
		Nodes:             cards,
		CompositionRoots:  roots,
		SharedFoundations: foundations,
		Subsystems:        subsystems,
		Edges:             res.Edges,
		AllEdges:          res.AllEdges,
		DiffAddedEdges:    diffAdded,
		DiffRemovedEdges:  diffRemoved,
		ImpactedTests:     in.ImpactedTests,
		Cycles:            res.Cycles,
		CoChanges:         in.HiddenCoChange,
		Flows:             flows,
		HasDiff:           len(in.ChangedFiles) > 0,
		Health:            in.Health,
	}
}

// RenderHTML embeds the JSON IR into the self-contained, CSP-hardened, zero-XSS, zero-CDN map.html template.
func RenderHTML(ir MapIR) (string, error) {
	rawJSON, err := capMapIRSize(ir, maxMapIRBytes)
	if err != nil {
		return "", err
	}
	// Go's json.Marshal already escapes <, >, & to \u003c, \u003e, \u0026;
	// additionally escape JS line-separator runes U+2028/U+2029 for strict script-block safety!
	safeJSON := strings.ReplaceAll(string(rawJSON), "\u2028", `\u2028`)
	safeJSON = strings.ReplaceAll(safeJSON, "\u2029", `\u2029`)

	title := html.EscapeString(cmp.Or(ir.RepoName, "Repository"))
	// Single-pass replacement prevents RepoName containing `__LOUP_MAP_JSON__` from hijacking JSON substitution!
	repl := strings.NewReplacer(
		"__LOUP_TITLE__", title,
		"__LOUP_STYLE_CSS__", minifyAssetSafe(embeddedStyleCSS, true),
		"__LOUP_MAP_JSON__", safeJSON,
		"__LOUP_APP_JS__", buildCombinedAppJS(),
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
