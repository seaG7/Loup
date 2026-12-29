package review

import (
	"bytes"
	"cmp"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// Bucket classifies a changed file for deterministic human/AI review triage.
type Bucket string

const (
	BucketContract   Bucket = "contract_security" // Exported signatures, routes, schemas, security findings
	BucketCoreLogic  Bucket = "core_logic"        // Production logic changes
	BucketTestsDocs  Bucket = "tests_docs"        // Tests & documentation
	BucketMechanical Bucket = "mechanical"        // Pure 100% renames, generated files
)

// SurfaceDeltaItem captures one external contract change (route, export, schema) with BEFORE -> AFTER signatures.
type SurfaceDeltaItem struct {
	Kind      string `json:"kind"`   // export | route | schema
	Action    string `json:"action"` // added | changed | removed
	Name      string `json:"name"`
	File      string `json:"file"`
	BeforeSig string `json:"before_sig,omitzero"`
	AfterSig  string `json:"after_sig,omitzero"`
	Callers   int    `json:"callers,omitzero"`
}

// Item is one file entry ordered for topological review.
type Item struct {
	Path        string                   `json:"path"`
	Kind        string                   `json:"kind"`
	Bucket      Bucket                   `json:"bucket"`
	Reason      string                   `json:"reason"`
	Domain      string                   `json:"domain"`
	Owners      []string                 `json:"owners,omitzero"`
	Walkthrough []SymbolWalkthroughEntry `json:"walkthrough,omitzero"`
}

// KBNoteRef is a compact reference to an active KB invariant relevant to a reviewed diff.
type KBNoteRef struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	File    string `json:"file"`
	Summary string `json:"summary,omitzero"`
}

// BuildOptions supplies optional enrichment inputs for BuildWithOptions (preserving Layer-5 isolation!).
type BuildOptions struct {
	Codeowners    *gitrepo.Codeowners
	KBNotes       []model.KBNote
	RepoFiles     []*astcore.FileFacts
	WorkingFiles  []string
	RepoRoot      string
	DiffMermaid   string
	Risk          model.RiskSummary
	NumStatByFile map[string]int
	BaseRawByPath      map[string][]byte
	HeadRawByPath      map[string][]byte
	HotspotScoreByFile map[string]float64 // Optional CodeScene HotspotScore per file (passed by Layer 8)
	ProjectMemory      []string
}

// Packet is the self-contained deterministic Commit Review Packet ($0 LLM, works on ANY commit/range!).
type Packet struct {
	Risk               model.RiskSummary  `json:"risk,omitzero"`
	DeliveryRisk       int                `json:"delivery_risk,omitzero"` // 1 (safe) .. 10 (high delivery risk)
	HumanReviewTier    string             `json:"human_review_tier,omitzero"`    // routine | quick-scan | recommended (informational only; never blocks CI)
	HumanReviewReasons []string           `json:"human_review_reasons,omitzero"`
	BehavioralLOC      int                `json:"behavioral_loc,omitzero"`
	MechanicalLOC      int                `json:"mechanical_loc,omitzero"`
	BatchWarning       string             `json:"batch_warning,omitzero"`
	Blockers           []model.Finding    `json:"blockers,omitzero"`
	Advisories         []model.Finding    `json:"advisories,omitzero"`
	Waivers            []model.Finding    `json:"waivers,omitzero"`
	AdvisoryCount      int                `json:"advisory_count,omitzero"`
	Items              []Item                `json:"items"`
	SurfaceDelta       []SurfaceDeltaItem    `json:"surface_delta,omitzero"`
	BehavioralDeltas   []BehavioralDeltaItem `json:"behavioral_deltas,omitzero"`
	SplitSuggestions   []PRSplitGroup        `json:"split_suggestions,omitzero"`
	UntouchedCallers   []string              `json:"untouched_callers,omitzero"`
	BlastRadius        []string           `json:"blast_radius,omitzero"`
	ApplicableKBNotes  []KBNoteRef        `json:"kb_notes,omitzero"`
	ProjectMemory      []string           `json:"project_memory,omitzero"`
	AffectedTests      []string           `json:"affected_tests,omitzero"`
	TestCommands       []string           `json:"test_commands,omitzero"`
	SuggestedReviewers []string           `json:"suggested_reviewers,omitzero"`
	DiffMermaid        string             `json:"diff_mermaid,omitzero"`
}

// Build constructs a deterministic Commit Triage Packet from file changes, parsed diffs, findings, and CSR graph.
func Build(changes []gitrepo.FileChange, baseFacts, headFacts map[string]*astcore.FileFacts, findings []model.Finding, g *graph.Graph) *Packet {
	return BuildWithOptions(changes, baseFacts, headFacts, findings, g, BuildOptions{})
}

// BuildWithCodeowners constructs a self-contained Commit Triage Packet including verification blockers,
// BEFORE -> AFTER signature diffs, CODEOWNERS, and centrality-ranked blast radius.
func BuildWithCodeowners(changes []gitrepo.FileChange, baseFacts, headFacts map[string]*astcore.FileFacts, findings []model.Finding, g *graph.Graph, co *gitrepo.Codeowners) *Packet {
	return BuildWithOptions(changes, baseFacts, headFacts, findings, g, BuildOptions{Codeowners: co})
}

// BuildWithOptions constructs the full Wave 6-8 Commit Review Packet with blockers, advisories,
// KB invariants, paired affected tests + commands, BEFORE -> AFTER signature diffs, CODEOWNERS, and blast radius.
func BuildWithOptions(changes []gitrepo.FileChange, baseFacts, headFacts map[string]*astcore.FileFacts, findings []model.Finding, g *graph.Graph, opts BuildOptions) *Packet {
	co := opts.Codeowners
	pkt := &Packet{
		Risk:          opts.Risk,
		DiffMermaid:   opts.DiffMermaid,
		ProjectMemory: opts.ProjectMemory,
	}

	findingFiles := make(map[string]bool)
	for _, f := range findings {
		if f.OverriddenBy != "" {
			pkt.Waivers = append(pkt.Waivers, f)
			continue
		}
		if f.Severity == model.SevBlocker {
			findingFiles[f.File] = true
			pkt.Blockers = append(pkt.Blockers, f)
		} else {
			pkt.AdvisoryCount++
			pkt.Advisories = append(pkt.Advisories, f)
		}
	}
	sortFindings := func(fs []model.Finding) {
		slices.SortFunc(fs, func(a, b model.Finding) int {
			if c := cmp.Compare(a.File, b.File); c != 0 {
				return c
			}
			if c := cmp.Compare(a.Line, b.Line); c != 0 {
				return c
			}
			return cmp.Compare(a.RuleID, b.RuleID)
		})
	}
	sortFindings(pkt.Blockers)
	sortFindings(pkt.Advisories)
	sortFindings(pkt.Waivers)

	var changedPaths []string
	changedSet := make(map[string]bool, len(changes))
	hasBreakingContract := false
	reviewerSet := make(map[string]struct{})

	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
		changedSet[ch.Path] = true
		bf := baseFacts[ch.Path]
		hf := headFacts[ch.Path]

		deltas := computeSurfaceDelta(ch, bf, hf, g)
		if len(deltas) > 0 {
			for _, d := range deltas {
				if isBreakingSurfaceDelta(d) {
					hasBreakingContract = true
					break
				}
			}
			pkt.SurfaceDelta = append(pkt.SurfaceDelta, deltas...)
		}

		var owners []string
		if co != nil {
			owners = co.OwnersFor(ch.Path)
			for _, o := range owners {
				reviewerSet[o] = struct{}{}
			}
		}

		bucket, reason := classifyChange(ch, len(deltas) > 0, findingFiles[ch.Path])
		if loc := opts.NumStatByFile[ch.Path]; loc > 0 {
			if bucket == BucketMechanical || bucket == BucketTestsDocs {
				pkt.MechanicalLOC += loc
			} else {
				pkt.BehavioralLOC += loc
			}
		}
		pkt.Items = append(pkt.Items, Item{
			Path:        ch.Path,
			Kind:        string(ch.Kind),
			Bucket:      bucket,
			Reason:      reason,
			Domain:      g.FileDomain(ch.Path),
			Owners:      owners,
			Walkthrough: buildSymbolWalkthrough(ch.Path, bf, hf, g),
		})
	}
	if opts.Risk.BehavioralLOC > 0 || opts.Risk.MechanicalLOC > 0 {
		pkt.BehavioralLOC = opts.Risk.BehavioralLOC
		pkt.MechanicalLOC = opts.Risk.MechanicalLOC
	}
	if pkt.BehavioralLOC > 400 {
		pkt.BatchWarning = fmt.Sprintf("Large behavioral batch (%d LOC > 400 DORA threshold) — consider splitting into focused commits for faster review.", pkt.BehavioralLOC)
	}
	for o := range reviewerSet {
		pkt.SuggestedReviewers = append(pkt.SuggestedReviewers, o)
	}
	slices.Sort(pkt.SuggestedReviewers)
	slices.SortFunc(pkt.SurfaceDelta, func(a, b SurfaceDeltaItem) int {
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	bucketRank := map[Bucket]int{
		BucketContract:   0,
		BucketCoreLogic:  1,
		BucketTestsDocs:  2,
		BucketMechanical: 3,
	}
	slices.SortFunc(pkt.Items, func(a, b Item) int {
		if c := cmp.Compare(bucketRank[a.Bucket], bucketRank[b.Bucket]); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})

	if g != nil && len(changedPaths) > 0 {
		hops := 1
		if hasBreakingContract {
			hops = 2
		}
		pkt.BlastRadius = g.RankedBlastRadius(changedPaths, hops)
		pkt.UntouchedCallers = computeUntouchedSymbolCallers(g, pkt.SurfaceDelta, changedSet, opts.RepoFiles)
	}
	if len(changedPaths) > 0 {
		if len(opts.KBNotes) > 0 {
			pkt.ApplicableKBNotes = matchReviewKBNotes(opts.KBNotes, changedPaths, g)
		}
		if g != nil || len(opts.WorkingFiles) > 0 {
			pkt.AffectedTests = graph.FindPairedTests(g, opts.RepoFiles, opts.WorkingFiles, changedPaths)
			if len(pkt.AffectedTests) > 0 && opts.RepoRoot != "" {
				pkt.TestCommands = graph.InferTestCommands(opts.RepoRoot, pkt.AffectedTests)
			}
		}
	}
	if len(opts.BaseRawByPath) > 0 && len(opts.HeadRawByPath) > 0 {
		pkt.BehavioralDeltas = computeBehavioralDeltas(changes, baseFacts, headFacts, opts.BaseRawByPath, opts.HeadRawByPath)
	}
	if astDeltas := computeASTBehavioralDeltas(changes, baseFacts, headFacts, opts.BaseRawByPath, opts.HeadRawByPath); len(astDeltas) > 0 {
		pkt.BehavioralDeltas = append(pkt.BehavioralDeltas, astDeltas...)
	}
	pkt.DeliveryRisk = computeDeliveryRiskScore(pkt, changes, opts.HotspotScoreByFile)
	pkt.HumanReviewTier, pkt.HumanReviewReasons = computeHumanReviewTriage(pkt)
	pkt.SplitSuggestions = buildPRSplitSuggestions(pkt.Items, opts.NumStatByFile, pkt.BehavioralLOC, g)
	return pkt
}

func isGoTopLevelStructSig(sig string) bool {
	s := strings.TrimSpace(sig)
	if !strings.HasPrefix(s, "type ") {
		return false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(s, "type "))
	// Skip type name identifier
	i := 0
	for i < len(rest) && (rest[i] == '_' || (rest[i] >= 'a' && rest[i] <= 'z') || (rest[i] >= 'A' && rest[i] <= 'Z') || (rest[i] >= '0' && rest[i] <= '9')) {
		i++
	}
	rest = strings.TrimSpace(rest[i:])
	// Skip optional generic type parameters `[...]`
	if strings.HasPrefix(rest, "[") {
		depth := 0
		for j := 0; j < len(rest); j++ {
			if rest[j] == '[' {
				depth++
			} else if rest[j] == ']' {
				depth--
				if depth == 0 {
					rest = strings.TrimSpace(rest[j+1:])
					break
				}
			}
		}
	}
	return rest == "struct{}" || strings.HasPrefix(rest, "struct {") || strings.HasPrefix(rest, "struct{")
}

func isBreakingSurfaceDelta(d SurfaceDeltaItem) bool {
	if d.Kind == "schema" || d.Action == "removed" {
		return true
	}
	if d.Action != "changed" {
		return false
	}
	// Exempt ONLY additive Go top-level struct changes (`type Foo struct { ... }`) where all
	// existing exported fields remain intact with the same type; deleting or retyping an exported
	// struct field is breaking!
	if isGoTopLevelStructSig(d.BeforeSig) && isGoTopLevelStructSig(d.AfterSig) {
		return !isAdditiveGoStructChange(d.BeforeSig, d.AfterSig)
	}
	return true
}

func isAdditiveGoStructChange(beforeSig, afterSig string) bool {
	lbB := strings.IndexByte(beforeSig, '{')
	lbA := strings.IndexByte(afterSig, '{')
	if lbB < 0 || lbA < 0 {
		return false
	}
	// Require identical pre-`{` header (name + generic type parameters & constraints!).
	if strings.TrimSpace(beforeSig[:lbB]) != strings.TrimSpace(afterSig[:lbA]) {
		return false
	}
	// Truncated signatures (`+more`) cannot safely prove additive-only if `+more` disappears or changes.
	bHasMore := strings.Contains(beforeSig, "+more")
	aHasMore := strings.Contains(afterSig, "+more")
	if bHasMore && !aHasMore {
		return false
	}
	cleanStructBody := func(sig string, lb int) (string, bool) {
		rb := strings.LastIndexByte(sig, '}')
		if rb <= lb {
			return "", false
		}
		body := strings.TrimSpace(sig[lb+1 : rb])
		// Strip trailing `; +more` or `+more` synthetic summary marker before go/parser.ParseExpr.
		body = strings.TrimSpace(strings.TrimSuffix(body, "+more"))
		body = strings.TrimSpace(strings.TrimSuffix(body, ";"))
		return "struct { " + body + " }", true
	}
	bExprSrc, okB := cleanStructBody(beforeSig, lbB)
	aExprSrc, okA := cleanStructBody(afterSig, lbA)
	if !okB || !okA {
		return false
	}
	extractExportedFields := func(exprSrc string) (map[string]string, bool) {
		fset := token.NewFileSet()
		expr, err := parser.ParseExprFrom(fset, "", exprSrc, 0)
		if err != nil {
			return nil, false
		}
		st, ok := expr.(*ast.StructType)
		if !ok || st.Fields == nil {
			return nil, false
		}
		typeStr := func(e ast.Expr) string {
			var buf bytes.Buffer
			if format.Node(&buf, fset, e) == nil {
				return buf.String()
			}
			return ""
		}
		embeddedBaseIdent := func(e ast.Expr) string {
			for {
				switch t := e.(type) {
				case *ast.StarExpr:
					e = t.X
				case *ast.IndexExpr:
					e = t.X
				case *ast.IndexListExpr:
					e = t.X
				case *ast.SelectorExpr:
					return t.Sel.Name
				case *ast.Ident:
					return t.Name
				default:
					return ""
				}
			}
		}
		out := make(map[string]string)
		for _, fld := range st.Fields.List {
			ts := typeStr(fld.Type)
			if len(fld.Names) == 0 {
				if base := embeddedBaseIdent(fld.Type); ast.IsExported(base) {
					out["embedded:"+base] = ts
				}
				continue
			}
			for _, id := range fld.Names {
				if ast.IsExported(id.Name) {
					out[id.Name] = ts
				}
			}
		}
		return out, true
	}
	beforeF, okB := extractExportedFields(bExprSrc)
	afterF, okA := extractExportedFields(aExprSrc)
	if !okB || !okA {
		return false
	}
	for k, v := range beforeF {
		if av, ok := afterF[k]; !ok || av != v {
			return false
		}
	}
	return true
}

// computeUntouchedSymbolCallers resolves untouched callers at the SYMBOL level (via g.CallersOfSymbol)
// for breaking surface deltas only, avoiding file-level over-counting from unrelated importers.
// For removed symbols absent from HEAD's graph, inspects DirectDependents + same-dir files (and raw
// import matches when the file itself was deleted) with qualifier verification to avoid generic-name FPs.
func computeUntouchedSymbolCallers(g *graph.Graph, deltas []SurfaceDeltaItem, changedSet map[string]bool, repoFiles []*astcore.FileFacts) []string {
	if g == nil || len(deltas) == 0 {
		return nil
	}
	var factsByPath map[string]*astcore.FileFacts
	ensureFactsMap := func() map[string]*astcore.FileFacts {
		if factsByPath == nil {
			factsByPath = make(map[string]*astcore.FileFacts, len(repoFiles))
			for _, f := range repoFiles {
				if f != nil {
					factsByPath[f.Path] = f
				}
			}
		}
		return factsByPath
	}

	seen := make(map[string]bool)
	var out []string
	addCaller := func(fp string) {
		if fp == "" || changedSet[fp] || seen[fp] {
			return
		}
		seen[fp] = true
		out = append(out, fp)
	}

	for _, d := range deltas {
		if !isBreakingSurfaceDelta(d) {
			continue
		}
		if d.Kind == "schema" {
			for _, caller := range g.RankedBlastRadius([]string{d.File}, 1) {
				addCaller(caller)
			}
			continue
		}
		callers := g.CallersOfSymbol(d.File, d.Name)
		if len(callers) > 0 {
			for _, sc := range callers {
				addCaller(sc.CallerFile)
			}
			continue
		}
		// Removed symbol may no longer exist in HEAD graph; inspect DirectDependents + same-dir files
		// (or raw import matches if d.File was deleted) with qualifier/binding verification!
		if d.Action == "removed" && len(repoFiles) > 0 {
			leaf := d.Name
			ownerSym := ""
			if idx := strings.LastIndexAny(leaf, ".#:"); idx >= 0 && idx+1 < len(leaf) {
				ownerSym = leaf[:idx]
				leaf = leaf[idx+1:]
			}
			defDir := path.Dir(d.File)
			defPkg := path.Base(defDir)
			defStem := strings.TrimSuffix(path.Base(d.File), path.Ext(d.File))
			byPath := ensureFactsMap()

			candSet := make(map[string]bool)
			var cands []string
			addCand := func(p string) {
				if p == "" || p == d.File || changedSet[p] || seen[p] || candSet[p] {
					return
				}
				candSet[p] = true
				cands = append(cands, p)
			}
			directDeps := g.DirectDependents(d.File)
			hasGraphDeps := len(directDeps) > 0
			for _, dep := range directDeps {
				addCand(dep)
			}
			for _, f := range repoFiles {
				if f == nil || f.Path == d.File {
					continue
				}
				if path.Dir(f.Path) == defDir {
					addCand(f.Path)
					continue
				}
				// Handle deleted files absent from HEAD's CSR graph by matching import paths!
				if !hasGraphDeps {
					for _, imp := range f.Imports {
						t := strings.ReplaceAll(imp.Target, `\`, "/")
						if (defDir != "." && defDir != "" && (t == defDir || strings.HasSuffix(t, "/"+defDir))) ||
							(defStem != "" && (strings.HasSuffix(t, "/"+defStem) || t == "./"+defStem || t == "../"+defStem)) {
							addCand(f.Path)
							break
						}
					}
				}
			}

			for _, impPath := range cands {
				ff := byPath[impPath]
				if ff == nil {
					continue
				}
				sameDir := path.Dir(impPath) == defDir
				// Collect valid qualifiers & direct bindings pointing to d.File/defDir in this candidate file.
				validQuals := make(map[string]bool)
				directBound := false
				if ownerSym != "" {
					validQuals[ownerSym] = true
				}
				for _, imp := range ff.Imports {
					t := strings.ReplaceAll(imp.Target, `\`, "/")
					matchesTarget := (defDir != "." && defDir != "" && (t == defDir || strings.HasSuffix(t, "/"+defDir))) ||
						(defStem != "" && (strings.HasSuffix(t, "/"+defStem) || strings.HasSuffix(t, "/"+defStem+path.Ext(d.File)) || t == "./"+defStem || t == "../"+defStem))
					if !matchesTarget {
						continue
					}
					if imp.Alias != "" && imp.Alias != "_" && imp.Alias != "." {
						validQuals[imp.Alias] = true
					}
					if defPkg != "" && defPkg != "." {
						validQuals[defPkg] = true
					}
					for _, b := range imp.Bindings {
						if b.IsNamespace && b.LocalName != "" {
							validQuals[b.LocalName] = true
						}
						if b.ImportedName == leaf || b.LocalName == leaf || b.ImportedName == "*" {
							directBound = true
						}
					}
				}
				for _, ref := range ff.Refs {
					if ref.Name != leaf && ref.Name != d.Name {
						continue
					}
					if ref.Qualifier != "" {
						if validQuals[ref.Qualifier] || (sameDir && ownerSym != "" && ref.Qualifier == ownerSym) {
							addCaller(impPath)
							break
						}
						continue
					}
					if sameDir || directBound {
						addCaller(impPath)
						break
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		at, bt := astcore.IsTestFile(a), astcore.IsTestFile(b)
		if at != bt {
			if !at {
				return -1
			}
			return 1
		}
		return cmp.Compare(a, b)
	})
	return out
}

// computeHumanReviewTriage returns a calibrated, strictly informational review tier
// ("routine" | "quick-scan" | "recommended"). It NEVER alters CI exit codes or gates,
// and only surfaces "recommended" on genuinely high-stakes diffs to avoid cry-wolf fatigue.
func computeHumanReviewTriage(pkt *Packet) (string, []string) {
	breakingSurface := 0
	for _, d := range pkt.SurfaceDelta {
		if isBreakingSurfaceDelta(d) {
			breakingSurface++
		}
	}

	var recReasons []string
	if len(pkt.Blockers) > 0 {
		recReasons = append(recReasons, fmt.Sprintf("%d verification blocker(s)", len(pkt.Blockers)))
	}
	if breakingSurface > 0 {
		if pkt.Risk.Tier == "critical" {
			recReasons = append(recReasons, fmt.Sprintf("critical risk (%d/100) with breaking surface", pkt.Risk.Score))
		}
		if pkt.DeliveryRisk >= 8 && len(pkt.UntouchedCallers) >= 2 {
			recReasons = append(recReasons, fmt.Sprintf("high delivery risk (%d/10) with %d untouched caller(s)", pkt.DeliveryRisk, len(pkt.UntouchedCallers)))
		}
		if len(pkt.UntouchedCallers) >= 3 && pkt.Risk.Score >= 60 {
			recReasons = append(recReasons, fmt.Sprintf("breaking contract delta with %d untouched caller(s)", len(pkt.UntouchedCallers)))
		}
	}
	if len(recReasons) > 0 {
		return "recommended", recReasons
	}

	var scanReasons []string
	if pkt.Risk.Tier == "critical" || pkt.Risk.Tier == "high" {
		scanReasons = append(scanReasons, fmt.Sprintf("%s risk (%d/100)", pkt.Risk.Tier, pkt.Risk.Score))
	}
	if pkt.DeliveryRisk >= 8 {
		scanReasons = append(scanReasons, fmt.Sprintf("delivery risk (%d/10)", pkt.DeliveryRisk))
	}
	if breakingSurface > 0 {
		scanReasons = append(scanReasons, fmt.Sprintf("%d contract/schema change(s)", breakingSurface))
	}
	if pkt.BehavioralLOC >= 300 {
		scanReasons = append(scanReasons, fmt.Sprintf("large diff (%d behavioral LOC)", pkt.BehavioralLOC))
	}
	if len(pkt.BlastRadius) >= 15 {
		scanReasons = append(scanReasons, fmt.Sprintf("wide blast radius (%d files)", len(pkt.BlastRadius)))
	}
	if len(scanReasons) > 0 {
		return "quick-scan", scanReasons
	}

	return "routine", nil
}

func matchReviewKBNotes(notes []model.KBNote, changedPaths []string, g *graph.Graph) []KBNoteRef {
	var out []KBNoteRef
	for _, n := range notes {
		if n.Status != "active" || n.ParseError != "" {
			continue
		}
		matched := false
		for _, ch := range changedPaths {
			dom := g.FileDomain(ch)
			for _, pat := range n.AppliesPaths {
				p := strings.Trim(pat, "/")
				if p != "" && (graph.MatchGlobPath(p, ch) || ch == p || strings.HasPrefix(ch, p+"/") || dom == p) {
					matched = true
					break
				}
			}
			if !matched {
				for _, sym := range n.AppliesSyms {
					if fp, _, ok := strings.Cut(sym, "#"); ok && (fp == ch || (fp != "" && strings.HasPrefix(ch, fp+"/"))) {
						matched = true
						break
					}
				}
			}
			if matched {
				break
			}
		}
		if matched {
			out = append(out, KBNoteRef{ID: n.ID, Title: n.Title, File: n.File, Summary: n.Summary})
		}
	}
	slices.SortFunc(out, func(a, b KBNoteRef) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func classifyChange(ch gitrepo.FileChange, hasSurfaceDelta, hasBlocker bool) (Bucket, string) {
	lower := strings.ToLower(ch.Path)
	if hasBlocker {
		return BucketContract, "verification blocker finding"
	}
	if hasSurfaceDelta || isSchemaFile(lower) {
		return BucketContract, "public contract / schema change"
	}
	// Pure rename (identical blob OID) => mechanical; rename with edits (-M40%) => core logic!
	if ch.Kind == gitrepo.ChangeRenamed && ch.OldOID != "" && ch.OldOID == ch.NewOID {
		return BucketMechanical, "pure rename from " + ch.OldPath
	}
	if graph.IsMechanicalPath(ch.Path) {
		return BucketMechanical, "mechanical / generated artifact"
	}
	if astcore.IsTestFile(ch.Path) || strings.HasSuffix(lower, ".md") {
		return BucketTestsDocs, "tests or documentation"
	}
	if ch.Kind == gitrepo.ChangeRenamed {
		return BucketCoreLogic, "renamed & modified from " + ch.OldPath
	}
	return BucketCoreLogic, "implementation logic"
}

func computeSurfaceDelta(ch gitrepo.FileChange, bf, hf *astcore.FileFacts, g *graph.Graph) []SurfaceDeltaItem {
	// CRITICAL FIX: never treat Go TestXxx exports in *_test.go as public contract changes!
	if astcore.IsTestFile(ch.Path) {
		return nil
	}

	var out []SurfaceDeltaItem
	if isSchemaFile(strings.ToLower(ch.Path)) {
		action := "changed"
		if ch.Kind == gitrepo.ChangeAdded {
			action = "added"
		} else if ch.Kind == gitrepo.ChangeDeleted {
			action = "removed"
		}
		out = append(out, SurfaceDeltaItem{Kind: "schema", Action: action, Name: ch.Path, File: ch.Path})
	}

	qualSymName := func(s astcore.SymbolDecl) string {
		if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
			return s.ParentSym + "." + s.Name
		}
		return s.Name
	}
	symCallerCount := func(name string) int {
		if g == nil {
			return 0
		}
		return len(g.CallersOfSymbol(ch.Path, name))
	}

	// Key by Kind:ParentSym:Name to prevent method/declaration-merging collisions within a file.
	baseExp := make(map[string]astcore.SymbolDecl)
	if bf != nil {
		for _, s := range bf.Symbols {
			if s.Exported {
				baseExp[s.Kind+":"+s.ParentSym+":"+s.Name] = s
			}
		}
	}
	headExp := make(map[string]astcore.SymbolDecl)
	if hf != nil {
		for _, s := range hf.Symbols {
			if s.Exported {
				headExp[s.Kind+":"+s.ParentSym+":"+s.Name] = s
			}
		}
	}
	for k, hs := range headExp {
		qName := qualSymName(hs)
		bs, existed := baseExp[k]
		if !existed {
			out = append(out, SurfaceDeltaItem{Kind: "export", Action: "added", Name: qName, File: ch.Path, AfterSig: hs.Signature})
		} else if bs.Signature != hs.Signature {
			out = append(out, SurfaceDeltaItem{Kind: "export", Action: "changed", Name: qName, File: ch.Path, BeforeSig: bs.Signature, AfterSig: hs.Signature, Callers: symCallerCount(qName)})
		}
	}
	for k, bs := range baseExp {
		if _, exists := headExp[k]; !exists {
			qName := qualSymName(bs)
			c := symCallerCount(qName)
			// Note: if the removed symbol is absent from HEAD's graph, do NOT inflate Callers with
			// unrelated file-level importers; UntouchedCallers already performs identifier-verified lookup!
			out = append(out, SurfaceDeltaItem{Kind: "export", Action: "removed", Name: qName, File: ch.Path, BeforeSig: bs.Signature, Callers: c})
		}
	}

	baseRoutes := make(map[string]bool)
	if bf != nil {
		for _, r := range bf.Routes {
			baseRoutes[r.Method+" "+r.Path] = true
		}
	}
	headRoutes := make(map[string]bool)
	if hf != nil {
		for _, r := range hf.Routes {
			k := r.Method + " " + r.Path
			headRoutes[k] = true
			if !baseRoutes[k] {
				out = append(out, SurfaceDeltaItem{Kind: "route", Action: "added", Name: k, File: ch.Path})
			}
		}
	}
	for k := range baseRoutes {
		if !headRoutes[k] {
			out = append(out, SurfaceDeltaItem{Kind: "route", Action: "removed", Name: k, File: ch.Path})
		}
	}

	slices.SortFunc(out, func(a, b SurfaceDeltaItem) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return cmp.Compare(a.Action, b.Action)
	})
	return out
}

func isSchemaFile(lower string) bool {
	return strings.HasSuffix(lower, ".sql") || strings.HasSuffix(lower, ".proto") ||
		strings.HasSuffix(lower, ".graphql") || strings.HasSuffix(lower, ".prisma") ||
		strings.Contains(lower, "openapi")
}

func actionMark(a string) string {
	switch a {
	case "added":
		return "+"
	case "removed":
		return "-"
	default:
		return "~"
	}
}
