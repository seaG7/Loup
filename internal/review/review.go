package review

import (
	"bytes"
	"cmp"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"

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
	Codeowners         *gitrepo.Codeowners
	KBNotes            []model.KBNote
	RepoFiles          []*astcore.FileFacts
	WorkingFiles       []string
	RepoRoot           string
	DiffMermaid        string
	Risk               model.RiskSummary
	NumStatByFile      map[string]int
	BaseRawByPath      map[string][]byte
	HeadRawByPath      map[string][]byte
	HotspotScoreByFile map[string]float64 // Optional CodeScene HotspotScore per file (passed by Layer 8)
	ProjectMemory      []string
}

// Packet is the self-contained deterministic Commit Review Packet ($0 LLM, works on ANY commit/range!).
type Packet struct {
	Risk                model.RiskSummary     `json:"risk,omitzero"`
	DeliveryRisk        int                   `json:"delivery_risk,omitzero"` // 1 (safe) .. 10 (high delivery risk)
	DeliveryRiskReasons []string              `json:"delivery_risk_reasons,omitzero"`
	HumanReviewTier     string                `json:"human_review_tier,omitzero"` // routine | quick-scan | recommended (informational only; never blocks CI)
	HumanReviewReasons  []string              `json:"human_review_reasons,omitzero"`
	BehavioralLOC       int                   `json:"behavioral_loc,omitzero"`
	MechanicalLOC       int                   `json:"mechanical_loc,omitzero"`
	BatchWarning        string                `json:"batch_warning,omitzero"`
	Blockers            []model.Finding       `json:"blockers,omitzero"`
	Advisories          []model.Finding       `json:"advisories,omitzero"`
	Waivers             []model.Finding       `json:"waivers,omitzero"`
	AdvisoryCount       int                   `json:"advisory_count,omitzero"`
	Items               []Item                `json:"items"`
	SurfaceDelta        []SurfaceDeltaItem    `json:"surface_delta,omitzero"`
	BehavioralDeltas    []BehavioralDeltaItem `json:"behavioral_deltas,omitzero"`
	SplitSuggestions    []PRSplitGroup        `json:"split_suggestions,omitzero"`
	UntouchedCallers    []string              `json:"untouched_callers,omitzero"`
	BlastRadius         []string              `json:"blast_radius,omitzero"`
	ApplicableKBNotes   []KBNoteRef           `json:"kb_notes,omitzero"`
	ProjectMemory       []string              `json:"project_memory,omitzero"`
	AffectedTests       []string              `json:"affected_tests,omitzero"`
	TestCommands        []string              `json:"test_commands,omitzero"`
	SuggestedReviewers  []string              `json:"suggested_reviewers,omitzero"`
	DiffMermaid         string                `json:"diff_mermaid,omitzero"`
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

		bRaw := opts.BaseRawByPath[ch.Path]
		hRaw := opts.HeadRawByPath[ch.Path]
		deltas := computeSurfaceDeltaWithRaw(ch, bf, hf, g, bRaw, hRaw)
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

		bucket, reason := classifyChange(ch, len(deltas) > 0, findingFiles[ch.Path], len(bRaw) > 0 || len(hRaw) > 0)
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
	sortReviewItemsTopologically(pkt.Items, bucketRank, g)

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
	pkt.DeliveryRisk, pkt.DeliveryRiskReasons = computeDeliveryRiskScoreWithReasons(pkt, changes, opts.HotspotScoreByFile)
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
	if d.Kind == "schema" {
		// Adding a brand-new additive TABLE or INDEX or OpenAPI PATH is informational; dropping or changing existing schema is breaking!
		if d.Action == "added" && (strings.HasPrefix(d.Name, "TABLE ") || strings.HasPrefix(d.Name, "INDEX ") || strings.HasPrefix(d.Name, "PATH ")) {
			return false
		}
		return true
	}
	if d.Action == "removed" {
		return true
	}
	if d.Action != "changed" {
		return false
	}
	// Adding OR changing ANY method on an exported Go interface is ALWAYS breaking (breaks all external implementors!).
	if isGoTopLevelInterfaceSig(d.BeforeSig) || isGoTopLevelInterfaceSig(d.AfterSig) {
		return true
	}
	// Exempt ONLY additive Go top-level struct changes (`type Foo struct { ... }`) where all
	// existing exported fields remain intact with the same type; deleting or retyping an exported
	// struct field is breaking!
	if isGoTopLevelStructSig(d.BeforeSig) && isGoTopLevelStructSig(d.AfterSig) {
		return !isAdditiveGoStructChange(d.BeforeSig, d.AfterSig)
	}
	// Exempt ONLY optional-only additive TypeScript interface changes (`prop?: T` added, all existing members unchanged)!
	if isTSInterfaceSig(d.BeforeSig) && isTSInterfaceSig(d.AfterSig) {
		return !isOptionalAdditiveTSInterfaceChange(d.BeforeSig, d.AfterSig)
	}
	return true
}

func isGoTopLevelInterfaceSig(sig string) bool {
	s := strings.TrimSpace(sig)
	if !strings.HasPrefix(s, "type ") {
		return false
	}
	return strings.Contains(s, " interface{}") || strings.Contains(s, " interface {") || strings.Contains(s, " interface{")
}

func isTSInterfaceSig(sig string) bool {
	s := strings.TrimSpace(sig)
	return (strings.HasPrefix(s, "interface ") || strings.HasPrefix(s, "export interface ")) && strings.Contains(s, "{") && strings.HasSuffix(s, "}")
}

// isOptionalAdditiveTSInterfaceChange returns true ONLY when every member in beforeSig is preserved
// identically in afterSig AND every newly added member is an optional property (`name?: Type`).
// Adding a required property, removing a property, or retyping any member returns false (breaking!).
func isOptionalAdditiveTSInterfaceChange(beforeSig, afterSig string) bool {
	lbB := strings.IndexByte(beforeSig, '{')
	lbA := strings.IndexByte(afterSig, '{')
	if lbB < 0 || lbA < 0 {
		return false
	}
	if strings.TrimSpace(beforeSig[:lbB]) != strings.TrimSpace(afterSig[:lbA]) {
		return false
	}
	if strings.Contains(beforeSig, "+more[h:") || strings.Contains(afterSig, "+more[h:") {
		return false
	}
	parseMembers := func(sig string, lb int) map[string]int {
		rb := strings.LastIndexByte(sig, '}')
		if rb <= lb {
			return nil
		}
		body := strings.TrimSpace(sig[lb+1 : rb])
		out := make(map[string]int)
		if body == "" {
			return out
		}
		for _, part := range splitTopLevelSemicolon(body) {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			// Key by full canonical member signature (multiset) so overloaded methods
			// (`parse(x: string): number; parse(x: number): string`) never collide or hide deletions!
			out[p]++
		}
		return out
	}
	bMem := parseMembers(beforeSig, lbB)
	aMem := parseMembers(afterSig, lbA)
	if bMem == nil || aMem == nil {
		return false
	}
	for m, bCnt := range bMem {
		if aMem[m] < bCnt {
			return false
		}
	}
	for m, aCnt := range aMem {
		if aCnt <= bMem[m] {
			continue
		}
		// Every newly added member MUST be an optional property (`readonly? prop?: Type`), NEVER a required property or method!
		colonIdx := strings.IndexByte(m, ':')
		parenIdx := strings.IndexByte(m, '(')
		if colonIdx <= 0 || (parenIdx > 0 && parenIdx < colonIdx) {
			return false
		}
		lhs := strings.TrimSpace(m[:colonIdx])
		if !strings.HasSuffix(lhs, "?") {
			return false
		}
	}
	return true
}

func splitTopLevelSemicolon(s string) []string {
	var out []string
	depthBrace, depthParen, depthBrack, depthAngle := 0, 0, 0, 0
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '{':
			depthBrace++
		case '}':
			if depthBrace > 0 {
				depthBrace--
			}
		case '(':
			depthParen++
		case ')':
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBrack++
		case ']':
			if depthBrack > 0 {
				depthBrack--
			}
		case '<':
			depthAngle++
		case '>':
			if i > 0 && s[i-1] == '=' {
				continue // ignore `=>` arrow token
			}
			if depthAngle > 0 {
				depthAngle--
			}
		case ';':
			if depthBrace == 0 && depthParen == 0 && depthBrack == 0 && depthAngle == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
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
	// Truncated signatures (`+more` or `+more[h:...]`) cannot safely prove additive-only if tail digest changed!
	bHasMore := strings.Contains(beforeSig, "+more")
	aHasMore := strings.Contains(afterSig, "+more")
	if bHasMore {
		// Extract tail markers (`+more[h:xxxx]`) and fail closed whenever tail digest differs or disappears.
		bIdx := strings.Index(beforeSig, "+more")
		aIdx := strings.Index(afterSig, "+more")
		if !aHasMore || strings.TrimSpace(beforeSig[bIdx:]) != strings.TrimSpace(afterSig[aIdx:]) {
			return false
		}
	}
	cleanStructBody := func(sig string, lb int) (string, bool) {
		rb := strings.LastIndexByte(sig, '}')
		if rb <= lb {
			return "", false
		}
		body := strings.TrimSpace(sig[lb+1 : rb])
		// Strip trailing `; +more...` or `+more...` synthetic summary marker before go/parser.ParseExpr.
		if idx := strings.Index(body, "+more"); idx >= 0 {
			body = strings.TrimSpace(body[:idx])
		}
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
