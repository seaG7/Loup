package review

import (
	"cmp"
	"fmt"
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
	var contractChangedPaths []string
	changedSet := make(map[string]bool, len(changes))
	hasContractChange := false
	reviewerSet := make(map[string]struct{})

	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
		changedSet[ch.Path] = true
		bf := baseFacts[ch.Path]
		hf := headFacts[ch.Path]

		deltas := computeSurfaceDelta(ch, bf, hf, g)
		if len(deltas) > 0 {
			hasContractChange = true
			contractChangedPaths = append(contractChangedPaths, ch.Path)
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
			Domain:      graph.InferDomain(ch.Path),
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
		if hasContractChange {
			hops = 2
		}
		pkt.BlastRadius = g.RankedBlastRadius(changedPaths, hops)
		if len(contractChangedPaths) > 0 {
			for _, caller := range g.RankedBlastRadius(contractChangedPaths, 1) {
				if !changedSet[caller] {
					pkt.UntouchedCallers = append(pkt.UntouchedCallers, caller)
				}
			}
		}
	}
	if len(changedPaths) > 0 {
		if len(opts.KBNotes) > 0 {
			pkt.ApplicableKBNotes = matchReviewKBNotes(opts.KBNotes, changedPaths)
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
	pkt.SplitSuggestions = buildPRSplitSuggestions(pkt.Items, opts.NumStatByFile, pkt.BehavioralLOC)
	return pkt
}

func matchReviewKBNotes(notes []model.KBNote, changedPaths []string) []KBNoteRef {
	var out []KBNoteRef
	for _, n := range notes {
		if n.Status != "active" || n.ParseError != "" {
			continue
		}
		matched := false
		for _, ch := range changedPaths {
			dom := graph.InferDomain(ch)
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

// FormatText renders a self-contained, anti-noise review brief with blockers, signature diffs, owners, and blast radius.
func (p *Packet) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP COMMIT REVIEW (%d file(s), %d blocker(s), %d advisory) ===\n",
		len(p.Items), len(p.Blockers), p.AdvisoryCount)
	if p.Risk.Tier != "" || p.BehavioralLOC > 0 || p.MechanicalLOC > 0 {
		var meta []string
		if p.Risk.Tier != "" {
			meta = append(meta, fmt.Sprintf("Risk: %s (%d/100)", strings.ToUpper(p.Risk.Tier), p.Risk.Score))
		}
		if p.BehavioralLOC > 0 || p.MechanicalLOC > 0 {
			meta = append(meta, fmt.Sprintf("Behavioral LOC: %d | Mechanical LOC: %d", p.BehavioralLOC, p.MechanicalLOC))
		}
		fmt.Fprintf(&b, "%s\n", strings.Join(meta, " | "))
	}
	if p.BatchWarning != "" {
		fmt.Fprintf(&b, "  [BATCH] %s\n", p.BatchWarning)
	}

	if len(p.Blockers) > 0 {
		b.WriteString("\n[Verification Blockers — Fix Before Merge]\n")
		for _, f := range p.Blockers {
			fmt.Fprintf(&b, "  [BLOCKER] %s  %s:%d — %s\n", f.RuleID, f.File, f.Line, f.Message)
			if f.FixHint != "" {
				fmt.Fprintf(&b, "    fix: %s\n", f.FixHint)
			}
		}
	}

	if len(p.Advisories) > 0 {
		b.WriteString("\n[Algorithmic Review & Advisories]\n")
		limit := min(len(p.Advisories), 10)
		for _, f := range p.Advisories[:limit] {
			fmt.Fprintf(&b, "  [ADVISORY] %s  %s:%d — %s\n", f.RuleID, f.File, f.Line, f.Message)
		}
		if len(p.Advisories) > limit {
			fmt.Fprintf(&b, "  ... (+%d more advisory finding(s))\n", len(p.Advisories)-limit)
		}
	}

	if len(p.Waivers) > 0 {
		b.WriteString("\n[Waiver & Baseline Audit]\n")
		limit := min(len(p.Waivers), 15)
		for _, w := range p.Waivers[:limit] {
			fmt.Fprintf(&b, "  [%s] %s  %s:%d — %s\n", w.OverriddenBy, w.RuleID, w.File, w.Line, w.Message)
		}
		if len(p.Waivers) > limit {
			fmt.Fprintf(&b, "  ... (+%d more waived/baselined finding(s))\n", len(p.Waivers)-limit)
		}
	}

	if len(p.ApplicableKBNotes) > 0 {
		b.WriteString("\n[Applicable Knowledge Base Invariants]\n")
		limit := min(len(p.ApplicableKBNotes), 5)
		for _, n := range p.ApplicableKBNotes[:limit] {
			if n.Summary != "" {
				fmt.Fprintf(&b, "  - [%s] %s (%s): %s\n", n.ID, n.Title, n.File, n.Summary)
			} else {
				fmt.Fprintf(&b, "  - [%s] %s (%s)\n", n.ID, n.Title, n.File)
			}
		}
	}

	if len(p.ProjectMemory) > 0 {
		b.WriteString("\n[Project Memory]\n")
		limit := min(len(p.ProjectMemory), 8)
		for _, m := range p.ProjectMemory[:limit] {
			fmt.Fprintf(&b, "  - %s\n", m)
		}
	}

	if len(p.SurfaceDelta) > 0 {
		b.WriteString("\n[External Surface Delta]\n")
		for _, d := range p.SurfaceDelta {
			if d.Callers > 0 {
				fmt.Fprintf(&b, "  %s %-7s %s (%s, %d direct dependents)\n", actionMark(d.Action), d.Kind, d.Name, d.File, d.Callers)
			} else {
				fmt.Fprintf(&b, "  %s %-7s %s (%s)\n", actionMark(d.Action), d.Kind, d.Name, d.File)
			}
			if d.Action == "changed" && (d.BeforeSig != "" || d.AfterSig != "") {
				fmt.Fprintf(&b, "    BEFORE: %s\n    AFTER:  %s\n", d.BeforeSig, d.AfterSig)
			} else if d.Action == "added" && d.AfterSig != "" {
				fmt.Fprintf(&b, "    AFTER:  %s\n", d.AfterSig)
			} else if d.Action == "removed" && d.BeforeSig != "" {
				fmt.Fprintf(&b, "    BEFORE: %s\n", d.BeforeSig)
			}
		}
	}

	if len(p.BehavioralDeltas) > 0 {
		b.WriteString("\n[Behavioral Deltas]\n")
		for _, bd := range p.BehavioralDeltas {
			fmt.Fprintf(&b, "  - %s:%d [%s] %s\n", bd.File, bd.Line, bd.Kind, bd.Detail)
		}
	}

	if len(p.UntouchedCallers) > 0 {
		limit := min(len(p.UntouchedCallers), 8)
		fmt.Fprintf(&b, "\n[Untouched Callers of Changed Contracts] %s", strings.Join(p.UntouchedCallers[:limit], ", "))
		if len(p.UntouchedCallers) > limit {
			fmt.Fprintf(&b, " (+%d more)", len(p.UntouchedCallers)-limit)
		}
		b.WriteByte('\n')
	}

	b.WriteString("\n[Suggested Review Order]\n")
	for _, it := range p.Items {
		ownerSuffix := ""
		if len(it.Owners) > 0 {
			ownerSuffix = " [owners: " + strings.Join(it.Owners, ", ") + "]"
		}
		fmt.Fprintf(&b, "  %-18s %-4s %s — %s%s\n", "["+string(it.Bucket)+"]", it.Kind, it.Path, it.Reason, ownerSuffix)
	}
	if len(p.SuggestedReviewers) > 0 {
		fmt.Fprintf(&b, "\n[CODEOWNERS] %s\n", strings.Join(p.SuggestedReviewers, ", "))
	}
	if len(p.BlastRadius) > 0 {
		limit := min(len(p.BlastRadius), 5)
		fmt.Fprintf(&b, "\n[Blast Radius] %d module file(s) impacted (top %d by centrality): %s\n",
			len(p.BlastRadius), limit, strings.Join(p.BlastRadius[:limit], ", "))
	}
	if len(p.AffectedTests) > 0 {
		limit := min(len(p.AffectedTests), 6)
		fmt.Fprintf(&b, "\n[Affected Tests] %s", strings.Join(p.AffectedTests[:limit], ", "))
		if len(p.AffectedTests) > limit {
			fmt.Fprintf(&b, " (+%d more)", len(p.AffectedTests)-limit)
		}
		b.WriteByte('\n')
		for _, cmd := range p.TestCommands {
			fmt.Fprintf(&b, "  run: %s\n", cmd)
		}
	}
	return b.String()
}

// FormatMarkdown renders a GitHub-Flavored Markdown review packet suitable for PR descriptions or $GITHUB_STEP_SUMMARY.
func (p *Packet) FormatMarkdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Loup Commit Review (%d file(s), %d blocker(s), %d advisory)\n\n",
		len(p.Items), len(p.Blockers), p.AdvisoryCount)
	if p.Risk.Tier != "" || p.BehavioralLOC > 0 || p.MechanicalLOC > 0 {
		var meta []string
		if p.Risk.Tier != "" {
			meta = append(meta, fmt.Sprintf("**Risk:** `%s` (%d/100)", strings.ToUpper(p.Risk.Tier), p.Risk.Score))
		}
		if p.BehavioralLOC > 0 || p.MechanicalLOC > 0 {
			meta = append(meta, fmt.Sprintf("**Behavioral LOC:** %d | **Mechanical LOC:** %d", p.BehavioralLOC, p.MechanicalLOC))
		}
		b.WriteString(strings.Join(meta, " · ") + "\n\n")
	}
	if p.BatchWarning != "" {
		fmt.Fprintf(&b, "> **Batch Size Advisory:** %s\n\n", mdEscapeInline(p.BatchWarning))
	}
	if len(p.Blockers) > 0 {
		b.WriteString("### Verification Blockers\n\n")
		for _, f := range p.Blockers {
			fmt.Fprintf(&b, "- **[BLOCKER] %s** %s — %s\n", mdCodeSpan(f.RuleID), mdCodeSpan(fmt.Sprintf("%s:%d", f.File, f.Line)), mdEscapeInline(f.Message))
		}
		b.WriteByte('\n')
	}
	if len(p.Advisories) > 0 {
		b.WriteString("### Algorithmic Review & Advisories\n\n")
		limit := min(len(p.Advisories), 15)
		for _, f := range p.Advisories[:limit] {
			fmt.Fprintf(&b, "- **%s** %s — %s\n", mdCodeSpan(f.RuleID), mdCodeSpan(fmt.Sprintf("%s:%d", f.File, f.Line)), mdEscapeInline(f.Message))
		}
		if len(p.Advisories) > limit {
			fmt.Fprintf(&b, "- _(+%d more advisory finding(s))_\n", len(p.Advisories)-limit)
		}
		b.WriteByte('\n')
	}
	if len(p.Waivers) > 0 {
		b.WriteString("### Waiver & Baseline Audit\n\n| Override | Rule | Location | Message |\n| :--- | :--- | :--- | :--- |\n")
		limit := min(len(p.Waivers), 20)
		for _, w := range p.Waivers[:limit] {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				mdCodeSpan(w.OverriddenBy), mdCodeSpan(w.RuleID), mdCodeSpan(fmt.Sprintf("%s:%d", w.File, w.Line)), mdEscapeCell(w.Message))
		}
		b.WriteByte('\n')
	}
	if len(p.ApplicableKBNotes) > 0 {
		b.WriteString("### Applicable Knowledge Base\n\n")
		for _, n := range p.ApplicableKBNotes {
			fmt.Fprintf(&b, "- **%s** (%s, %s): %s\n", mdEscapeInline(n.Title), mdCodeSpan(n.File), mdCodeSpan(n.ID), mdEscapeInline(n.Summary))
		}
		b.WriteByte('\n')
	}
	if len(p.ProjectMemory) > 0 {
		b.WriteString("### Project Memory\n\n")
		limit := min(len(p.ProjectMemory), 8)
		for _, m := range p.ProjectMemory[:limit] {
			fmt.Fprintf(&b, "- %s\n", mdEscapeInline(m))
		}
		b.WriteByte('\n')
	}
	if len(p.SurfaceDelta) > 0 {
		b.WriteString("### External Surface Delta\n\n| Action | Kind | Symbol | File | Dependents |\n| :---: | :--- | :--- | :--- | :---: |\n")
		for _, d := range p.SurfaceDelta {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %d |\n",
				mdCodeSpan(actionMark(d.Action)), mdEscapeCell(d.Kind), mdCodeSpan(mdEscapeCell(d.Name)), mdCodeSpan(mdEscapeCell(d.File)), d.Callers)
		}
		b.WriteByte('\n')
	}
	if len(p.BehavioralDeltas) > 0 {
		b.WriteString("### Behavioral Deltas\n\n")
		for _, bd := range p.BehavioralDeltas {
			fmt.Fprintf(&b, "- %s (`%s`): %s\n", mdCodeSpan(fmt.Sprintf("%s:%d", bd.File, bd.Line)), mdEscapeInline(bd.Kind), mdEscapeInline(bd.Detail))
		}
		b.WriteByte('\n')
	}
	if len(p.UntouchedCallers) > 0 {
		b.WriteString("### Untouched Callers of Changed Contracts\n\n")
		limit := min(len(p.UntouchedCallers), 10)
		for _, c := range p.UntouchedCallers[:limit] {
			fmt.Fprintf(&b, "- %s\n", mdCodeSpan(c))
		}
		if len(p.UntouchedCallers) > limit {
			fmt.Fprintf(&b, "- _(+%d more untouched callers)_\n", len(p.UntouchedCallers)-limit)
		}
		b.WriteByte('\n')
	}
	if len(p.Items) > 0 {
		var behavioral, mechanical []Item
		for _, it := range p.Items {
			if it.Bucket == BucketMechanical {
				mechanical = append(mechanical, it)
			} else {
				behavioral = append(behavioral, it)
			}
		}
		b.WriteString("### Suggested Reading Order\n\n")
		for _, it := range behavioral {
			fmt.Fprintf(&b, "- **[%s]** %s — %s\n", mdEscapeInline(string(it.Bucket)), mdCodeSpan(it.Path), mdEscapeInline(it.Reason))
		}
		if len(mechanical) > 0 {
			fmt.Fprintf(&b, "\n<details><summary>Mechanical / Generated Files (%d)</summary>\n\n", len(mechanical))
			for _, it := range mechanical {
				fmt.Fprintf(&b, "- %s — %s\n", mdCodeSpan(it.Path), mdEscapeInline(it.Reason))
			}
			b.WriteString("\n</details>\n")
		}
		b.WriteByte('\n')
	}
	if p.DiffMermaid != "" {
		body := stripOuterCodeFence(strings.TrimSpace(p.DiffMermaid))
		if body != "" {
			fence := mdFenceFor(body)
			b.WriteString("### Diff & Blast Radius\n\n" + fence + "mermaid\n" + body + "\n" + fence + "\n\n")
		}
	}
	if len(p.TestCommands) > 0 {
		body := strings.Join(p.TestCommands, "\n")
		fence := mdFenceFor(body)
		b.WriteString("### Affected Test Commands\n\n" + fence + "bash\n" + body + "\n" + fence + "\n")
	}
	return b.String()
}

func mdEscapeInline(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(strings.TrimSpace(s))
}

func mdEscapeCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\r\n", " ", "\n", " ", "\r", " ").Replace(strings.TrimSpace(s))
}

func mdCodeSpan(s string) string {
	s = mdEscapeInline(s)
	ticks := mdFenceFor(s)
	if len(ticks) > 3 {
		return ticks + " " + s + " " + ticks
	}
	if strings.ContainsRune(s, '`') {
		return "`` " + s + " ``"
	}
	return "`" + s + "`"
}

func stripOuterCodeFence(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(lines) >= 2 && strings.HasPrefix(strings.TrimSpace(lines[0]), "```") && strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "```") {
		return strings.TrimSpace(strings.Join(lines[1:len(lines)-1], "\n"))
	}
	return s
}

func mdFenceFor(body string) string {
	maxRun := 0
	cur := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	n := max(3, maxRun+1)
	return strings.Repeat("`", n)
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

	callers := 0
	if g != nil {
		callers = len(g.BlastRadius([]string{ch.Path}, 1))
	}

	// Key by Kind:Name to prevent method-name collisions within a file.
	baseExp := make(map[string]astcore.SymbolDecl)
	if bf != nil {
		for _, s := range bf.Symbols {
			if s.Exported {
				baseExp[s.Kind+":"+s.Name] = s
			}
		}
	}
	headExp := make(map[string]astcore.SymbolDecl)
	if hf != nil {
		for _, s := range hf.Symbols {
			if s.Exported {
				headExp[s.Kind+":"+s.Name] = s
			}
		}
	}
	for k, hs := range headExp {
		bs, existed := baseExp[k]
		if !existed {
			out = append(out, SurfaceDeltaItem{Kind: "export", Action: "added", Name: hs.Name, File: ch.Path, AfterSig: hs.Signature})
		} else if bs.Signature != hs.Signature {
			out = append(out, SurfaceDeltaItem{Kind: "export", Action: "changed", Name: hs.Name, File: ch.Path, BeforeSig: bs.Signature, AfterSig: hs.Signature, Callers: callers})
		}
	}
	for k, bs := range baseExp {
		if _, exists := headExp[k]; !exists {
			out = append(out, SurfaceDeltaItem{Kind: "export", Action: "removed", Name: bs.Name, File: ch.Path, BeforeSig: bs.Signature, Callers: callers})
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
