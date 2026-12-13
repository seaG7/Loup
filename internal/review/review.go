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
	Path   string   `json:"path"`
	Kind   string   `json:"kind"`
	Bucket Bucket   `json:"bucket"`
	Reason string   `json:"reason"`
	Domain string   `json:"domain"`
	Owners []string `json:"owners,omitzero"`
}

// Packet is the self-contained deterministic Commit Review Packet ($0 LLM, works on ANY commit/range!).
type Packet struct {
	Blockers           []model.Finding    `json:"blockers,omitzero"`
	AdvisoryCount      int                `json:"advisory_count,omitzero"`
	Items              []Item             `json:"items"`
	SurfaceDelta       []SurfaceDeltaItem `json:"surface_delta,omitzero"`
	BlastRadius        []string           `json:"blast_radius,omitzero"`
	SuggestedReviewers []string           `json:"suggested_reviewers,omitzero"`
}

// Build constructs a deterministic Commit Triage Packet from file changes, parsed diffs, findings, and CSR graph.
func Build(changes []gitrepo.FileChange, baseFacts, headFacts map[string]*astcore.FileFacts, findings []model.Finding, g *graph.Graph) *Packet {
	return BuildWithCodeowners(changes, baseFacts, headFacts, findings, g, nil)
}

// BuildWithCodeowners constructs a self-contained Commit Triage Packet including verification blockers,
// BEFORE -> AFTER signature diffs, CODEOWNERS, and centrality-ranked blast radius.
func BuildWithCodeowners(changes []gitrepo.FileChange, baseFacts, headFacts map[string]*astcore.FileFacts, findings []model.Finding, g *graph.Graph, co *gitrepo.Codeowners) *Packet {
	pkt := &Packet{}

	findingFiles := make(map[string]bool)
	for _, f := range findings {
		if f.OverriddenBy != "" {
			continue
		}
		if f.Severity == model.SevBlocker {
			findingFiles[f.File] = true
			pkt.Blockers = append(pkt.Blockers, f)
		} else {
			pkt.AdvisoryCount++
		}
	}
	slices.SortFunc(pkt.Blockers, func(a, b model.Finding) int {
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		return cmp.Compare(a.RuleID, b.RuleID)
	})

	var changedPaths []string
	hasContractChange := false
	reviewerSet := make(map[string]struct{})

	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
		bf := baseFacts[ch.Path]
		hf := headFacts[ch.Path]

		deltas := computeSurfaceDelta(ch, bf, hf, g)
		if len(deltas) > 0 {
			hasContractChange = true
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
		pkt.Items = append(pkt.Items, Item{
			Path:   ch.Path,
			Kind:   string(ch.Kind),
			Bucket: bucket,
			Reason: reason,
			Domain: graph.InferDomain(ch.Path),
			Owners: owners,
		})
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
	}
	return pkt
}

// FormatText renders a self-contained, anti-noise review brief with blockers, signature diffs, owners, and blast radius.
func (p *Packet) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP COMMIT REVIEW (%d file(s), %d blocker(s), %d advisory) ===\n",
		len(p.Items), len(p.Blockers), p.AdvisoryCount)

	if len(p.Blockers) > 0 {
		b.WriteString("\n[Verification Blockers — Fix Before Merge]\n")
		for _, f := range p.Blockers {
			fmt.Fprintf(&b, "  [BLOCKER] %s  %s:%d — %s\n", f.RuleID, f.File, f.Line, f.Message)
			if f.FixHint != "" {
				fmt.Fprintf(&b, "    fix: %s\n", f.FixHint)
			}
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
	return b.String()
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
	if strings.HasPrefix(lower, "docs/loup/") || strings.HasPrefix(lower, ".loup/context/") {
		return BucketMechanical, "auto-generated Loup artifact"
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
