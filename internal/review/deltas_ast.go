package review

import (
	"cmp"
	"fmt"
	"path/filepath"

	"slices"
	"strings"

	gts "github.com/odvcencio/gotreesitter"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// SymbolWalkthroughEntry summarizes one added, modified, or removed symbol inside a reviewed file.
type SymbolWalkthroughEntry struct {
	Action  string `json:"action"` // added | modified | removed
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Line    int    `json:"line,omitzero"`
	Callers int    `json:"callers,omitzero"`
}

// PRSplitGroup proposes one clean, non-overlapping sub-PR when BehavioralLOC > 400.
type PRSplitGroup struct {
	Name   string   `json:"name"`
	LOC    int      `json:"loc"`
	Files  []string `json:"files"`
	Reason string   `json:"reason"`
}

var (
	astConcurrencyRe = model.NewLazyRegexp(`\b(?:go\s+[A-Za-z_]\w*|sync\.(?:Mutex|RWMutex|WaitGroup|Once|Map)|make\s*\(\s*chan\b|Promise\.all|new\s+Worker\b|asyncio\.create_task|threading\.Thread|tokio::spawn|std::thread::spawn)\b`)
	astSyncGuardRe   = model.NewLazyRegexp(`(?:\bsync\.(?:Mutex|RWMutex)\b|(?:^|[^A-Za-z0-9_])(?:Lock|RLock|TryLock|WithTimeout|WithDeadline)\s*\(|\bthreading\.Lock\b|\basyncio\.Lock\b|\bAbortSignal\.timeout\b)`)
	astSideEffectRe  = model.NewLazyRegexp(`\b(?:os\.(?:WriteFile|Remove|RemoveAll|Rename)|fs\.(?:writeFile|writeFileSync|unlink|rmSync)|http\.(?:Post|Do|Get)|fetch\s*\(|exec\.Command|subprocess\.|db\.(?:Exec|ExecContext)|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`)
	astGuardStmtRe   = model.NewLazyRegexp(`(?m)^\s*(?:if\s+[^\{\n]+(?:return|throw|raise|panic|continue|break)|guard\s+|assert\s+)`)
)

// buildSymbolWalkthrough computes per-symbol added/modified/removed walkthrough entries for a file item.
func buildSymbolWalkthrough(relPath string, bf, hf *astcore.FileFacts, g *graph.Graph) []SymbolWalkthroughEntry {
	if bf == nil && hf == nil {
		return nil
	}
	qualSym := func(s astcore.SymbolDecl) string {
		if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
			return s.ParentSym + "." + s.Name
		}
		return s.Name
	}
	baseByName := make(map[string]astcore.SymbolDecl)
	if bf != nil {
		for _, s := range bf.Symbols {
			baseByName[qualSym(s)] = s
		}
	}
	headByName := make(map[string]astcore.SymbolDecl)
	if hf != nil {
		for _, s := range hf.Symbols {
			headByName[qualSym(s)] = s
		}
	}

	var entries []SymbolWalkthroughEntry
	for qName, hs := range headByName {
		callers := 0
		if g != nil && hs.Exported {
			callers = len(g.CallersOfSymbol(relPath, qName))
		}
		bs, existed := baseByName[qName]
		if !existed {
			entries = append(entries, SymbolWalkthroughEntry{
				Action:  "added",
				Name:    qName,
				Kind:    hs.Kind,
				Line:    hs.StartLine,
				Callers: callers,
			})
			continue
		}
		sigChanged := bs.Signature != hs.Signature
		bodyChanged := (bs.HasBodySig && hs.HasBodySig && astcore.Jaccard(bs.BodySig, hs.BodySig) < 0.95) || bs.LineCount != hs.LineCount || bs.CognitiveComplexity != hs.CognitiveComplexity
		if sigChanged || bodyChanged {
			entries = append(entries, SymbolWalkthroughEntry{
				Action:  "modified",
				Name:    qName,
				Kind:    hs.Kind,
				Line:    hs.StartLine,
				Callers: callers,
			})
		}
	}
	for qName, bs := range baseByName {
		if _, ok := headByName[qName]; !ok {
			entries = append(entries, SymbolWalkthroughEntry{
				Action: "removed",
				Name:   qName,
				Kind:   bs.Kind,
				Line:   bs.StartLine,
			})
		}
	}
	slices.SortFunc(entries, func(a, b SymbolWalkthroughEntry) int {
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if len(entries) > 12 {
		entries = entries[:12]
	}
	return entries
}

// computeASTBehavioralDeltas supplements line-level risk-param deltas with high-signal CST behavioral deltas:
// guard_removed, concurrency_delta, side_effect_added (noisy import-count & FileHealth deltas removed in Wave 5).
func computeASTBehavioralDeltas(changes []gitrepo.FileChange, baseFacts, headFacts map[string]*astcore.FileFacts, baseRaw, headRaw map[string][]byte) []BehavioralDeltaItem {
	var out []BehavioralDeltaItem
	seen := make(map[string]bool)
	add := func(file string, line int, kind, detail string) {
		if len(out) >= 12 {
			return
		}
		k := file + "\x00" + kind + "\x00" + detail
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, BehavioralDeltaItem{File: file, Line: line, Kind: kind, Detail: detail})
	}

	for _, ch := range changes {
		if ch.Kind == gitrepo.ChangeDeleted {
			continue
		}
		norm := filepath.ToSlash(ch.Path)
		if astcore.IsTestFile(norm) || astcore.IsTestHelperFile(norm) || isReviewDocPath(norm) {
			continue
		}
		bStr := string(baseRaw[ch.Path])
		if bStr == "" {
			bStr = string(baseRaw[norm])
		}
		hStr := string(headRaw[ch.Path])
		if hStr == "" {
			hStr = string(headRaw[norm])
		}

		if hStr == "" || bStr == hStr {
			continue
		}

		// Skip brand-new files for delta comparison (there is no baseline to regress from!).
		if bStr == "" || ch.Kind == gitrepo.ChangeAdded {
			continue
		}

		// CST-based behavioral counts (skips comments and string literals -> 0% comment/string FP!)
		bC := countBehavioralCST(norm, []byte(bStr))
		hC := countBehavioralCST(norm, []byte(hStr))

		if bC.guards >= 2 && hC.guards < bC.guards-1 {
			headLineCount := max(1, strings.Count(hStr, "\n")+1)
			guardLine := min(max(1, firstDroppedGuardLine(bC.guardLines, hC.guardLines)), headLineCount)
			add(norm, guardLine, "guard_removed", fmt.Sprintf("Guard/early-return checks decreased (%d -> %d)", bC.guards, hC.guards))
		}
		if hC.concurrency > bC.concurrency {
			add(norm, max(1, hC.firstConcLine), "concurrency_delta", fmt.Sprintf("Concurrency primitives increased (%d -> %d)", bC.concurrency, hC.concurrency))
		}
		if hC.sideEffects > bC.sideEffects {
			add(norm, max(1, hC.firstSELine), "side_effect_added", fmt.Sprintf("External I/O / mutation side-effects increased (%d -> %d)", bC.sideEffects, hC.sideEffects))
		}

		// Per-function CST sync/timeout guard check using line numbers already collected from the
		// single full-file CST walk (zero broken snippet re-parsing & zero duplicate file-level entries!).
		fnSyncEmitted := false
		bf := baseFacts[ch.Path]
		if bf == nil {
			bf = baseFacts[norm]
		}
		hf := headFacts[ch.Path]
		if hf == nil {
			hf = headFacts[norm]
		}
		if bf != nil && hf != nil {
			qualSym := func(s astcore.SymbolDecl) string {
				if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
					return s.ParentSym + "." + s.Name
				}
				return s.Name
			}
			baseFns := make(map[string]astcore.SymbolDecl)
			for _, s := range bf.Symbols {
				if astcore.IsFuncOrMethodKind(s.Kind) {
					baseFns[qualSym(s)] = s
				}
			}
			for _, hs := range hf.Symbols {
				if !astcore.IsFuncOrMethodKind(hs.Kind) {
					continue
				}
				qn := qualSym(hs)
				bs, ok := baseFns[qn]
				if !ok {
					continue
				}
				bFN := countLinesInRange(bC.syncGuardLines, bs.StartLine, bs.EndLine)
				hFN := countLinesInRange(hC.syncGuardLines, hs.StartLine, hs.EndLine)
				if bFN > hFN {
					add(norm, hs.StartLine, "sync_or_timeout_removed", fmt.Sprintf("`%s`: lock/timeout guards decreased (%d -> %d)", qn, bFN, hFN))
					fnSyncEmitted = true
				}
			}
		}
		if !fnSyncEmitted && bC.syncGuards > hC.syncGuards {
			headLineCount := max(1, strings.Count(hStr, "\n")+1)
			sgLine := min(max(1, firstDroppedGuardLine(bC.syncGuardLines, hC.syncGuardLines)), headLineCount)
			add(norm, sgLine, "sync_or_timeout_removed", fmt.Sprintf("Lock/timeout synchronization guards decreased (%d -> %d)", bC.syncGuards, hC.syncGuards))
		}
	}
	return out
}

func countLinesInRange(lines []int, startLine, endLine int) int {
	n := 0
	for _, ln := range lines {
		if ln >= startLine && ln <= endLine {
			n++
		}
	}
	return n
}

func firstDroppedGuardLine(baseLines, headLines []int) int {
	if len(baseLines) == 0 {
		return 1
	}
	headSet := make(map[int]bool, len(headLines))
	for _, ln := range headLines {
		headSet[ln] = true
	}
	for _, ln := range baseLines {
		if !headSet[ln] {
			return ln
		}
	}
	return baseLines[0]
}

type cstBehaviorCounts struct {
	guards         int
	guardLines     []int
	syncGuards     int
	syncGuardLines []int
	concurrency    int
	sideEffects    int
	firstConcLine  int
	firstSELine    int
}

func countBehavioralCST(relPath string, src []byte) cstBehaviorCounts {
	var c cstBehaviorCounts
	if len(src) == 0 {
		return c
	}
	cst := astcore.ParseCST(relPath, src)
	if cst == nil || cst.Tree == nil || cst.Tree.RootNode() == nil {
		// Fallback for non-CST text files
		s := string(src)
		c.guards = len(astGuardStmtRe.FindAllString(s, -1))
		c.syncGuards = len(astSyncGuardRe.FindAllString(s, -1))
		c.concurrency = len(astConcurrencyRe.FindAllString(s, -1))
		c.sideEffects = len(astSideEffectRe.FindAllString(s, -1))
		return c
	}
	defer cst.Release()
	lang := cst.Lang
	raw := cst.Src

	gts.Walk(cst.Tree.RootNode(), func(n *gts.Node, _ int) gts.WalkAction {
		if n.IsError() || n.IsMissing() {
			return gts.WalkSkipChildren
		}
		k := n.Type(lang)
		// Strictly skip comments & string literals so comments/docs/log strings NEVER trigger behavioral deltas!
		switch k {
		case "comment", "line_comment", "block_comment",
			"string", "string_literal", "interpreted_string_literal", "raw_string_literal", "template_string":
			return gts.WalkSkipChildren
		}
		ln := int(n.StartPoint().Row) + 1
		switch k {
		case "go_statement":
			c.concurrency++
			if c.firstConcLine == 0 {
				c.firstConcLine = ln
			}
		case "if_statement", "if_expression", "assert_statement":
			if k == "assert_statement" {
				c.guards++
				c.guardLines = append(c.guardLines, ln)
			} else if body := n.ChildByFieldName("consequence", lang); body != nil {
				bt := body.Text(raw)
				if strings.Contains(bt, "return") || strings.Contains(bt, "throw") || strings.Contains(bt, "raise") || strings.Contains(bt, "panic") {
					c.guards++
					c.guardLines = append(c.guardLines, ln)
				}
			}
		case "call_expression", "call", "method_invocation", "invocation_expression", "new_expression":
			fn := n.ChildByFieldName("function", lang)
			if fn == nil {
				fn = n.ChildByFieldName("constructor", lang)
			}
			if fn == nil && n.NamedChildCount() > 0 {
				fn = n.NamedChild(0)
			}
			if fn != nil {
				ft := strings.TrimSpace(fn.Text(raw))
				if astConcurrencyRe.MatchString(ft) || (ft == "make" && strings.Contains(n.Text(raw), "chan ")) {
					c.concurrency++
					if c.firstConcLine == 0 {
						c.firstConcLine = ln
					}
				}
				if astSyncGuardRe.MatchString(ft + "(") {
					c.syncGuards++
					c.syncGuardLines = append(c.syncGuardLines, ln)
				}
				if astSideEffectRe.MatchString(ft) || astSideEffectRe.MatchString(ft+"(") {
					c.sideEffects++
					if c.firstSELine == 0 {
						c.firstSELine = ln
					}
				}
			}
		case "type_identifier", "qualified_type":
			tt := n.Text(raw)
			if astConcurrencyRe.MatchString(tt) {
				c.concurrency++
				if c.firstConcLine == 0 {
					c.firstConcLine = ln
				}
			}
			if astSyncGuardRe.MatchString(tt) {
				c.syncGuards++
				c.syncGuardLines = append(c.syncGuardLines, ln)
			}
		}
		return gts.WalkContinue
	})
	return c
}

// buildPRSplitSuggestions produces deterministic sub-PR grouping suggestions when BehavioralLOC > 400
// by clustering changed files by domain and flagging inter-domain coupling via Graph.DomainEdges().
func buildPRSplitSuggestions(items []Item, numStat map[string]int, behavioralLOC int, g *graph.Graph) []PRSplitGroup {
	if behavioralLOC <= 400 || len(items) < 4 {
		return nil
	}
	byDom := make(map[string][]string)
	locByDom := make(map[string]int)
	for _, it := range items {
		if it.Bucket == BucketMechanical {
			continue
		}
		dom := cmp.Or(it.Domain, "root")
		byDom[dom] = append(byDom[dom], it.Path)
		locByDom[dom] += numStat[it.Path]
	}
	if len(byDom) < 2 {
		return nil
	}
	coupledWith := make(map[string][]string)
	if g != nil {
		_, domEdges := g.DomainEdges()
		for pair := range domEdges {
			a, b := pair[0], pair[1]
			if a != b && len(byDom[a]) > 0 && len(byDom[b]) > 0 {
				if !slices.Contains(coupledWith[a], b) {
					coupledWith[a] = append(coupledWith[a], b)
				}
			}
		}
	}
	var groups []PRSplitGroup
	for dom, files := range byDom {
		slices.Sort(files)
		reason := fmt.Sprintf("Self-contained %s slice (%d file(s), ~%d LOC)", dom, len(files), locByDom[dom])
		if deps := coupledWith[dom]; len(deps) > 0 {
			slices.Sort(deps)
			reason = fmt.Sprintf("%s slice (%d file(s), ~%d LOC; depends on %s — land dependency first or keep together)", dom, len(files), locByDom[dom], strings.Join(deps, ", "))
		}
		groups = append(groups, PRSplitGroup{
			Name:   "PR: " + dom,
			LOC:    locByDom[dom],
			Files:  files,
			Reason: reason,
		})
	}
	slices.SortFunc(groups, func(a, b PRSplitGroup) int {
		if c := cmp.Compare(b.LOC, a.LOC); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if len(groups) > 5 {
		groups = groups[:5]
	}
	return groups
}

// computeDeliveryRiskScore produces a CodeScene-style 1..10 deterministic delivery risk score.
func computeDeliveryRiskScore(pkt *Packet, changes []gitrepo.FileChange, hotspotByFile map[string]float64) int {
	score, _ := computeDeliveryRiskScoreWithReasons(pkt, changes, hotspotByFile)
	return score
}

// computeDeliveryRiskScoreWithReasons computes the 1..10 deterministic delivery risk score
// alongside explicit human-readable reasons explaining every contributing factor.
func computeDeliveryRiskScoreWithReasons(pkt *Packet, changes []gitrepo.FileChange, hotspotByFile map[string]float64) (int, []string) {
	if pkt == nil {
		return 1, nil
	}
	score := 1
	var reasons []string
	if pkt.BehavioralLOC > 400 {
		score += 3
		reasons = append(reasons, fmt.Sprintf("+3 large batch (%d behavioral LOC > 400)", pkt.BehavioralLOC))
	} else if pkt.BehavioralLOC > 150 {
		score += 2
		reasons = append(reasons, fmt.Sprintf("+2 medium-large batch (%d behavioral LOC > 150)", pkt.BehavioralLOC))
	} else if pkt.BehavioralLOC > 50 {
		score++
		reasons = append(reasons, fmt.Sprintf("+1 non-trivial diff (%d behavioral LOC > 50)", pkt.BehavioralLOC))
	}
	if len(pkt.Blockers) > 0 {
		pts := min(3, len(pkt.Blockers))
		score += pts
		reasons = append(reasons, fmt.Sprintf("+%d verification blocker(s) (%d)", pts, len(pkt.Blockers)))
	}
	nonAdditiveSurface := 0
	for _, sd := range pkt.SurfaceDelta {
		if isBreakingSurfaceDelta(sd) {
			nonAdditiveSurface++
		}
	}
	if nonAdditiveSurface > 0 {
		pts := min(2, nonAdditiveSurface)
		score += pts
		reasons = append(reasons, fmt.Sprintf("+%d breaking contract/schema delta(s) (%d)", pts, nonAdditiveSurface))
	}
	if len(pkt.BehavioralDeltas) > 0 {
		score++
		reasons = append(reasons, fmt.Sprintf("+1 behavioral shift(s) (%d)", len(pkt.BehavioralDeltas)))
	}
	maxHot := 0.0
	for _, ch := range changes {
		if hs := hotspotByFile[ch.Path]; hs > maxHot {
			maxHot = hs
		}
	}
	if maxHot >= 15.0 {
		score += 2
		reasons = append(reasons, fmt.Sprintf("+2 high-churn hotspot touched (score %.1f)", maxHot))
	} else if maxHot >= 5.0 {
		score++
		reasons = append(reasons, fmt.Sprintf("+1 warm hotspot touched (score %.1f)", maxHot))
	}
	if score < 1 {
		score = 1
	}
	if score > 10 {
		score = 10
	}
	return score, reasons
}
