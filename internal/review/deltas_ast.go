package review

import (
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

// SymbolWalkthroughEntry summarizes one added, modified, or removed symbol inside a reviewed file.
type SymbolWalkthroughEntry struct {
	Action      string `json:"action"` // added | modified | removed
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Line        int    `json:"line,omitzero"`
	Callers     int    `json:"callers,omitzero"`
	HealthDelta string `json:"health_delta,omitzero"` // e.g. "9.2 -> 6.8"
}

// PRSplitGroup proposes one clean, non-overlapping sub-PR when BehavioralLOC > 400.
type PRSplitGroup struct {
	Name   string   `json:"name"`
	LOC    int      `json:"loc"`
	Files  []string `json:"files"`
	Reason string   `json:"reason"`
}

var (
	astConcurrencyRe = regexp.MustCompile(`\b(?:go\s+[A-Za-z_]\w*|sync\.(?:Mutex|RWMutex|WaitGroup|Once|Map)|make\s*\(\s*chan\b|Promise\.all|new\s+Worker\b|asyncio\.create_task|threading\.Thread|tokio::spawn|std::thread::spawn)\b`)
	astSideEffectRe  = regexp.MustCompile(`\b(?:os\.(?:WriteFile|Remove|RemoveAll|Rename)|fs\.(?:writeFile|writeFileSync|unlink|rmSync)|http\.(?:Post|Do|Get)|fetch\s*\(|exec\.Command|subprocess\.|db\.(?:Exec|ExecContext)|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`)
	astGuardStmtRe   = regexp.MustCompile(`(?m)^\s*(?:if\s+[^\{\n]+(?:return|throw|raise|panic|continue|break)|guard\s+|assert\s+)`)
)

// buildSymbolWalkthrough computes per-symbol added/modified/removed walkthrough entries for a file item.
func buildSymbolWalkthrough(relPath string, bf, hf *astcore.FileFacts, g *graph.Graph) []SymbolWalkthroughEntry {
	if bf == nil && hf == nil {
		return nil
	}
	baseByName := make(map[string]astcore.SymbolDecl)
	if bf != nil {
		for _, s := range bf.Symbols {
			baseByName[s.Name] = s
		}
	}
	headByName := make(map[string]astcore.SymbolDecl)
	if hf != nil {
		for _, s := range hf.Symbols {
			headByName[s.Name] = s
		}
	}

	var entries []SymbolWalkthroughEntry
	for _, hs := range headByName {
		callers := 0
		if g != nil && hs.Exported {
			callers = len(g.CallersOfSymbol(relPath, hs.Name))
		}
		bs, existed := baseByName[hs.Name]
		if !existed {
			entries = append(entries, SymbolWalkthroughEntry{
				Action:  "added",
				Name:    hs.Name,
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
				Name:    hs.Name,
				Kind:    hs.Kind,
				Line:    hs.StartLine,
				Callers: callers,
			})
		}
	}
	for _, bs := range baseByName {
		if _, ok := headByName[bs.Name]; !ok {
			entries = append(entries, SymbolWalkthroughEntry{
				Action: "removed",
				Name:   bs.Name,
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

// computeASTBehavioralDeltas supplements line-level risk-param deltas with 6 AST-anchored behavioral deltas:
// guard_removed, concurrency_delta, side_effect_added, risk_param_ast, error_handling_ast, dependency_delta.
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
		bf := baseFacts[ch.Path]
		hf := headFacts[ch.Path]
		bStr := string(baseRaw[ch.Path])
		if bStr == "" {
			bStr = string(baseRaw[norm])
		}
		hStr := string(headRaw[ch.Path])
		if hStr == "" {
			hStr = string(headRaw[norm])
		}

		// 1. dependency_delta: new external/internal imports added
		if bf != nil && hf != nil {
			baseImp := make(map[string]bool, len(bf.Imports))
			for _, imp := range bf.Imports {
				baseImp[imp.Target] = true
			}
			var addedImps []string
			for _, imp := range hf.Imports {
				if !baseImp[imp.Target] {
					addedImps = append(addedImps, imp.Target)
				}
			}
			if len(addedImps) >= 2 {
				slices.Sort(addedImps)
				add(norm, 1, "dependency_delta", fmt.Sprintf("Added %d new import(s): %s", len(addedImps), strings.Join(addedImps[:min(4, len(addedImps))], ", ")))
			}

			// 2. error_handling_ast / complexity delta from FileHealth
			bHealth := astcore.ComputeFileHealth(bf)
			hHealth := astcore.ComputeFileHealth(hf)
			if bHealth.Score-hHealth.Score >= 1.2 {
				add(norm, 1, "error_handling_ast", fmt.Sprintf("Structural FileHealth dropped %.1f -> %.1f (%s)", bHealth.Score, hHealth.Score, strings.Join(hHealth.Findings, ", ")))
			}
		}

		if hStr == "" {
			continue
		}

		// 3. guard_removed: significant drop in early-return/guard statements
		if bStr != "" {
			bGuards := len(astGuardStmtRe.FindAllString(bStr, -1))
			hGuards := len(astGuardStmtRe.FindAllString(hStr, -1))
			if bGuards >= 2 && hGuards < bGuards-1 {
				add(norm, 1, "guard_removed", fmt.Sprintf("Guard/early-return checks decreased (%d -> %d)", bGuards, hGuards))
			}
		}

		// 4. concurrency_delta: new goroutines/mutexes/channels/workers introduced
		bConc := len(astConcurrencyRe.FindAllString(bStr, -1))
		hConc := len(astConcurrencyRe.FindAllString(hStr, -1))
		if hConc > bConc {
			add(norm, 1, "concurrency_delta", fmt.Sprintf("Concurrency primitives increased (%d -> %d)", bConc, hConc))
		}

		// 5. side_effect_added: new I/O, network, subprocess, or DB write calls introduced
		bSE := len(astSideEffectRe.FindAllString(bStr, -1))
		hSE := len(astSideEffectRe.FindAllString(hStr, -1))
		if hSE > bSE {
			add(norm, 1, "side_effect_added", fmt.Sprintf("External I/O / mutation side-effects increased (%d -> %d)", bSE, hSE))
		}
	}
	return out
}

// buildPRSplitSuggestions produces deterministic sub-PR grouping suggestions when BehavioralLOC > 400
// by clustering changed files by domain / functional cluster with non-overlapping blast radii.
func buildPRSplitSuggestions(items []Item, numStat map[string]int, behavioralLOC int) []PRSplitGroup {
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
	var groups []PRSplitGroup
	for dom, files := range byDom {
		slices.Sort(files)
		groups = append(groups, PRSplitGroup{
			Name:   "PR: " + dom,
			LOC:    locByDom[dom],
			Files:  files,
			Reason: fmt.Sprintf("Self-contained %s slice (%d file(s), ~%d LOC)", dom, len(files), locByDom[dom]),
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

// computeDeliveryRiskScore produces a CodeScene-style 1..10 deterministic delivery risk score
// combining behavioral batch size, blocker count, contract/behavioral deltas, and touched hotspots.
func computeDeliveryRiskScore(pkt *Packet, changes []gitrepo.FileChange, hotspotByFile map[string]float64) int {
	if pkt == nil {
		return 1
	}
	score := 1
	if pkt.BehavioralLOC > 400 {
		score += 3
	} else if pkt.BehavioralLOC > 150 {
		score += 2
	} else if pkt.BehavioralLOC > 50 {
		score++
	}
	if len(pkt.Blockers) > 0 {
		score += min(3, len(pkt.Blockers))
	}
	if len(pkt.SurfaceDelta) > 0 {
		score += min(2, len(pkt.SurfaceDelta))
	}
	if len(pkt.BehavioralDeltas) > 0 {
		score++
	}
	maxHot := 0.0
	for _, ch := range changes {
		if hs := hotspotByFile[ch.Path]; hs > maxHot {
			maxHot = hs
		}
	}
	if maxHot >= 15.0 {
		score += 2
	} else if maxHot >= 5.0 {
		score++
	}
	if score < 1 {
		return 1
	}
	if score > 10 {
		return 10
	}
	return score
}
