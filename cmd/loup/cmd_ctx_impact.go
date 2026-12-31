package main

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func parseLocalFilesForSurgicalRead(repoRoot string, parser astcore.Parser, relPaths []string) ([]*astcore.FileFacts, map[string][]byte) {
	if repoRoot == "" || len(relPaths) == 0 {
		return nil, nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, nil
	}
	defer root.Close()
	seen := make(map[string]bool, len(relPaths))
	out := make([]*astcore.FileFacts, 0, len(relPaths))
	rawByPath := make(map[string][]byte, len(relPaths))
	for _, rel := range relPaths {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		raw, rErr := root.ReadFile(filepath.FromSlash(norm))
		if rErr != nil || len(raw) == 0 || len(raw) > 4*1024*1024 {
			continue
		}
		rawByPath[norm] = raw
		if parser == nil {
			continue
		}
		if _, ok := parser.Supports(norm); !ok {
			continue
		}
		if ff, pErr := astcore.ParseFileLight(parser, norm, gitrepo.NormalizeLF(raw)); pErr == nil && ff != nil {
			out = append(out, ff)
		}
	}
	return out, rawByPath
}

func sumRepoFileStats(repoRoot string, paths []string) (rawBytes, rawLines int) {
	if repoRoot == "" || len(paths) == 0 {
		return 0, 0
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0, 0
	}
	defer root.Close()
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		rel := gitrepo.ToRepoRel(repoRoot, p)
		if rel == "" {
			rel = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
		}
		if rel == "" || seen[rel] || !filepath.IsLocal(filepath.FromSlash(rel)) {
			continue
		}
		seen[rel] = true
		raw, rErr := root.ReadFile(filepath.FromSlash(rel))
		if rErr != nil || len(raw) == 0 {
			continue
		}
		rawBytes += len(raw)
		rawLines += strings.Count(string(raw), "\n") + 1
	}
	return rawBytes, rawLines
}

// resolveImpactTargets resolves `<file>`, `<file>#<Symbol>`, AND bare symbol names (`loup ctx --impact BareSymbol`)
// into repository-local files and optional symbol targets.
func resolveImpactTargets(repoRoot string, g *graph.Graph, files []*astcore.FileFacts, paths []string) (rels []string, symTargets [][2]string, allTargetsHaveSym bool, err error) {
	filesByPath := buildFilesByPathMap(files)
	seenRel := make(map[string]bool, len(paths))
	addRel := func(rel string) {
		if !seenRel[rel] {
			seenRel[rel] = true
			rels = append(rels, rel)
		}
	}
	resolvedInputs := 0
	symInputs := 0
	for _, p := range paths {
		if len(rels) >= 50 {
			break
		}
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		filePart, symPart, hasSym := strings.Cut(trimmed, "#")
		if filePart != "" {
			if rel := gitrepo.ToRepoRel(repoRoot, filePart); rel != "" {
				if fi, sErr := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(rel))); sErr == nil && !fi.IsDir() {
					addRel(rel)
					resolvedInputs++
					if hasSym && strings.TrimSpace(symPart) != "" {
						symTargets = append(symTargets, [2]string{rel, strings.TrimSpace(symPart)})
						symInputs++
					}
					continue
				}
			}
		}
		// Support `#Symbol` or bare `BareSymbol` (e.g. `loup ctx --impact ParseRawLog`, `Graph`, `Type.Method`)!
		// Allow path/domain name collisions in explicit `--impact` mode so `loup ctx --impact Graph` resolves cleanly!
		bareSym := trimmed
		if hasSym && filePart == "" {
			bareSym = strings.TrimSpace(symPart)
		}
		if bareSym != "" && !strings.ContainsAny(bareSym, `/\`) {
			matches := findMatchingBareSymbolTargets(files, bareSym, true)
			if len(matches) == 1 {
				addRel(matches[0].RelFile)
				symTargets = append(symTargets, [2]string{matches[0].RelFile, matches[0].SymName})
				resolvedInputs++
				symInputs++
				continue
			}
			if len(matches) > 1 {
				cands := make([]string, 0, min(6, len(matches)))
				for _, m := range matches[:min(6, len(matches))] {
					cands = append(cands, m.RelFile+"#"+m.SymName)
				}
				return nil, nil, false, fmt.Errorf("ambiguous symbol %q (%d matches): specify <file>#<Symbol> from: %s", bareSym, len(matches), strings.Join(cands, ", "))
			}
		}
		// Fallback ONLY for paths that actually exist in indexed files or graph (never accept nonexistent symbols!)
		if filePart != "" {
			if rel := gitrepo.ToRepoRel(repoRoot, filePart); rel != "" {
				_, inGraph := uint32(0), false
				if g != nil {
					_, inGraph = g.FileNodeID(rel)
				}
				knownInGraph := filesByPath[rel] != nil || inGraph
				if knownInGraph {
					addRel(rel)
					resolvedInputs++
					if hasSym && strings.TrimSpace(symPart) != "" {
						symTargets = append(symTargets, [2]string{rel, strings.TrimSpace(symPart)})
						symInputs++
					}
				}
			}
		}
	}
	if len(rels) == 0 {
		return nil, nil, false, fmt.Errorf("no valid repository-local paths or symbols matched")
	}
	return rels, symTargets, resolvedInputs > 0 && symInputs == resolvedInputs, nil
}

func renderImpactReport(
	ctx context.Context,
	repo *gitrepo.Repo,
	g *graph.Graph,
	files []*astcore.FileFacts,
	workingFiles []string,
	activeRules []model.RuleSpec,
	memRecords []model.MemoryRecord,
	paths []string,
	kbNotes ...model.KBNote,
) (string, error) {
	repoRoot := ""
	if repo != nil {
		repoRoot = repo.TopLevel
	}
	rels, symTargets, allTargetsHaveSym, rErr := resolveImpactTargets(repoRoot, g, files, paths)
	if rErr != nil {
		return "", rErr
	}

	filesByPath := buildFilesByPathMap(files)
	sortProdFirst := func(items []string) []string {
		cp := slices.Clone(items)
		slices.SortStableFunc(cp, func(a, b string) int {
			aTest := astcore.IsTestFile(a)
			bTest := astcore.IsTestFile(b)
			if aTest != bTest {
				if !aTest {
					return -1
				}
				return 1
			}
			return 0
		})
		return cp
	}

	blast1 := sortProdFirst(g.RankedBlastRadius(rels, 1))
	blast2 := g.RankedBlastRadius(rels, 2)

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP IMPACT (%d target(s)) ===\n", len(rels))
	fmt.Fprintf(&b, "Targets: %s\n", strings.Join(rels, ", "))

	var symCallerFiles []string
	seenSymCaller := make(map[string]bool)
	for _, st := range symTargets {
		if ff := filesByPath[st[0]]; ff != nil {
			var matchedSym *astcore.SymbolDecl
			for i := range ff.Symbols {
				s := &ff.Symbols[i]
				if s.Name == st[1] || (s.ParentSym != "" && s.ParentSym+"."+s.Name == st[1]) {
					matchedSym = s
					break
				}
			}
			if matchedSym == nil {
				for i := range ff.Symbols {
					s := &ff.Symbols[i]
					if strings.HasSuffix(s.Name, "."+st[1]) {
						matchedSym = s
						break
					}
				}
			}
			if matchedSym != nil {
				sig := cmp.Or(matchedSym.Signature, matchedSym.Kind+" "+matchedSym.Name)
				if rs := []rune(sig); len(rs) > 140 {
					sig = string(rs[:137]) + "..."
				}
				fmt.Fprintf(&b, "Target Signature (%s#%s L%d-%d): %s\n", st[0], st[1], matchedSym.StartLine, matchedSym.EndLine, sig)
			}
		}
		callers := dedupSymbolCallers(g.CallersOfSymbol(st[0], st[1]))
		slices.SortStableFunc(callers, func(a, b graph.SymbolCaller) int {
			aTest := astcore.IsTestFile(a.CallerFile)
			bTest := astcore.IsTestFile(b.CallerFile)
			if aTest != bTest {
				if !aTest {
					return -1
				}
				return 1
			}
			return 0
		})
		for _, c := range callers {
			if !seenSymCaller[c.CallerFile] {
				seenSymCaller[c.CallerFile] = true
				symCallerFiles = append(symCallerFiles, c.CallerFile)
			}
		}
		fmt.Fprintf(&b, "Symbol Callers (%s#%s, %d):\n", st[0], st[1], len(callers))
		shownN := min(8, len(callers))
		lineCache := make(map[string][]string, shownN)
		for _, c := range callers[:shownN] {
			preview := readCallSiteLinePreviewCached(repoRoot, c.CallerFile, c.Line, lineCache)
			if preview != "" {
				fmt.Fprintf(&b, "  - %s:%d: %s\n", c.CallerFile, c.Line, preview)
			} else {
				fmt.Fprintf(&b, "  - %s:%d\n", c.CallerFile, c.Line)
			}
		}
		if len(callers) > shownN {
			fmt.Fprintf(&b, "  ...(+%d more)\n", len(callers)-shownN)
		}
		if impls := g.ImplementorsOf(st[0], st[1]); len(impls) > 0 {
			shownI := min(8, len(impls))
			fmt.Fprintf(&b, "Implementors (%s#%s, %d):", st[0], st[1], len(impls))
			for i, im := range impls[:shownI] {
				if i > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, " %s#%s", im.File, im.Name)
			}
			if len(impls) > shownI {
				fmt.Fprintf(&b, " (+%d more)", len(impls)-shownI)
			}
			b.WriteByte('\n')
		}
	}

	pairedSeeds := rels
	if allTargetsHaveSym && len(symCallerFiles) > 0 {
		// Scope paired tests tightly to target file(s) + resolved symbol callers (prod callers + direct test callers)!
		pairedSeeds = append(slices.Clone(rels), symCallerFiles...)
	}
	paired := graph.FindPairedTests(g, files, workingFiles, pairedSeeds)
	if allTargetsHaveSym && len(symCallerFiles) > 0 {
		var directTestCallers, otherTests []string
		for _, tf := range paired {
			if seenSymCaller[tf] {
				directTestCallers = append(directTestCallers, tf)
			} else {
				otherTests = append(otherTests, tf)
			}
		}
		paired = append(directTestCallers, otherTests...)
	}
	pairedForCmd := paired
	if len(pairedForCmd) > 10 {
		pairedForCmd = pairedForCmd[:10]
	}
	cmds := graph.InferTestCommands(repoRoot, pairedForCmd)

	if allTargetsHaveSym {
		if len(symCallerFiles) > 0 {
			shown := symCallerFiles[:min(12, len(symCallerFiles))]
			extra := ""
			if len(symCallerFiles) > len(shown) {
				extra = fmt.Sprintf(" (+%d more)", len(symCallerFiles)-len(shown))
			}
			fmt.Fprintf(&b, "Symbol-Scoped Caller Files (%d): %s%s\n", len(symCallerFiles), strings.Join(shown, ", "), extra)
		} else if len(blast1) > 0 {
			shown := blast1[:min(8, len(blast1))]
			extra := ""
			if len(blast1) > len(shown) {
				extra = fmt.Sprintf(" (+%d more)", len(blast1)-len(shown))
			}
			fmt.Fprintf(&b, "File-Level Importers (0 direct symbol callers, %d): %s%s\n", len(blast1), strings.Join(shown, ", "), extra)
		}
	} else {
		if len(blast1) > 0 {
			shown := blast1[:min(12, len(blast1))]
			extra := ""
			if len(blast1) > len(shown) {
				extra = fmt.Sprintf(" (+%d more)", len(blast1)-len(shown))
			}
			fmt.Fprintf(&b, "Direct Callers (1-hop, %d): %s%s\n", len(blast1), strings.Join(shown, ", "), extra)
		}
		if len(blast2) > len(blast1) {
			fmt.Fprintf(&b, "2-Hop Blast Radius: %d file(s)\n", len(blast2))
		}
	}
	if len(paired) > 0 {
		shown := paired[:min(8, len(paired))]
		extra := ""
		if len(paired) > len(shown) {
			extra = fmt.Sprintf(" (+%d more)", len(paired)-len(shown))
		}
		fmt.Fprintf(&b, "Paired Tests: %s%s\n", strings.Join(shown, ", "), extra)
	}
	if len(cmds) > 0 {
		fmt.Fprintf(&b, "Run Targeted Tests: loup test  (direct: %s)\n", strings.Join(cmds, " ; "))
	}
	for _, r := range activeRules {
		for _, sc := range r.Scope {
			matched := false
			for _, rp := range rels {
				if graph.MatchGlobPath(sc, rp) {
					matched = true
					break
				}
			}
			if matched {
				fmt.Fprintf(&b, "Rule [%s]: %s\n", r.ID, cmp.Or(r.Message, r.Description))
				break
			}
		}
	}
	relSet := make(map[string]bool, len(rels))
	for _, rp := range rels {
		relSet[rp] = true
	}
	for _, f := range files {
		if f != nil && relSet[f.Path] {
			for _, inv := range f.Invariants {
				fmt.Fprintf(&b, "Invariant (%s:%d): %s\n", f.Path, inv.Line, inv.Text)
			}
			if surf := formatFileSurfaceSummary(f); surf != "" {
				fmt.Fprintf(&b, "Surface (%s): %s\n", f.Path, surf)
			}
		}
	}
	rawLookup := diskRawLookup(repoRoot)
	var freshImpactMems, staleImpactMems []string
	for _, m := range docindex.SortMemoriesBySpecificity(memRecords) {
		if docindex.MemoryScopeSpecificity(m.Scope) == 0 {
			continue
		}
		matched := false
		for _, rp := range rels {
			if docindex.MemoryScopeMatchesPath(rp, m.Scope) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if stale, reason := docindex.MemoryAnchorDriftStatusWithRaw(m, filesByPath, rawLookup); stale {
			staleImpactMems = append(staleImpactMems, fmt.Sprintf("Memory [%s:%s] [STALE: %s]: %s\n", m.Kind, m.Scope, cmp.Or(reason, "anchored symbol changed"), m.Text))
		} else {
			freshImpactMems = append(freshImpactMems, fmt.Sprintf("Memory [%s:%s]: %s\n", m.Kind, m.Scope, m.Text))
		}
	}
	for _, line := range freshImpactMems {
		b.WriteString(line)
	}
	for _, line := range staleImpactMems {
		b.WriteString(line)
	}
	shownKB := 0
	for _, note := range kbNotes {
		if shownKB >= 5 {
			break
		}
		if note.Status != "" && note.Status != "active" {
			continue
		}
		matched := false
		for _, ap := range note.AppliesPaths {
			apNorm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(ap)), "./")
			if apNorm == "" || apNorm == "*" || apNorm == "**" || apNorm == "**/*" {
				continue
			}
			for _, rp := range rels {
				if graph.MatchGlobPath(apNorm, rp) || rp == apNorm || strings.HasPrefix(rp, strings.TrimSuffix(apNorm, "/")+"/") {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched && len(note.AppliesSyms) > 0 {
			for _, as := range note.AppliesSyms {
				for _, st := range symTargets {
					if as == st[0]+"#"+st[1] || as == st[1] {
						matched = true
						break
					}
				}
				if !matched {
					for _, rp := range rels {
						if strings.HasPrefix(as, rp+"#") {
							matched = true
							break
						}
					}
				}
				if matched {
					break
				}
			}
		}
		if matched {
			fmt.Fprintf(&b, "KB [%s]: %s (%s)\n", cmp.Or(note.ID, note.File), cmp.Or(note.Title, note.File), note.File)
			shownKB++
		}
	}
	if commits := recentCommitIntentForPaths(ctx, repo, rels, 3); len(commits) > 0 {
		b.WriteString("Recent Commits:\n")
		for _, c := range commits {
			fmt.Fprintf(&b, "  - %s\n", c)
		}
	}
	return b.String(), nil
}

// isBareSymbolIdent matches code-shaped symbol identifiers (requiring at least one uppercase letter
// or underscore, e.g. `ParseRawLog`, `handle_request`, `httpClient`) so plain lowercase English concept
// queries (`billing`, `auth`, `retry`) stay concept searches and never trigger double indexing!
func isBareSymbolIdent(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 3 || strings.ContainsAny(s, `/\.:# `) {
		return false
	}
	hasCodeShape := false
	for i, r := range s {
		if i == 0 && !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
			return false
		}
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
		if (r >= 'A' && r <= 'Z') || r == '_' {
			hasCodeShape = true
		}
	}
	return hasCodeShape
}

func findMatchingBareSymbolTargets(files []*astcore.FileFacts, symName string, allowPathCollision bool) []symbolTarget {
	lowTarget := strings.ToLower(symName)
	var prodHits, allHits []symbolTarget
	for _, f := range files {
		if f == nil {
			continue
		}
		if !allowPathCollision {
			if strings.EqualFold(graph.InferDomain(f.Path), lowTarget) {
				return nil
			}
			for seg := range strings.SplitSeq(filepath.ToSlash(f.Path), "/") {
				if strings.EqualFold(seg, lowTarget) {
					return nil
				}
			}
		}
		isTest := astcore.IsTestFile(f.Path)
		seenInFile := make(map[string]bool)
		for _, s := range f.Symbols {
			qualName := s.Name
			if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
				qualName = s.ParentSym + "." + s.Name
			}
			leaf := qualName
			if dot := strings.LastIndexByte(leaf, '.'); dot >= 0 && dot+1 < len(leaf) {
				leaf = leaf[dot+1:]
			}
			if qualName == symName || s.Name == symName || leaf == symName {
				if seenInFile[qualName] {
					continue
				}
				seenInFile[qualName] = true
				st := symbolTarget{RelFile: f.Path, SymName: qualName}
				allHits = append(allHits, st)
				if !isTest {
					prodHits = append(prodHits, st)
				}
			}
		}
	}
	if len(prodHits) > 0 {
		return prodHits
	}
	return allHits
}

func findUniqueBareSymbolTarget(files []*astcore.FileFacts, symName string) (symbolTarget, bool) {
	hits := findMatchingBareSymbolTargets(files, symName, false)
	if len(hits) == 1 {
		return hits[0], true
	}
	return symbolTarget{}, false
}
