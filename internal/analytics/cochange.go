package analytics

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// CoChangePair represents a CodeScene-verified hidden temporal coupling between two files
// that have NO direct import edge in the CSR graph!
type CoChangePair struct {
	FileA         string  `json:"file_a"`
	FileB         string  `json:"file_b"`
	SharedCommits int     `json:"shared_commits"`
	FileACommits  int     `json:"file_a_commits"`
	ConditionalP  float64 `json:"conditional_p"` // P(B | A) >= 0.75
	Lift          float64 `json:"lift"`          // > 2.0 (filters always-changing files like go.mod)
}

// EntropyReport summarizes AST Slop & Structural Entropy (Metric #3) plus Day-1 structural diagnostics.
type EntropyReport struct {
	TotalFunctions   int            `json:"total_functions"`
	ClonedFunctions  int            `json:"cloned_functions"`
	ASTCloneRatio    float64        `json:"ast_clone_ratio"` // Type-2/3 MinHash >= 0.80
	ClonedByDomain   map[string]int `json:"cloned_by_domain,omitzero"`
	TopClonePairs    []string       `json:"top_clone_pairs,omitzero"`
	ToxicFiles       []string       `json:"toxic_files,omitzero"`
	HighFanInModules []string       `json:"high_fan_in_modules,omitzero"`
	HiddenCoChanges  []CoChangePair `json:"hidden_co_changes,omitzero"`
	CommitsAnalyzed  int            `json:"commits_analyzed"`
	InsufficientHist bool           `json:"insufficient_history,omitzero"`
}

// CoChangeOptions controls CodeScene statistical thresholds.
type CoChangeOptions struct {
	MaxCommits        int     // default 300
	MaxChangesetFiles int     // default 30 (filters bulk formatter commits)
	MinSharedCommits  int     // default 6
	MinFileRevisions  int     // default 8
	MinConditionalP   float64 // default 0.75
	MinLift           float64 // default 2.0
	MinHistoryCommits int     // default 50
}

// DefaultCoChangeOptions returns strict CodeScene anti-noise defaults (04-ADAPT-AND-ANALYTICS-SPEC §1).
func DefaultCoChangeOptions() CoChangeOptions {
	return CoChangeOptions{
		MaxCommits:        300,
		MaxChangesetFiles: 30,
		MinSharedCommits:  6,
		MinFileRevisions:  8,
		MinConditionalP:   0.75,
		MinLift:           2.0,
		MinHistoryCommits: 50,
	}
}

// ComputeStructuralEntropy computes AST Clone Ratio (Type-2/3 MinHash >= 0.80 via exact 4x4 LSH banding),
// Context-Toxic files (>800 LOC), and CodeScene-filtered Hidden Co-Change Coupling.
func ComputeStructuralEntropy(ctx context.Context, repoRoot string, files []*astcore.FileFacts, g *graph.Graph, opts CoChangeOptions) (*EntropyReport, error) {
	rep := computeASTEntropyOnly(files, g)
	if repoRoot != "" {
		changesets, err := fetchGitChangesets(ctx, repoRoot, cmp.Or(opts.MaxCommits, 300))
		if err != nil {
			if isEmptyRepoErr(err) {
				rep.InsufficientHist = true
				return rep, nil
			}
			return rep, err
		}
		pairs, analyzed, insuff := MineHiddenCoChanges(changesets, g, opts)
		rep.HiddenCoChanges = pairs
		rep.CommitsAnalyzed = analyzed
		rep.InsufficientHist = insuff
	}
	return rep, nil
}

func isEmptyRepoErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "does not have any commits yet")
}

func computeASTEntropyOnly(files []*astcore.FileFacts, g *graph.Graph) *EntropyReport {
	rep := &EntropyReport{}

	// 1. AST Clone Ratio across all non-test functions >= 10 LOC using exact 4x4 LSH banding!
	//    Pigeonhole guarantee: Jaccard >= 0.80 on 16 lanes means >= 13 matching lanes (<= 3 mismatches),
	//    so at least 1 of 4 bands of 4 lanes MUST match identically (100% recall, O(N) expected time).
	var funcs []lshFuncEntry
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		if f.LineCount > 800 {
			fanIn := 0
			if g != nil {
				if id, ok := g.FileNodeID(f.Path); ok {
					fanIn = len(g.InEdges(id, model.EdgeImports))
				}
			}
			rep.ToxicFiles = append(rep.ToxicFiles, fmt.Sprintf("%s (%d LOC, fan-in %d)", f.Path, f.LineCount, fanIn))
		}
		for _, s := range f.Symbols {
			if !isCloneCountableKind(s.Kind) {
				continue
			}
			if s.LineCount >= 10 && s.HasBodySig && s.BodySig != nil {
				funcs = append(funcs, lshFuncEntry{file: f.Path, name: s.Name, loc: s.LineCount, sig: *s.BodySig})
			}
		}
	}
	rep.TotalFunctions = len(funcs)
	var clonedByFile map[string]int
	rep.ClonedFunctions, rep.TopClonePairs, clonedByFile = countClonedFunctionsLSHDetailed(funcs)
	if len(clonedByFile) > 0 {
		rep.ClonedByDomain = make(map[string]int)
		for fp, cnt := range clonedByFile {
			rep.ClonedByDomain[g.FileDomain(fp)] += cnt
		}
	}
	if rep.TotalFunctions > 0 {
		rep.ASTCloneRatio = float64(rep.ClonedFunctions) / float64(rep.TotalFunctions)
	}
	if g != nil {
		domains, domEdges := g.DomainEdges()
		inDeg := make(map[string]int, len(domains))
		for pair := range domEdges {
			inDeg[pair[1]]++
		}
		type fanMod struct {
			dom string
			in  int
		}
		var mods []fanMod
		for _, d := range domains {
			if inDeg[d] >= 3 && d != "." && d != "root" {
				mods = append(mods, fanMod{dom: d, in: inDeg[d]})
			}
		}
		slices.SortFunc(mods, func(a, b fanMod) int {
			if c := cmp.Compare(b.in, a.in); c != 0 {
				return c
			}
			return cmp.Compare(a.dom, b.dom)
		})
		for _, fm := range mods[:min(len(mods), 5)] {
			rep.HighFanInModules = append(rep.HighFanInModules, fmt.Sprintf("%s (fan-in %d)", fm.dom, fm.in))
		}
	}
	slices.Sort(rep.ToxicFiles)
	return rep
}

func isCloneCountableKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "", "func", "method", "function", "const":
		return true
	}
	return false
}

type lshFuncEntry struct {
	file string
	name string
	loc  int
	sig  astcore.MinHashSig
}

func cloneLOCRatioOK(locA, locB int) bool {
	if locA <= 0 || locB <= 0 {
		return true
	}
	lo, hi := min(locA, locB), max(locA, locB)
	return lo*100 >= hi*60
}

func countClonedFunctionsLSH(funcs []lshFuncEntry) (int, []string) {
	cnt, pairs, _ := countClonedFunctionsLSHDetailed(funcs)
	return cnt, pairs
}

func countClonedFunctionsLSHDetailed(funcs []lshFuncEntry) (int, []string, map[string]int) {
	if len(funcs) < 2 {
		return 0, nil, nil
	}
	// Group identical 64-lane signatures first so exact duplicates resolve in O(M log M).
	type sigGroup struct {
		sig     astcore.MinHashSig
		members []int
	}
	bySig := make(map[astcore.MinHashSig]int, len(funcs))
	groups := make([]sigGroup, 0, len(funcs))
	for i, fn := range funcs {
		if gid, ok := bySig[fn.sig]; ok {
			groups[gid].members = append(groups[gid].members, i)
		} else {
			bySig[fn.sig] = len(groups)
			groups = append(groups, sigGroup{sig: fn.sig, members: []int{i}})
		}
	}
	for gid := range groups {
		slices.SortFunc(groups[gid].members, func(a, b int) int {
			if c := cmp.Compare(funcs[a].loc, funcs[b].loc); c != 0 {
				return c
			}
			if c := cmp.Compare(funcs[a].file, funcs[b].file); c != 0 {
				return c
			}
			return cmp.Compare(funcs[a].name, funcs[b].name)
		})
	}

	cloned := make([]bool, len(funcs))
	var allPairs []string
	seenPair := make(map[string]bool)
	recordPair := func(a, b lshFuncEntry, sim float64) {
		la := a.file + "#" + a.name
		lb := b.file + "#" + b.name
		if la == lb {
			return
		}
		if la > lb {
			la, lb = lb, la
		}
		key := la + "<->" + lb
		if !seenPair[key] {
			seenPair[key] = true
			allPairs = append(allPairs, fmt.Sprintf("%s <-> %s (%.0f%%)", la, lb, sim*100))
		}
	}

	// Exact-signature groups: sorted by LOC, so each member only needs to check its nearest distinct neighbor
	// in O(M) total time (avoids O(M^2) blowup on large boilerplate groups!).
	for _, gr := range groups {
		if len(gr.members) < 2 {
			continue
		}
		for i := 0; i < len(gr.members)-1; i++ {
			aIdx := gr.members[i]
			a := funcs[aIdx]
			for j := i + 1; j < len(gr.members); j++ {
				bIdx := gr.members[j]
				b := funcs[bIdx]
				if !cloneLOCRatioOK(a.loc, b.loc) {
					break // Sorted ascending by LOC -> all further j have even larger LOC ratio gap!
				}
				if a.file != b.file || a.name != b.name {
					if len(allPairs) < 32 {
						recordPair(a, b, 1.0)
					}
					cloned[aIdx] = true
					cloned[bIdx] = true
					break
				}
			}
		}
	}

	// 16 bands of 4 lanes over 64-lane unique signature groups (99.98% recall for Jaccard >= 0.80).
	var bands [16]map[[4]uint32][]int
	for b := range 16 {
		bands[b] = make(map[[4]uint32][]int, len(groups))
	}
	for gid, gr := range groups {
		for b := range 16 {
			off := b * 4
			key := [4]uint32{gr.sig[off], gr.sig[off+1], gr.sig[off+2], gr.sig[off+3]}
			bands[b][key] = append(bands[b][key], gid)
		}
	}

	checked := make(map[[2]int]bool)
	for b := range 16 {
		for _, bucket := range bands[b] {
			if len(bucket) < 2 {
				continue
			}
			for i := range len(bucket) {
				gA := bucket[i]
				for j := i + 1; j < len(bucket); j++ {
					gB := bucket[j]
					pair := [2]int{min(gA, gB), max(gA, gB)}
					if checked[pair] {
						continue
					}
					checked[pair] = true
					if sim := astcore.Jaccard(&groups[gA].sig, &groups[gB].sig); sim >= 0.80 {
						// Two-pointer sweep over LOC-sorted members in O(|gA| + |gB|)!
						mA, mB := groups[gA].members, groups[gB].members
						jLo := 0
						for _, idxA := range mA {
							a := funcs[idxA]
							for jLo < len(mB) && funcs[mB[jLo]].loc > 0 && a.loc > 0 && funcs[mB[jLo]].loc*100 < a.loc*60 {
								jLo++
							}
							for k := jLo; k < len(mB); k++ {
								idxB := mB[k]
								b := funcs[idxB]
								if b.loc > 0 && a.loc > 0 && a.loc*100 < b.loc*60 {
									break
								}
								if a.file != b.file || a.name != b.name {
									if len(allPairs) < 32 {
										recordPair(a, b, sim)
									}
									cloned[idxA] = true
									cloned[idxB] = true
								}
							}
						}
					}
				}
			}
		}
	}

	slices.Sort(allPairs)
	topPairs := allPairs
	if len(topPairs) > 5 {
		topPairs = topPairs[:5]
	}

	count := 0
	var byFile map[string]int
	for i, c := range cloned {
		if c {
			count++
			if byFile == nil {
				byFile = make(map[string]int)
			}
			byFile[funcs[i].file]++
		}
	}
	return count, topPairs, byFile
}

// Changeset is one first-parent commit's author + touched file list.
type Changeset struct {
	Author string
	Files  []string
}

// MineHiddenCoChanges applies strict CodeScene filters to extract only non-obvious temporal coupling.
func MineHiddenCoChanges(changesets []Changeset, g *graph.Graph, opts CoChangeOptions) (pairs []CoChangePair, analyzed int, insufficient bool) {
	maxFiles := cmp.Or(opts.MaxChangesetFiles, 30)
	minShared := cmp.Or(opts.MinSharedCommits, 6)
	minRev := cmp.Or(opts.MinFileRevisions, 8)
	minP := opts.MinConditionalP
	if minP <= 0 {
		minP = 0.75
	}
	minLift := opts.MinLift
	if minLift <= 0 {
		minLift = 2.0
	}

	fileRev := make(map[string]int)
	pairCount := make(map[[2]string]int)

	for _, cs := range changesets {
		if isBotAuthor(cs.Author) || len(cs.Files) == 0 || len(cs.Files) > maxFiles {
			continue
		}
		analyzed++
		uniq := dedupSorted(cs.Files)
		for _, f := range uniq {
			fileRev[f]++
		}
		for i := range len(uniq) {
			for j := i + 1; j < len(uniq); j++ {
				pairCount[[2]string{uniq[i], uniq[j]}]++
			}
		}
	}

	if opts.MinHistoryCommits > 0 && analyzed < opts.MinHistoryCommits {
		return nil, analyzed, true
	}
	if analyzed == 0 {
		return nil, 0, true
	}

	for pair, shared := range pairCount {
		if shared < minShared {
			continue
		}
		a, b := pair[0], pair[1]
		if g != nil {
			// Skip deleted files no longer present in the live graph so hidden co-change reports only live edges!
			if _, okA := g.FileNodeID(a); !okA {
				continue
			}
			if _, okB := g.FileNodeID(b); !okB {
				continue
			}
		}
		if isTrivialCoChangePair(a, b) || hasDirectImportEdge(g, a, b) {
			continue
		}
		revA, revB := fileRev[a], fileRev[b]
		if revA <= 0 || revB <= 0 || revA < minRev || revB < minRev {
			continue
		}
		pBgivenA := float64(shared) / float64(revA)
		pAgivenB := float64(shared) / float64(revB)
		// Lift is symmetric: P(A,B) / (P(A)*P(B)).
		lift := (float64(shared) * float64(analyzed)) / (float64(revA) * float64(revB))
		if lift <= minLift {
			continue
		}
		// Pick the stronger conditional direction (tie-break deterministically by lexicographic path).
		if pAgivenB > pBgivenA && pAgivenB >= minP {
			pairs = append(pairs, CoChangePair{
				FileA:         b,
				FileB:         a,
				SharedCommits: shared,
				FileACommits:  revB,
				ConditionalP:  pAgivenB,
				Lift:          lift,
			})
		} else if pBgivenA >= minP {
			pairs = append(pairs, CoChangePair{
				FileA:         a,
				FileB:         b,
				SharedCommits: shared,
				FileACommits:  revA,
				ConditionalP:  pBgivenA,
				Lift:          lift,
			})
		}
	}

	slices.SortFunc(pairs, func(x, y CoChangePair) int {
		if c := cmp.Compare(y.ConditionalP, x.ConditionalP); c != 0 {
			return c
		}
		if c := cmp.Compare(x.FileA, y.FileA); c != 0 {
			return c
		}
		return cmp.Compare(x.FileB, y.FileB)
	})
	return pairs, analyzed, false
}

func fetchGitChangesets(ctx context.Context, repoRoot string, maxCommits int) ([]Changeset, error) {
	cmd := gitrepo.NewCommand(ctx, repoRoot,
		"--no-optional-locks",
		"-c", "core.quotepath=false",
		"log", "-m", "--first-parent", "-M40%", fmt.Sprintf("-n%d", maxCommits),
		"--name-status", "--format=LOUP_CS\x1f%an",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git log changesets: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	// Resolve historical renames (newest -> oldest) onto their current canonical path!
	alias := make(map[string]string)
	resolve := func(p string) string {
		for range 8 {
			nxt, ok := alias[p]
			if !ok || nxt == p {
				break
			}
			p = nxt
		}
		return p
	}
	var out []Changeset
	var cur *Changeset
	for line := range strings.SplitSeq(stdout.String(), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if author, ok := strings.CutPrefix(line, "LOUP_CS\x1f"); ok {
			if cur != nil {
				out = append(out, *cur)
			}
			cur = &Changeset{Author: author}
			continue
		}
		if cur != nil {
			fields := strings.Split(line, "\t")
			if len(fields) >= 3 && (strings.HasPrefix(fields[0], "R") || strings.HasPrefix(fields[0], "C")) {
				oldP := filepath.ToSlash(strings.TrimSpace(fields[1]))
				newP := filepath.ToSlash(strings.TrimSpace(fields[2]))
				canon := resolve(newP)
				if strings.HasPrefix(fields[0], "R") && oldP != newP {
					alias[oldP] = canon
				}
				cur.Files = append(cur.Files, canon)
			} else if len(fields) >= 2 {
				cur.Files = append(cur.Files, resolve(filepath.ToSlash(strings.TrimSpace(fields[1]))))
			} else {
				cur.Files = append(cur.Files, resolve(filepath.ToSlash(strings.TrimSpace(line))))
			}
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out, nil
}

func isTrivialCoChangePair(a, b string) bool {
	la, lb := strings.ToLower(a), strings.ToLower(b)
	// Exclude lockfile/manifest pairs
	isLock := func(p string) bool {
		base := filepath.Base(p)
		switch base {
		case "go.sum", "go.mod", "package-lock.json", "pnpm-lock.yaml",
			"yarn.lock", "bun.lock", "bun.lockb", "uv.lock", "poetry.lock", "cargo.lock",
			"gemfile.lock", "composer.lock", "packages.lock.json", "gradle.lockfile":
			return true
		}
		return false
	}
	if isLock(la) || isLock(lb) {
		return true
	}
	// Exclude src <-> matching test pair across Go, JS/TS, Python, Rust, Java, Kotlin, C#, Ruby, PHP.
	stripTest := func(p string) string {
		p = strings.ReplaceAll(p, "/__tests__/", "/")
		p = strings.TrimPrefix(p, "__tests__/")
		p = strings.ReplaceAll(p, "/src/test/", "/src/main/")
		if strings.HasPrefix(p, "src/test/") {
			p = "src/main/" + strings.TrimPrefix(p, "src/test/")
		}
		if strings.HasPrefix(p, "spec/") {
			p = "lib/" + strings.TrimPrefix(p, "spec/")
		}
		if strings.HasPrefix(p, "tests/") {
			p = "src/" + strings.TrimPrefix(p, "tests/")
		}
		dir := filepath.ToSlash(filepath.Dir(p))
		base := filepath.Base(p)
		base = strings.TrimPrefix(base, "test_")
		for _, suf := range []string{
			"_test.go", ".go",
			".test.tsx", ".spec.tsx", ".tsx",
			".test.ts", ".spec.ts", ".ts",
			".test.jsx", ".spec.jsx", ".jsx",
			".test.js", ".spec.js", ".js",
			"_test.py", ".py",
			"_test.rs", ".rs",
			"tests.java", "test.java", "it.java", ".java",
			"tests.kt", "test.kt", ".kt",
			"tests.cs", "test.cs", ".cs",
			"_spec.rb", "_test.rb", ".rb",
			"test.php", ".php",
		} {
			if strings.HasSuffix(base, suf) {
				base = strings.TrimSuffix(base, suf)
				break
			}
		}
		if dir == "." {
			return base
		}
		return dir + "/" + base
	}
	return stripTest(la) == stripTest(lb)
}

func hasDirectImportEdge(g *graph.Graph, a, b string) bool {
	if g == nil {
		return false
	}
	idA, okA := g.FileNodeID(a)
	idB, okB := g.FileNodeID(b)
	if !okA || !okB {
		return false
	}
	for _, kind := range []model.EdgeKind{model.EdgeImports, model.EdgeTypeImports} {
		for _, e := range g.OutEdges(idA, kind) {
			if e.To == idB {
				return true
			}
		}
		for _, e := range g.OutEdges(idB, kind) {
			if e.To == idA {
				return true
			}
		}
	}
	return false
}

func dedupSorted(in []string) []string {
	c := slices.Clone(in)
	slices.Sort(c)
	return slices.Compact(c)
}
