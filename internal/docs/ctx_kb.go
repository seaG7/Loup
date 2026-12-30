package docs

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func loadDocsOnDemand(repoRoot string, workingFiles, kbDirs []string) ([]model.KBNote, []model.DocSection) {
	var notes []model.KBNote
	var sections []model.DocSection
	sortedFiles := slices.Clone(workingFiles)
	// Prioritize canonical KB paths & `.claude/rules/` over `.agents/rules/` mirrors so non-KB files
	// can never shadow a KBNote and mirror winners match `AuditContextFiles`.
	slices.SortFunc(sortedFiles, func(a, b string) int {
		aKB, bKB := docindex.IsKBPath(a, kbDirs), docindex.IsKBPath(b, kbDirs)
		if aKB != bKB {
			if aKB {
				return -1
			}
			return 1
		}
		aMirror := strings.HasPrefix(strings.ToLower(filepath.ToSlash(a)), ".agents/rules/")
		bMirror := strings.HasPrefix(strings.ToLower(filepath.ToSlash(b)), ".agents/rules/")
		if aMirror != bMirror {
			if !aMirror {
				return -1
			}
			return 1
		}
		return cmp.Compare(a, b)
	})
	seenKBContent := make(map[[32]byte]bool)
	for _, rel := range sortedFiles {
		if !docindex.IsRetrievableDoc(rel) {
			continue
		}
		cleanRel := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(rel, `\`, "/")))
		if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			continue
		}
		full := filepath.Join(repoRoot, cleanRel)
		info, sErr := os.Lstat(full)
		if sErr != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2*1024*1024 {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil || len(raw) == 0 {
			continue
		}
		// Deduplicate mirrored KB/rule files (`.claude/rules/*.md` <-> `.agents/rules/*.md` <-> `.cursor/rules/*.md`)
		// by content hash without suppressing unrelated package READMEs or letting non-KB files shadow KB notes.
		normLower := strings.ToLower(filepath.ToSlash(rel))
		isKBOrRule := docindex.IsKBPath(rel, kbDirs) ||
			strings.HasPrefix(normLower, ".claude/rules/") ||
			strings.HasPrefix(normLower, ".agents/rules/") ||
			strings.HasPrefix(normLower, ".cursor/rules/") ||
			strings.HasPrefix(normLower, ".windsurf/rules/")
		if isKBOrRule {
			normRaw := bytes.TrimSpace(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")))
			if len(normRaw) > 0 {
				h := sha256.Sum256(normRaw)
				if seenKBContent[h] {
					continue
				}
				seenKBContent[h] = true
			}
		}
		if note, ok := docindex.ParseKBNote(rel, raw, kbDirs); ok {
			notes = append(notes, note)
		}
		sections = append(sections, docindex.ParseMarkdown(rel, raw)...)
	}
	docindex.ComputeBacklinks(notes)
	return notes, sections
}

func selectRelevantKBNotes(g *graph.Graph, notes []model.KBNote, targets []string, matchedFiles []*astcore.FileFacts, matchedPaths []string, bm25Hits []docindex.BM25Hit) []model.KBNote {
	notes = docindex.DeduplicateMirroredNotes(notes)
	if len(notes) == 0 {
		return nil
	}
	scores := make(map[string]float64)
	byFile := make(map[string]model.KBNote, len(notes))
	byID := make(map[string]model.KBNote, len(notes))
	for _, n := range notes {
		byFile[n.File] = n
		byID[strings.ToLower(n.ID)] = n
	}

	// Graph-native EdgeDocuments lookup via g.DocsForFile on matched files AND 1-hop imported core contracts!
	// Normalize `"kb:"` CanonicalID prefix emitted by graph.AttachDocs so lookup hits reliably!
	lookupDocNote := func(docRef string) (model.KBNote, bool) {
		if n, ok := byFile[docRef]; ok {
			return n, true
		}
		trimmed := strings.TrimPrefix(docRef, "kb:")
		if n, ok := byFile[trimmed]; ok {
			return n, true
		}
		return model.KBNote{}, false
	}
	graphDirect := make(map[string]bool)
	graphDep := make(map[string]bool)
	if g != nil && len(matchedPaths) > 0 {
		for _, mp := range matchedPaths {
			for _, docRef := range g.DocsForFile(mp) {
				if n, ok := lookupDocNote(docRef); ok && n.Status != "deprecated" && n.Status != "superseded" {
					graphDirect[n.File] = true
				}
			}
		}
		for _, dep := range collectUniqueDeps(g, matchedPaths) {
			for _, docRef := range g.DocsForFile(dep) {
				if n, ok := lookupDocNote(docRef); ok && n.Status == "active" {
					graphDep[n.File] = true
				}
			}
		}
	}

	for _, n := range notes {
		if n.Status == "deprecated" || n.Status == "superseded" {
			continue
		}
		var s float64
		for _, t := range targets {
			tl := strings.ToLower(t)
			if strings.EqualFold(n.ID, t) || n.File == t {
				s += 10.0
			}
			for _, tag := range n.Tags {
				if tag == tl {
					s += 4.0
				}
			}
			for _, ap := range n.AppliesPaths {
				if kbScopeLiteralSegments(ap) == 0 && !isSpecificKBScope(ap) {
					continue
				}
				if pathMatchesScope(t, ap) || strings.HasPrefix(ap, t+"/") {
					s += 6.0
				}
			}
			for _, as := range n.AppliesSyms {
				_, sym, hasHash := strings.Cut(as, "#")
				if as == t || (hasHash && (sym == t || strings.HasSuffix(sym, "."+t))) {
					s += 8.0
				}
			}
			for _, ar := range n.AppliesRoutes {
				if strings.EqualFold(ar, t) || (strings.HasPrefix(t, "/") && strings.Contains(strings.ToLower(ar), tl)) {
					s += 7.0
				}
			}
			for _, at := range n.AppliesTables {
				if strings.EqualFold(at, t) {
					s += 7.0
				}
			}
			for _, ae := range n.AppliesEnv {
				if ae == t {
					s += 7.0
				}
			}
		}
		bestPathScore := 0.0
		bestSymScore := 0.0
		bestAnchorScore := 0.0
		for _, mp := range matchedPaths {
			for _, ap := range n.AppliesPaths {
				if pathMatchesScope(mp, ap) {
					w := kbScopeSpecificityWeight(ap, mp)
					if w > bestPathScore {
						bestPathScore = w
					}
				}
			}
			for _, as := range n.AppliesSyms {
				if fp, _, ok := strings.Cut(as, "#"); ok && fp == mp {
					bestSymScore = 8.0
				}
			}
		}
		for _, mf := range matchedFiles {
			if mf != nil && fileMatchesKBAnchors(mf, n) {
				bestAnchorScore = 6.0
				break
			}
		}
		// Single unified scoring between `ctx` and `ctx --diff`: only apply `g.DocsForFile` direct fallback
		// when AppliesPaths/AppliesSyms did NOT already score the note (eliminates double scoring!).
		if bestPathScore == 0 && bestSymScore == 0 && graphDirect[n.File] {
			bestPathScore = 4.0
		}
		s += bestPathScore + bestSymScore + bestAnchorScore
		if s > 0 {
			if n.Status == "active" {
				s *= 1.25
			}
			scores[n.File] += s
		}
		if graphDep[n.File] {
			scores[n.File] += 1.5
		}
	}

	for _, hit := range bm25Hits {
		if hit.IsNote && hit.Note.Status != "deprecated" && hit.Note.Status != "superseded" {
			scores[hit.Note.File] += hit.Score
			byFile[hit.Note.File] = hit.Note
		}
	}

	// Expand 1-hop [[wikilink]] and backlink neighbors into related KB notes!
	seedFiles := make([]string, 0, len(scores))
	for f := range scores {
		seedFiles = append(seedFiles, f)
	}
	for _, sf := range seedFiles {
		n := byFile[sf]
		for _, link := range append(append([]string(nil), n.Links...), n.Backlinks...) {
			if linked, ok := byID[strings.ToLower(strings.TrimSpace(link))]; ok && linked.Status == "active" {
				if scores[linked.File] == 0 {
					scores[linked.File] = 1.5
				}
			}
		}
	}

	out := make([]model.KBNote, 0, len(scores))
	for f := range scores {
		if n, ok := byFile[f]; ok && n.Status != "deprecated" && n.Status != "superseded" {
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(a, b model.KBNote) int {
		if c := cmp.Compare(scores[b.File], scores[a.File]); c != 0 {
			return c
		}
		return cmp.Compare(a.File, b.File)
	})
	return out
}

func kbScopeLiteralSegments(scope string) int {
	sc := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(scope)), `\`, "/"), "./")
	sc = strings.Trim(sc, "/")
	if sc == "" || sc == "." || sc == "*" || sc == "**" {
		return 0
	}
	segs := 0
	for part := range strings.SplitSeq(sc, "/") {
		if part == "" || part == "." || strings.ContainsAny(part, "*?[") {
			continue
		}
		segs++
	}
	return segs
}

// isSpecificKBScope returns true when an `applies_to` scope is an exact wildcard-free file path
// (including root files like `main.go` or `loup.toml`) OR has at least 2 literal path segments
// (rejecting broad globs like `*`, `**`, `./internal/**`, `src/**`).
func isSpecificKBScope(scope string) bool {
	sc := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(scope)), `\`, "/"), "./")
	sc = strings.Trim(sc, "/")
	if sc == "" || sc == "." {
		return false
	}
	if !strings.ContainsAny(sc, "*?[") && strings.ContainsRune(sc, '.') {
		return true
	}
	return kbScopeLiteralSegments(sc) >= 2
}

func kbScopeSpecificityWeight(scope, matchedPath string) float64 {
	sc := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(scope)), `\`, "/"), "./")
	if sc == matchedPath {
		return 7.0
	}
	segs := kbScopeLiteralSegments(sc)
	switch {
	case segs >= 3:
		return 5.0
	case segs == 2:
		return 3.5
	case segs == 1:
		return 1.0
	default:
		return 0
	}
}

func fileMatchesKBAnchors(f *astcore.FileFacts, n model.KBNote) bool {
	for _, r := range f.Routes {
		for _, ar := range n.AppliesRoutes {
			if strings.EqualFold(r.Path, ar) || strings.EqualFold(r.Method+" "+r.Path, ar) {
				return true
			}
		}
	}
	for _, t := range f.Tables {
		for _, at := range n.AppliesTables {
			if strings.EqualFold(t.Name, at) {
				return true
			}
		}
	}
	for _, e := range f.EnvKeys {
		for _, ae := range n.AppliesEnv {
			if e == ae {
				return true
			}
		}
	}
	return false
}

func selectRelevantDocSections(sections []model.DocSection, targets, matchedPaths []string, bm25Hits []docindex.BM25Hit, skipFiles map[string]bool) []model.DocSection {
	const (
		maxTotalSections = 5
		maxPerSourceFile = 2
	)
	type scoredSec struct {
		sec   model.DocSection
		score int
	}
	seen := make(map[string]bool)
	var cands []scoredSec
	add := func(sec model.DocSection, sc int) {
		if skipFiles[sec.SourceFile] || seen[sec.ID] {
			return
		}
		seen[sec.ID] = true
		if strings.HasPrefix(strings.ToLower(sec.SourceFile), "docs/architecture/") {
			sc -= 2 // Prefer targeted docs/KB/README over sprawling historical spec headings
		}
		cands = append(cands, scoredSec{sec: sec, score: sc})
	}
	for _, hit := range bm25Hits {
		if !hit.IsNote {
			add(hit.Section, 10)
		}
	}
	for _, sec := range sections {
		if skipFiles[sec.SourceFile] || seen[sec.ID] {
			continue
		}
		best := 0
		for _, t := range targets {
			if s := scoreSectionMatch(sec, t); s > best {
				best = s
			}
		}
		for _, mp := range matchedPaths {
			if s := scoreSectionMatch(sec, mp); s > best {
				best = s
			}
		}
		if best >= 2 {
			add(sec, best)
		}
	}
	slices.SortFunc(cands, func(a, b scoredSec) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.sec.SourceFile, b.sec.SourceFile); c != 0 {
			return c
		}
		return cmp.Compare(a.sec.StartLine, b.sec.StartLine)
	})
	hasRootREADME := false
	for _, c := range cands {
		if strings.EqualFold(filepath.Base(c.sec.SourceFile), "readme.md") {
			hasRootREADME = true
			break
		}
	}
	perFile := make(map[string]int)
	var out []model.DocSection
	for _, c := range cands {
		if len(out) >= maxTotalSections {
			break
		}
		lowBase := strings.ToLower(filepath.Base(c.sec.SourceFile))
		if hasRootREADME && strings.HasPrefix(lowBase, "readme.") && strings.HasSuffix(lowBase, ".md") && lowBase != "readme.md" {
			continue
		}
		if perFile[c.sec.SourceFile] >= maxPerSourceFile {
			continue
		}
		perFile[c.sec.SourceFile]++
		out = append(out, c.sec)
	}
	return out
}

func scoreSectionMatch(sec model.DocSection, target string) int {
	t := strings.TrimSpace(target)
	if t == "" {
		return 0
	}
	for _, p := range sec.ReferencedPath {
		if p == t {
			return 9
		}
	}
	for _, sym := range sec.ReferencedSyms {
		if sym == t || strings.HasSuffix(sym, "."+t) {
			return 8
		}
	}
	if sectionMatchesTarget(sec, t) {
		return 4
	}
	return 0
}

func sectionMatchesTarget(sec model.DocSection, target string) bool {
	for _, p := range sec.ReferencedPath {
		if p == target || strings.HasPrefix(p, target+"/") || strings.HasPrefix(target, p+"/") {
			return true
		}
	}
	for _, s := range sec.ReferencedSyms {
		if strings.TrimSuffix(s, "()") == target {
			return true
		}
	}
	for _, sc := range sec.ExplicitScopes {
		pre := strings.TrimSuffix(strings.TrimSuffix(sc, "**"), "/")
		if pre != "" && (target == pre || strings.HasPrefix(target, pre+"/")) {
			return true
		}
		if ok, _ := path.Match(sc, target); ok {
			return true
		}
	}
	return false
}
