package docs

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const MemoryFileRelPath = docindex.MemoryMDRelPath

// MemoryEntry represents one zero-YAML decision line (legacy alias backed by docindex.LoadMemoryRecords).
type MemoryEntry struct {
	Scope string `json:"scope"`
	Text  string `json:"text"`
}

// LoadMemoryNotes loads `.loup/memory.jsonl` + legacy `.loup/memory.md` from repoRoot if present.
func LoadMemoryNotes(repoRoot string) []MemoryEntry {
	recs := docindex.LoadMemoryRecords(repoRoot)
	if len(recs) == 0 {
		return nil
	}
	out := make([]MemoryEntry, 0, len(recs))
	for _, r := range recs {
		out = append(out, MemoryEntry{Scope: r.Scope, Text: r.Text})
	}
	return out
}

// ParseMemoryNotes parses lines of the form `- [<scope>] <decision text>` from `.loup/memory.md`.
func ParseMemoryNotes(raw []byte) []MemoryEntry {
	recs := docindex.ParseMemoryMD(raw)
	out := make([]MemoryEntry, 0, len(recs))
	for _, r := range recs {
		out = append(out, MemoryEntry{Scope: r.Scope, Text: r.Text})
	}
	return out
}

func mergeMemoryRecords(recs []model.MemoryRecord, legacy []MemoryEntry) []model.MemoryRecord {
	if len(legacy) == 0 {
		return recs
	}
	merged := make([]model.MemoryRecord, 0, len(recs)+len(legacy))
	merged = append(merged, recs...)
	for _, m := range legacy {
		merged = append(merged, model.MemoryRecord{
			ID:     docindex.MemoryRecordID(m.Scope, m.Text),
			Kind:   "invariant",
			Scope:  m.Scope,
			Text:   m.Text,
			Status: "active",
		})
	}
	return docindex.DeduplicateActiveMemories(merged)
}

// bm25SearchCodeFiles ranks non-test repository code files using pure-Go BM25 over
// path segments, exported symbol names, routes, SQL tables, and code invariants so
// `loup ctx "mutation testing"` or `loup ctx --task "..."` works even with 0 KB notes!
func bm25SearchCodeFiles(files []*astcore.FileFacts, query string, topK int) []*astcore.FileFacts {
	qTerms := tokenizeCodeQuery(query)
	if len(qTerms) == 0 || len(files) == 0 {
		return nil
	}

	type codeDoc struct {
		file  *astcore.FileFacts
		tf    map[string]int
		dl    int
		score float64
	}
	var docs []codeDoc
	df := make(map[string]int)
	totalLen := 0

	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		var tokens []string
		// Weight path segments & filename stem 2x
		pathToks := tokenizeCodeQuery(f.Path)
		tokens = append(tokens, pathToks...)
		tokens = append(tokens, pathToks...)
		for _, s := range f.Symbols {
			if s.Exported || astcore.IsFuncKind(s.Kind) {
				tokens = append(tokens, tokenizeCodeQuery(s.Name)...)
			}
		}
		for _, r := range f.Routes {
			tokens = append(tokens, tokenizeCodeQuery(r.Path)...)
		}
		for _, tb := range f.Tables {
			tokens = append(tokens, tokenizeCodeQuery(tb.Name)...)
		}
		for _, inv := range f.Invariants {
			tokens = append(tokens, tokenizeCodeQuery(inv.Text)...)
		}
		if len(tokens) == 0 {
			continue
		}
		tf := make(map[string]int, len(tokens))
		for _, tok := range tokens {
			tf[tok]++
		}
		for tok := range tf {
			df[tok]++
		}
		totalLen += len(tokens)
		docs = append(docs, codeDoc{file: f, tf: tf, dl: len(tokens)})
	}
	if len(docs) == 0 {
		return nil
	}
	avgDL := float64(totalLen) / float64(len(docs))
	const k1, bParam = 1.5, 0.75
	nDocs := float64(len(docs))

	for i := range docs {
		d := &docs[i]
		score := 0.0
		for _, qt := range qTerms {
			freq := float64(d.tf[qt])
			if freq == 0 {
				continue
			}
			docFreq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
			score += idf * (freq * (k1 + 1.0)) / (freq + k1*(1.0-bParam+bParam*float64(d.dl)/avgDL))
		}
		d.score = score
	}
	slices.SortFunc(docs, func(a, b codeDoc) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(a.file.Path, b.file.Path)
	})
	var out []*astcore.FileFacts
	for _, d := range docs {
		if d.score <= 0 || len(out) >= topK {
			break
		}
		out = append(out, d.file)
	}
	return out
}

func tokenizeCodeQuery(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 2 {
			tok := strings.ToLower(cur.String())
			if !isCodeQueryStopWord(tok) {
				out = append(out, tok)
			}
		}
		cur.Reset()
	}
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			// Split camelCase / PascalCase boundaries (`CheckRuleTampering` -> `check`, `rule`, `tampering`)
			if i > 0 && unicode.IsUpper(r) && unicode.IsLower(runes[i-1]) {
				flush()
			}
			cur.WriteRune(unicode.ToLower(r))
		} else {
			flush()
		}
	}
	flush()
	return out
}

func isCodeQueryStopWord(w string) bool {
	switch w {
	case "the", "and", "for", "with", "from", "into", "that", "this", "add", "fix", "use", "get", "set", "new",
		"go", "ts", "tsx", "js", "py", "rs", "md", "src", "internal", "pkg", "cmd", "lib", "app":
		return true
	}
	return false
}

// renderConstraintsSections emits Shift-Left rules & code-anchored invariants + `.loup/memory.md`
// BEFORE file contracts so AI agents see hard constraints and invariants first, even under tight budgets.
func renderConstraintsSections(b *strings.Builder, capChars int, g *graph.Graph, files []*astcore.FileFacts, focusFiles []*astcore.FileFacts, focusPaths []string, opts ContextOptions) {
	byPath := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byPath[f.Path] = f
		}
	}

	// 1. Active Rules matching target files/domains
	if len(opts.ActiveRules) > 0 && len(focusPaths) > 0 && b.Len() < capChars-80 {
		var matchedRules []model.RuleSpec
		for _, r := range opts.ActiveRules {
			if ruleAppliesToAnyPath(r, focusPaths) {
				matchedRules = append(matchedRules, r)
			}
		}
		if len(matchedRules) > 0 {
			b.WriteString("[Active Rules]\n")
			for i, r := range matchedRules {
				if i >= 5 || b.Len() >= capChars-60 {
					break
				}
				msg := cmp.Or(r.Message, r.Description)
				if len(r.DenyTargets) > 0 {
					fmt.Fprintf(b, "- `%s` (%s -> deny %s): %s\n", r.ID, r.Kind, strings.Join(r.DenyTargets[:min(3, len(r.DenyTargets))], ", "), msg)
				} else {
					fmt.Fprintf(b, "- `%s` (%s): %s\n", r.ID, r.Kind, msg)
				}
			}
		}
	}

	// 2. Code-Anchored Invariants (<=4), Scope-Specificity-Sorted Memory (<=4), & Waivers (<=2) — dedicated slots so memories NEVER starve!
	if b.Len() < capChars-80 {
		var codeLines, memLines, waiverLines []string
		seen := make(map[string]bool)
		addTo := func(dst *[]string, limit int, line string) {
			if !seen[line] && len(*dst) < limit {
				seen[line] = true
				*dst = append(*dst, line)
			}
		}
		for _, mf := range focusFiles {
			if mf == nil {
				continue
			}
			for _, inv := range mf.Invariants {
				symTag := ""
				if inv.Symbol != "" {
					symTag = " (" + inv.Symbol + ")"
				}
				addTo(&codeLines, 4, fmt.Sprintf("- `%s:%d`%s: %s", mf.Path, inv.Line, symTag, inv.Text))
			}
			for _, dir := range mf.Directives {
				if dir.Kind == "allow" && dir.Reason != "" {
					addTo(&waiverLines, 2, fmt.Sprintf("- `[waiver %s]` `%s:%d`: %s", dir.RuleID, mf.Path, dir.Line, dir.Reason))
				}
			}
		}
		if g != nil && len(focusPaths) > 0 {
			for _, dep := range collectUniqueDeps(g, focusPaths) {
				if df := byPath[dep]; df != nil {
					for _, inv := range df.Invariants {
						addTo(&codeLines, 4, fmt.Sprintf("- `[dep]` `%s:%d`: %s", df.Path, inv.Line, inv.Text))
					}
				}
			}
		}
		allMems := docindex.SortMemoriesBySpecificity(mergeMemoryRecords(opts.MemoryRecords, opts.MemoryNotes))
		for _, mem := range allMems {
			matched := false
			for _, mp := range focusPaths {
				if docindex.MemoryScopeMatchesPath(mp, mem.Scope) {
					matched = true
					break
				}
			}
			if !matched {
				for _, t := range opts.Targets {
					if docindex.MemoryScopeMatchesPath(t, mem.Scope) || strings.EqualFold(t, mem.Scope) {
						matched = true
						break
					}
				}
			}
			if matched {
				kindTag := cmp.Or(mem.Kind, "memory")
				addTo(&memLines, 4, fmt.Sprintf("- `[%s:%s]` %s", kindTag, mem.Scope, mem.Text))
			}
		}
		combined := make([]string, 0, len(codeLines)+len(memLines)+len(waiverLines))
		combined = append(combined, codeLines...)
		combined = append(combined, memLines...)
		combined = append(combined, waiverLines...)
		if len(combined) > 0 {
			b.WriteString("[Invariants & Memory]\n")
			for _, l := range combined {
				if b.Len() >= capChars-40 {
					break
				}
				b.WriteString(l + "\n")
			}
		}
	}
}

// renderBranchHandoff emits compact 1-shot session resume context for `--diff` / MCP `diff: true`.
func renderBranchHandoff(b *strings.Builder, capChars int, lines []string) {
	if len(lines) == 0 || b.Len() >= capChars-60 {
		return
	}
	b.WriteString("[Branch Handoff]\n")
	for _, line := range lines {
		if b.Len()+len(line)+4 >= capChars {
			break
		}
		fmt.Fprintf(b, "- %s\n", line)
	}
}

// renderHotspotsSection emits cached rework & hidden co-change partners (0 cold git-log penalty).
func renderHotspotsSection(b *strings.Builder, capChars int, hotspots []string) {
	if len(hotspots) == 0 || b.Len() >= capChars-60 {
		return
	}
	b.WriteString("[Hotspots & Co-Change]\n")
	for i, hs := range hotspots {
		if i >= 4 || b.Len() >= capChars-40 {
			break
		}
		fmt.Fprintf(b, "- %s\n", hs)
	}
}

// renderReusableHelpers surfaces BM25-ranked exported helpers in the same domain(s) as focusFiles
// to prevent AI agents from reinventing existing utilities.
func renderReusableHelpers(b *strings.Builder, capChars int, files []*astcore.FileFacts, focusFiles []*astcore.FileFacts, focusPaths []string, queryText string) {
	if len(focusPaths) == 0 || b.Len() >= capChars-80 {
		return
	}
	focusSet := make(map[string]bool, len(focusPaths))
	domSet := make(map[string]bool)
	var queryParts []string
	if strings.TrimSpace(queryText) != "" {
		queryParts = append(queryParts, queryText)
	}
	for _, mp := range focusPaths {
		focusSet[mp] = true
		domSet[graph.InferDomain(mp)] = true
		queryParts = append(queryParts, mp)
	}
	for _, ff := range focusFiles {
		if ff == nil {
			continue
		}
		for i, s := range ff.Symbols {
			if i >= 10 {
				break
			}
			if s.Exported || astcore.IsFuncKind(s.Kind) {
				queryParts = append(queryParts, s.Name)
			}
		}
	}
	rawTerms := tokenizeCodeQuery(strings.Join(queryParts, " "))
	seenQT := make(map[string]bool, len(rawTerms))
	qTerms := make([]string, 0, len(rawTerms))
	for _, qt := range rawTerms {
		if !seenQT[qt] {
			seenQT[qt] = true
			qTerms = append(qTerms, qt)
		}
	}

	type helperCand struct {
		path  string
		line  int
		sig   string
		tf    map[string]int
		dl    int
		score float64
	}
	var cands []helperCand
	df := make(map[string]int)
	totalLen := 0
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) || focusSet[f.Path] || !domSet[graph.InferDomain(f.Path)] {
			continue
		}
		for _, s := range f.Symbols {
			if !s.Exported || !astcore.IsFuncKind(s.Kind) {
				continue
			}
			sig := cmp.Or(s.Signature, s.Name)
			if len(sig) > 90 {
				sig = truncateUTF8Doc(sig, 87) + "..."
			}
			toks := tokenizeCodeQuery(f.Path + " " + s.Name + " " + s.Signature)
			tf := make(map[string]int, len(toks))
			for _, tok := range toks {
				tf[tok]++
			}
			for tok := range tf {
				df[tok]++
			}
			totalLen += max(1, len(toks))
			cands = append(cands, helperCand{
				path: f.Path,
				line: s.StartLine,
				sig:  sig,
				tf:   tf,
				dl:   max(1, len(toks)),
			})
		}
	}
	if len(cands) == 0 {
		return
	}

	if len(qTerms) > 0 {
		avgDL := float64(totalLen) / float64(len(cands))
		const k1, bParam = 1.5, 0.75
		nDocs := float64(len(cands))
		for i := range cands {
			c := &cands[i]
			score := 0.0
			for _, qt := range qTerms {
				freq := float64(c.tf[qt])
				if freq == 0 {
					continue
				}
				docFreq := float64(df[qt])
				idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
				score += idf * (freq * (k1 + 1.0)) / (freq + k1*(1.0-bParam+bParam*float64(c.dl)/avgDL))
			}
			c.score = score
		}
	}
	slices.SortFunc(cands, func(a, b helperCand) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.path, b.path); c != 0 {
			return c
		}
		return cmp.Compare(a.line, b.line)
	})

	b.WriteString("[Reusable Domain Helpers]\n")
	limit := min(6, len(cands))
	for i := range limit {
		if b.Len() >= capChars-40 {
			break
		}
		fmt.Fprintf(b, "- `%s:%d` %s\n", cands[i].path, cands[i].line, cands[i].sig)
	}
}

func ruleAppliesToAnyPath(r model.RuleSpec, paths []string) bool {
	for _, sc := range r.Scope {
		for _, p := range paths {
			if pathMatchesScope(p, sc) {
				return true
			}
		}
	}
	return false
}
