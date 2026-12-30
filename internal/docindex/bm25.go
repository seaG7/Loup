package docindex

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/model"
)

// BM25Hit is a ranked concept-search match over KB notes or Markdown doc sections.
type BM25Hit struct {
	IsNote  bool
	Note    model.KBNote
	Section model.DocSection
	Score   float64
}

type bm25Doc struct {
	isNote  bool
	note    model.KBNote
	section model.DocSection
	tf      map[string]float64
	length  float64
}

// DocSearchIndex caches pre-tokenized KBNotes and DocSections so repeated queries
// (e.g. multi-pass `loup ctx`) never re-tokenize every Markdown note from scratch.
type DocSearchIndex struct {
	docs  []bm25Doc
	df    map[string]int
	avgDL float64
}

// BuildDocSearchIndex pre-tokenizes KB notes and doc sections into a reusable BM25 index.
func BuildDocSearchIndex(notes []model.KBNote, sections []model.DocSection) *DocSearchIndex {
	idx := &DocSearchIndex{
		docs: make([]bm25Doc, 0, len(notes)+len(sections)),
		df:   make(map[string]int),
	}
	var totalLen float64
	addDoc := func(d bm25Doc) {
		if d.length == 0 {
			return
		}
		idx.docs = append(idx.docs, d)
		totalLen += d.length
		for tok := range d.tf {
			idx.df[tok]++
		}
	}
	for _, n := range notes {
		tf := make(map[string]float64)
		addWeightedTokens(tf, n.Title, 3.0)
		addWeightedTokens(tf, n.ID, 2.5)
		addWeightedTokens(tf, n.Summary, 2.0)
		for _, tag := range n.Tags {
			addWeightedTokens(tf, tag, 2.5)
		}
		for _, p := range n.AppliesPaths {
			addWeightedTokens(tf, p, 1.5)
		}
		for _, s := range n.AppliesSyms {
			addWeightedTokens(tf, s, 2.0)
		}
		addWeightedTokens(tf, n.Body, 1.0)
		addDoc(bm25Doc{isNote: true, note: n, tf: tf, length: sumWeights(tf)})
	}
	for _, sec := range sections {
		tf := make(map[string]float64)
		addWeightedTokens(tf, sec.Heading, 3.0)
		addWeightedTokens(tf, sec.SourceFile, 1.5)
		for _, p := range sec.ReferencedPath {
			addWeightedTokens(tf, p, 1.5)
		}
		for _, s := range sec.ReferencedSyms {
			addWeightedTokens(tf, s, 1.5)
		}
		addWeightedTokens(tf, sec.Body, 1.0)
		addDoc(bm25Doc{isNote: false, section: sec, tf: tf, length: sumWeights(tf)})
	}
	if len(idx.docs) > 0 {
		idx.avgDL = max(1.0, totalLen/float64(len(idx.docs)))
	} else {
		idx.avgDL = 1.0
	}
	return idx
}

// Search queries a pre-built DocSearchIndex without re-tokenizing notes or sections.
func (d *DocSearchIndex) Search(query string, topK int) []BM25Hit {
	if d == nil || len(d.docs) == 0 {
		return nil
	}
	qTerms := tokenizeBM25(query)
	if len(qTerms) == 0 {
		return nil
	}
	if topK <= 0 {
		topK = 8
	}
	const (
		k1 = 1.2
		b  = 0.75
	)
	nDocs := float64(len(d.docs))
	var hits []BM25Hit
	for _, doc := range d.docs {
		score := 0.0
		for _, qt := range qTerms {
			f := doc.tf[qt]
			if f <= 0 {
				continue
			}
			docFreq := float64(d.df[qt])
			idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
			denom := f + k1*(1.0-b+b*(doc.length/d.avgDL))
			score += idf * ((f * (k1 + 1.0)) / denom)
		}
		if score > 0 {
			if doc.isNote && doc.note.Status == "active" {
				score *= 1.15
			}
			hits = append(hits, BM25Hit{
				IsNote:  doc.isNote,
				Note:    doc.note,
				Section: doc.section,
				Score:   score,
			})
		}
	}
	slices.SortFunc(hits, func(a, b BM25Hit) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		aKey := a.Section.ID
		if a.IsNote {
			aKey = a.Note.File
		}
		bKey := b.Section.ID
		if b.IsNote {
			bKey = b.Note.File
		}
		return cmp.Compare(aKey, bKey)
	})
	if len(hits) > topK {
		hits = hits[:topK]
	}
	return hits
}

// SearchBM25 ranks KBNotes and DocSections against a free-text concept query (e.g. "token rotation")
// using pure-Go Okapi BM25 (k1=1.2, b=0.75) with CamelCase/snake_case splitting and weighted fields.
func SearchBM25(query string, notes []model.KBNote, sections []model.DocSection, topK int) []BM25Hit {
	return BuildDocSearchIndex(notes, sections).Search(query, topK)
}

func addWeightedTokens(tf map[string]float64, text string, weight float64) {
	for _, tok := range tokenizeBM25(text) {
		tf[tok] += weight
	}
}

func sumWeights(tf map[string]float64) float64 {
	var total float64
	for _, v := range tf {
		total += v
	}
	return total
}

// tokenizeBM25 delegates to the unified acronym-aware, safely stemmed tokenizer (`tokenizeSplitStem`)
// while applying prose KB stopwords (keeping technical nouns like `go`, `struct`, `interface`, `func`).
func tokenizeBM25(s string) []string {
	return tokenizeSplitStem(s, func(tok string) bool {
		return bm25StopWords[tok]
	})
}

// TokenizeStemmed splits camelCase/snake_case/paths, filters code stopwords, and applies lightweight English stemming.
func TokenizeStemmed(s string) []string {
	return tokenizeSplitStem(s, isSearchStopWord)
}

func tokenizeSplitStem(s string, isStop func(string) bool) []string {
	var out []string
	var cur strings.Builder
	var identParts []string
	flushPart := func() {
		if cur.Len() > 0 {
			rawPart := cur.String()
			identParts = append(identParts, rawPart)
			if utf8.RuneCountInString(rawPart) >= 2 && (isStop == nil || !isStop(rawPart)) {
				tok := stemToken(rawPart)
				if utf8.RuneCountInString(tok) >= 2 && (isStop == nil || !isStop(tok)) {
					out = append(out, tok)
				}
			}
			cur.Reset()
		}
	}
	flushIdent := func() {
		flushPart()
		// When a multi-part CamelCase or snake_case identifier splits into >=2 subtokens
		// (e.g. `SymbolBlastRadius`, `GraphCache`, `symbol_blast_radius`), ALSO index the
		// stemmed joined full identifier (`symbolblastradius`, `graphcach`) so lowercase
		// exact identifier queries hit reliably!
		if len(identParts) >= 2 {
			joined := stemToken(strings.Join(identParts, ""))
			if rLen := utf8.RuneCountInString(joined); rLen >= 4 && rLen <= 64 && (isStop == nil || !isStop(joined)) {
				out = append(out, joined)
			}
		}
		identParts = identParts[:0]
	}
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if i > 0 && unicode.IsUpper(r) {
				if unicode.IsLower(runes[i-1]) || (unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])) {
					flushPart()
				}
			}
			cur.WriteRune(unicode.ToLower(r))
		} else if r == '_' {
			flushPart()
		} else {
			flushIdent()
		}
	}
	flushIdent()
	return out
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func isASCIIVowel(c byte) bool {
	switch c {
	case 'a', 'e', 'i', 'o', 'u', 'y':
		return true
	}
	return false
}

func stemToken(w string) string {
	// Count length by runes (never bytes!) and only apply English suffix rules to pure-ASCII words
	// so Cyrillic/CJK/Unicode tokens are never corrupted by byte-length slicing.
	n := utf8.RuneCountInString(w)
	if n <= 4 || !isPureASCII(w) {
		return w
	}
	switch {
	case strings.HasSuffix(w, "ies") && n > 5:
		return w[:n-3] + "y"
	case strings.HasSuffix(w, "ation") && n > 6:
		return w[:n-5] + "at"
	case strings.HasSuffix(w, "ates") && n > 6:
		return w[:n-2]
	case strings.HasSuffix(w, "ate") && n > 5:
		return w[:n-1]
	case strings.HasSuffix(w, "tion") && n > 6:
		return w[:n-3]
	case strings.HasSuffix(w, "ing") && n > 5:
		base := w[:n-3]
		if len(base) >= 2 && base[len(base)-1] == base[len(base)-2] {
			return base[:len(base)-1]
		}
		return base
	case strings.HasSuffix(w, "ed") && n > 4:
		base := w[:n-2]
		if len(base) >= 2 && base[len(base)-1] == base[len(base)-2] {
			return base[:len(base)-1]
		}
		return base
	case (strings.HasSuffix(w, "sses") || strings.HasSuffix(w, "shes") || strings.HasSuffix(w, "xes") || strings.HasSuffix(w, "zes") ||
		strings.HasSuffix(w, "ches")) && n > 5:
		return w[:n-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is") && n > 4:
		w = w[:n-1]
		n--
	}
	// Silent-`e` canonicalization (`cache`/`cached`/`caching`/`caches` -> `cach`, `parse`/`parsed`/`parsing` -> `pars`,
	// `route`/`routed`/`routing` -> `rout`, `handle`/`handled`/`handling` -> `handl`): strip trailing `e` after a consonant
	// on >=5-letter words (preserving `ee`/`ie`/`oe`/`ue`/`ye` like `queue`, `tree`, `true`, `issue`).
	if n >= 5 && w[n-1] == 'e' && !isASCIIVowel(w[n-2]) {
		return w[:n-1]
	}
	return w
}

func isSearchStopWord(w string) bool {
	switch w {
	case "the", "and", "for", "with", "from", "into", "that", "this", "add", "fix", "use", "new",
		"return", "func", "const", "var", "struct", "interface", "package", "err",
		"nil", "true", "false", "int", "bool", "byte", "len", "make", "append", "range", "case",
		"go", "ts", "tsx", "js", "py", "rs", "md", "src", "internal", "pkg", "cmd", "lib", "app":
		return true
	}
	return false
}

// SearchMemories ranks institutional MemoryRecords against a free-text query using in-memory BM25
// with kind and scope-specificity boosts (no persistent code-body index needed).
func SearchMemories(query string, memories []model.MemoryRecord, topK int) []model.MemoryRecord {
	if len(memories) == 0 || strings.TrimSpace(query) == "" {
		return nil
	}
	if topK <= 0 {
		topK = 5
	}
	qTerms := TokenizeStemmed(query)
	if len(qTerms) == 0 {
		return nil
	}
	type memDoc struct {
		rec model.MemoryRecord
		tf  map[string]float64
		dl  float64
	}
	docs := make([]memDoc, 0, len(memories))
	df := make(map[string]int, len(memories)*8)
	totalDL := 0.0
	for _, m := range memories {
		tf := make(map[string]float64, 16)
		add := func(s string, w float64) {
			for _, tok := range TokenizeStemmed(s) {
				tf[tok] += w
			}
		}
		add(m.Scope, 2.5)
		for _, tag := range m.Tags {
			add(tag, 2.0)
		}
		for _, anc := range m.Anchors {
			add(anc, 2.0)
		}
		add(m.Text, 1.5)
		dl := 0.0
		for tok, w := range tf {
			dl += w
			df[tok]++
		}
		totalDL += dl
		docs = append(docs, memDoc{rec: m, tf: tf, dl: dl})
	}
	avgDL := max(1.0, totalDL/float64(max(1, len(docs))))
	nDocs := float64(len(docs))
	const k1, bParam = 1.2, 0.75

	type scoredMem struct {
		rec   model.MemoryRecord
		score float64
	}
	var hits []scoredMem
	for _, d := range docs {
		bm25 := 0.0
		seenQ := make(map[string]bool, len(qTerms))
		for _, qt := range qTerms {
			if seenQ[qt] {
				continue
			}
			seenQ[qt] = true
			freq := d.tf[qt]
			if freq <= 0 {
				continue
			}
			docFreq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
			bm25 += idf * (freq * (k1 + 1.0)) / (freq + k1*(1.0-bParam+bParam*(d.dl/avgDL)))
		}
		if bm25 <= 0 {
			continue
		}
		sc := bm25 * memoryKindBoost(d.rec.Kind)
		if spec := MemoryScopeSpecificity(d.rec.Scope); spec > 0 {
			sc *= 1.0 + min(0.15, float64(spec)*0.05)
		}
		hits = append(hits, scoredMem{rec: d.rec, score: sc})
	}
	slices.SortFunc(hits, func(a, b scoredMem) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return cmp.Compare(a.rec.ID, b.rec.ID)
	})
	out := make([]model.MemoryRecord, 0, min(topK, len(hits)))
	for i := 0; i < len(hits) && i < topK; i++ {
		out = append(out, hits[i].rec)
	}
	return out
}

func memoryKindBoost(kind string) float64 {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "invariant":
		return 1.25
	case "pitfall":
		return 1.15
	case "term":
		return 1.12
	case "decision":
		return 1.05
	default:
		return 1.0
	}
}

var bm25StopWords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true, "that": true,
	"this": true, "into": true, "not": true, "are": true, "was": true, "were": true,
	"use": true, "using": true, "via": true, "all": true, "any": true, "can": true,
}
