package docindex

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"unicode"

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

// SearchBM25 ranks KBNotes and DocSections against a free-text concept query (e.g. "token rotation")
// using pure-Go Okapi BM25 (k1=1.2, b=0.75) with CamelCase/snake_case splitting and weighted fields.
func SearchBM25(query string, notes []model.KBNote, sections []model.DocSection, topK int) []BM25Hit {
	qTerms := tokenizeBM25(query)
	if len(qTerms) == 0 {
		return nil
	}
	if topK <= 0 {
		topK = 8
	}

	docs := make([]bm25Doc, 0, len(notes)+len(sections))
	df := make(map[string]int)
	var totalLen float64

	addDoc := func(d bm25Doc) {
		if d.length == 0 {
			return
		}
		docs = append(docs, d)
		totalLen += d.length
		for tok := range d.tf {
			df[tok]++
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

	if len(docs) == 0 {
		return nil
	}
	avgDL := totalLen / float64(len(docs))
	if avgDL <= 0 {
		avgDL = 1
	}

	const (
		k1 = 1.2
		b  = 0.75
	)
	nDocs := float64(len(docs))
	var hits []BM25Hit
	for _, d := range docs {
		score := 0.0
		for _, qt := range qTerms {
			f := d.tf[qt]
			if f <= 0 {
				continue
			}
			docFreq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
			denom := f + k1*(1.0-b+b*(d.length/avgDL))
			score += idf * ((f * (k1 + 1.0)) / denom)
		}
		if score > 0 {
			// Slight preference for active KB notes over raw sections on equal textual match.
			if d.isNote && d.note.Status == "active" {
				score *= 1.15
			}
			hits = append(hits, BM25Hit{
				IsNote:  d.isNote,
				Note:    d.note,
				Section: d.section,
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

// tokenizeBM25 splits text into lowercased identifier-aware terms (handles CamelCase, snake_case, paths, Unicode).
func tokenizeBM25(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) >= 2 {
			tok := strings.ToLower(string(cur))
			if !bm25StopWords[tok] {
				out = append(out, tok)
			}
		}
		cur = cur[:0]
	}
	var prev rune
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			prev = 0
			continue
		}
		// Split CamelCase boundaries (e.g., RotateRefreshToken -> rotate, refresh, token)
		if prev != 0 && unicode.IsLower(prev) && unicode.IsUpper(r) {
			flush()
		}
		cur = append(cur, r)
		prev = r
	}
	flush()
	return out
}

var bm25StopWords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true, "that": true,
	"this": true, "into": true, "not": true, "are": true, "was": true, "were": true,
	"use": true, "using": true, "via": true, "all": true, "any": true, "can": true,
}
