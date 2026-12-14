package docindex

import (
	"cmp"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

const SearchCacheFileName = "search.cbor.zst"

// CodeSearchDoc holds fielded token frequencies for one repository code file (persisted in search.cbor.zst,
// NEVER bloating facts.cbor.zst!).
type CodeSearchDoc struct {
	Path      string             `cbor:"1,keyasint"`
	FieldTF   map[string]float64 `cbor:"2,keyasint"` // weighted TF across path/sym/sig/doc/body
	DocLen    float64            `cbor:"3,keyasint"`
	Trigrams  []string           `cbor:"4,keyasint,omitempty"` // capped compact trigram set for substring/error matching
}

// CodeSearchIndex is a persistent fielded BM25F + ASCII trigram index with Reciprocal Rank Fusion (RRF).
type CodeSearchIndex struct {
	SchemaVersion int                  `cbor:"1,keyasint"`
	DigestKey     string               `cbor:"2,keyasint"`
	Docs          []CodeSearchDoc      `cbor:"3,keyasint"`
	DF            map[string]int       `cbor:"4,keyasint"`
	AvgDL         float64              `cbor:"5,keyasint"`
	Memories      []model.MemoryRecord `cbor:"6,keyasint,omitempty"`
}

// CodeSearchHit is one RRF-ranked code file result.
type CodeSearchHit struct {
	Path  string  `json:"path"`
	Score float64 `json:"score"`
}

// LoadOrBuildCodeSearchIndex loads `<cacheDir>/search.cbor.zst` when `digestKey` matches;
// otherwise builds it fresh (streaming body tokens cleanly from disk) and persists atomically.
func LoadOrBuildCodeSearchIndex(cacheDir, repoRoot, digestKey string, files []*astcore.FileFacts, memories []model.MemoryRecord) *CodeSearchIndex {
	if cacheDir != "" && digestKey != "" {
		if idx := loadSearchCache(cacheDir, digestKey); idx != nil {
			return idx
		}
	}
	idx := BuildCodeSearchIndex(repoRoot, files, memories, repoRoot != "")
	idx.DigestKey = digestKey
	if cacheDir != "" && digestKey != "" && len(idx.Docs) > 0 {
		_ = saveSearchCache(cacheDir, idx)
	}
	return idx
}

// BuildCodeSearchIndex constructs a fielded BM25F + trigram index over non-test code files and memories.
// Field weights: path=3.0, symbol_name=3.5, signature=2.0, doc_invariants=1.8, body_tokens=0.8.
func BuildCodeSearchIndex(repoRoot string, files []*astcore.FileFacts, memories []model.MemoryRecord, readBodies bool) *CodeSearchIndex {
	idx := &CodeSearchIndex{
		SchemaVersion: model.SearchCacheSchemaVersion,
		DF:            make(map[string]int),
		Memories:      memories,
	}
	var root *os.Root
	if readBodies && repoRoot != "" {
		root, _ = os.OpenRoot(repoRoot)
		if root != nil {
			defer root.Close()
		}
	}

	totalDL := 0.0
	for _, f := range files {
		if f == nil || astcore.IsTestFile(f.Path) {
			continue
		}
		tf := make(map[string]float64, 32)
		addWeighted := func(text string, w float64) {
			for _, tok := range TokenizeStemmed(text) {
				tf[tok] += w
			}
		}
		addWeighted(f.Path, 3.0)
		var triSource strings.Builder
		triSource.WriteString(strings.ToLower(f.Path))
		triSource.WriteByte(' ')

		for _, s := range f.Symbols {
			if s.Exported || astcore.IsFuncOrMethodKind(s.Kind) {
				addWeighted(s.Name, 3.5)
				triSource.WriteString(strings.ToLower(s.Name))
				triSource.WriteByte(' ')
				if s.Signature != "" {
					addWeighted(s.Signature, 2.0)
				}
				if s.DocSummary != "" {
					addWeighted(s.DocSummary, 1.8)
				}
			}
		}
		for _, r := range f.Routes {
			addWeighted(r.Path, 2.5)
		}
		for _, tb := range f.Tables {
			addWeighted(tb.Name, 2.5)
		}
		for _, inv := range f.Invariants {
			addWeighted(inv.Text, 1.8)
		}
		// Stream body tokens (identifiers + error strings) directly into search index without bloating facts.cbor.zst!
		if root != nil {
			if raw, err := root.ReadFile(f.Path); err == nil && len(raw) > 0 && len(raw) <= 256*1024 {
				bodyToks := extractCompactBodyTokens(string(raw), 96)
				for _, bt := range bodyToks {
					tf[bt] += 0.8
					if triSource.Len() < 2048 {
						triSource.WriteString(bt)
						triSource.WriteByte(' ')
					}
				}
			}
		}
		if len(tf) == 0 {
			continue
		}
		dl := 0.0
		for tok, w := range tf {
			dl += w
			idx.DF[tok]++
		}
		totalDL += dl
		idx.Docs = append(idx.Docs, CodeSearchDoc{
			Path:     f.Path,
			FieldTF:  tf,
			DocLen:   dl,
			Trigrams: extractTrigrams(triSource.String(), 220),
		})
	}
	if len(idx.Docs) > 0 {
		idx.AvgDL = totalDL / float64(len(idx.Docs))
	}
	return idx
}

// Search runs fielded BM25F + ASCII trigram substring matching and fuses both rankings via RRF (k=60).
func (idx *CodeSearchIndex) Search(query string, topK int) []CodeSearchHit {
	if idx == nil || len(idx.Docs) == 0 || topK <= 0 {
		return nil
	}
	qTerms := TokenizeStemmed(query)
	qTris := extractTrigrams(strings.ToLower(query), 48)
	if len(qTerms) == 0 && len(qTris) == 0 {
		return nil
	}

	type scored struct {
		path  string
		score float64
	}
	// 1. Fielded BM25F ranking
	var bm25List []scored
	if len(qTerms) > 0 {
		const k1, bParam = 1.5, 0.75
		nDocs := float64(len(idx.Docs))
		avgDL := max(1.0, idx.AvgDL)
		for _, d := range idx.Docs {
			s := 0.0
			for _, qt := range qTerms {
				freq := d.FieldTF[qt]
				if freq <= 0 {
					continue
				}
				df := float64(idx.DF[qt])
				idf := math.Log(1.0 + (nDocs-df+0.5)/(df+0.5))
				s += idf * (freq * (k1 + 1.0)) / (freq + k1*(1.0-bParam+bParam*(d.DocLen/avgDL)))
			}
			if s > 0 {
				bm25List = append(bm25List, scored{path: d.Path, score: s})
			}
		}
		slices.SortFunc(bm25List, func(a, b scored) int {
			if c := cmp.Compare(b.score, a.score); c != 0 {
				return c
			}
			return cmp.Compare(a.path, b.path)
		})
	}

	// 2. Trigram substring ranking (catches partial stems, camel fragments, and exact error messages!)
	var triList []scored
	if len(qTris) > 0 {
		qTriSet := make(map[string]bool, len(qTris))
		for _, t := range qTris {
			qTriSet[t] = true
		}
		for _, d := range idx.Docs {
			hits := 0
			for _, dt := range d.Trigrams {
				if qTriSet[dt] {
					hits++
				}
			}
			if hits >= min(2, len(qTriSet)) {
				ratio := float64(hits) / float64(len(qTriSet))
				if ratio >= 0.30 {
					triList = append(triList, scored{path: d.Path, score: ratio})
				}
			}
		}
		slices.SortFunc(triList, func(a, b scored) int {
			if c := cmp.Compare(b.score, a.score); c != 0 {
				return c
			}
			return cmp.Compare(a.path, b.path)
		})
	}

	bm25Paths := make([]string, 0, len(bm25List))
	for _, x := range bm25List {
		bm25Paths = append(bm25Paths, x.path)
	}
	triPaths := make([]string, 0, len(triList))
	for _, x := range triList {
		triPaths = append(triPaths, x.path)
	}
	fused := ReciprocalRankFusion(60.0, bm25Paths, triPaths)
	out := make([]CodeSearchHit, 0, len(fused))
	for p, sc := range fused {
		out = append(out, CodeSearchHit{Path: p, Score: sc})
	}
	slices.SortFunc(out, func(a, b CodeSearchHit) int {
		if c := cmp.Compare(b.Score, a.Score); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})
	if len(out) > topK {
		out = out[:topK]
	}
	return out
}

// SearchMemories runs BM25-like token+trigram search directly over indexed MemoryRecords
// so symptom/concept queries find institutional decisions even before code files are located!
func (idx *CodeSearchIndex) SearchMemories(query string, topK int) []model.MemoryRecord {
	if idx == nil || len(idx.Memories) == 0 || topK <= 0 {
		return nil
	}
	qTerms := TokenizeStemmed(query)
	if len(qTerms) == 0 {
		return nil
	}
	qSet := make(map[string]bool, len(qTerms))
	for _, qt := range qTerms {
		qSet[qt] = true
	}
	type scoredMem struct {
		rec   model.MemoryRecord
		score float64
	}
	var hits []scoredMem
	for _, m := range idx.Memories {
		toks := TokenizeStemmed(m.Scope + " " + m.Text + " " + strings.Join(m.Tags, " "))
		matched := make(map[string]bool)
		for _, tok := range toks {
			if qSet[tok] {
				matched[tok] = true
			}
		}
		if len(matched) > 0 {
			sc := float64(len(matched)) / float64(len(qSet))
			hits = append(hits, scoredMem{rec: m, score: sc})
		}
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

// ReciprocalRankFusion fuses multiple ordered ID rankings cleanly without score-scale distortion:
// score(id) = sum_i( 1 / (k + rank_i(id)) ), where rank is 1-based.
func ReciprocalRankFusion(k float64, rankings ...[]string) map[string]float64 {
	if k <= 0 {
		k = 60.0
	}
	scores := make(map[string]float64)
	for _, list := range rankings {
		for rank, id := range list {
			if id == "" {
				continue
			}
			scores[id] += 1.0 / (k + float64(rank+1))
		}
	}
	return scores
}

// TokenizeStemmed splits camelCase/snake_case/paths, filters stopwords, and applies lightweight English stemming.
func TokenizeStemmed(s string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 2 {
			tok := stemToken(strings.ToLower(cur.String()))
			if len(tok) >= 2 && !isSearchStopWord(tok) {
				out = append(out, tok)
			}
		}
		cur.Reset()
	}
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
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

func stemToken(w string) string {
	n := len(w)
	if n <= 4 {
		return w
	}
	switch {
	case strings.HasSuffix(w, "ies") && n > 5:
		return w[:n-3] + "y"
	case strings.HasSuffix(w, "ing") && n > 5:
		base := w[:n-3]
		if len(base) >= 2 && base[len(base)-1] == base[len(base)-2] {
			return base[:len(base)-1]
		}
		return base
	case strings.HasSuffix(w, "tion") && n > 6:
		return w[:n-3]
	case strings.HasSuffix(w, "ed") && n > 4:
		base := w[:n-2]
		if len(base) >= 2 && base[len(base)-1] == base[len(base)-2] {
			return base[:len(base)-1]
		}
		return base
	case strings.HasSuffix(w, "es") && n > 4:
		return w[:n-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && n > 4:
		return w[:n-1]
	}
	return w
}

func extractCompactBodyTokens(src string, maxToks int) []string {
	seen := make(map[string]bool, maxToks)
	out := make([]string, 0, maxToks)
	for _, tok := range TokenizeStemmed(src) {
		if len(tok) < 3 || len(tok) > 40 || seen[tok] {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
		if len(out) >= maxToks {
			break
		}
	}
	return out
}

func extractTrigrams(s string, maxCount int) []string {
	if len(s) < 3 {
		return nil
	}
	seen := make(map[string]bool, min(maxCount, len(s)))
	out := make([]string, 0, min(maxCount, len(s)))
	for i := 0; i+3 <= len(s); i++ {
		a, b, c := s[i], s[i+1], s[i+2]
		if !isTriChar(a) || !isTriChar(b) || !isTriChar(c) {
			continue
		}
		tri := s[i : i+3]
		if seen[tri] {
			continue
		}
		seen[tri] = true
		out = append(out, tri)
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

func isTriChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func isSearchStopWord(w string) bool {
	switch w {
	case "the", "and", "for", "with", "from", "into", "that", "this", "add", "fix", "use", "get", "set", "new",
		"return", "func", "const", "var", "type", "struct", "interface", "import", "package", "error", "err",
		"nil", "true", "false", "string", "int", "bool", "byte", "len", "make", "append", "range", "case",
		"go", "ts", "tsx", "js", "py", "rs", "md", "src", "internal", "pkg", "cmd", "lib", "app":
		return true
	}
	return false
}

func loadSearchCache(cacheDir, digestKey string) *CodeSearchIndex {
	raw, err := os.ReadFile(filepath.Join(cacheDir, SearchCacheFileName))
	if err != nil || len(raw) == 0 {
		return nil
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return nil
	}
	defer dec.Close()
	plain, err := dec.DecodeAll(raw, nil)
	if err != nil {
		return nil
	}
	var idx CodeSearchIndex
	if err := cbor.Unmarshal(plain, &idx); err != nil {
		return nil
	}
	if idx.SchemaVersion != model.SearchCacheSchemaVersion || idx.DigestKey != digestKey {
		return nil
	}
	return &idx
}

func saveSearchCache(cacheDir string, idx *CodeSearchIndex) error {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	plain, err := cbor.Marshal(idx)
	if err != nil {
		return err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return err
	}
	compressed := enc.EncodeAll(plain, nil)
	_ = enc.Close()

	f, err := os.CreateTemp(cacheDir, "search-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(compressed); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	target := filepath.Join(cacheDir, SearchCacheFileName)
	for range 5 {
		if err := os.Rename(tmp, target); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return nil
}
