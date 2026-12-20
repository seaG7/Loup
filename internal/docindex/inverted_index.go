package docindex

import (
	"cmp"
	"hash/fnv"
	"math"
	"os"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

const (
	maxIndexedBodyBytes = 512 * 1024
	maxCompactBodyTerms = 4096
	maxMinifiedAvgLine  = 500
	stopTrigramDFRatio  = 0.40
	defaultTestWeight   = 0.35
)

// CodeDocMeta stores lightweight per-file metadata (never duplicating forward TF/trigrams!).
type CodeDocMeta struct {
	Path        string  `cbor:"1,keyasint"`
	DocLen      float64 `cbor:"2,keyasint"`
	IsTest      bool    `cbor:"3,keyasint,omitempty"`
	ContentHash uint64  `cbor:"4,keyasint,omitempty"`
}

// TermPosting is one compact inverted-list entry for BM25F scoring.
type TermPosting struct {
	DocID uint32  `cbor:"1,keyasint"`
	TF    float32 `cbor:"2,keyasint"`
}

// CodeSearchIndex is a single-representation persistent posting-list BM25F + packed ASCII trigram index.
type CodeSearchIndex struct {
	SchemaVersion   int                      `cbor:"1,keyasint"`
	DigestKey       string                   `cbor:"2,keyasint"`
	Docs            []CodeDocMeta            `cbor:"3,keyasint"`
	TermPostings    map[string][]TermPosting `cbor:"4,keyasint"`
	TrigramPostings map[uint32][]uint32      `cbor:"5,keyasint,omitempty"`
	AvgDL           float64                  `cbor:"6,keyasint"`
	Memories        []model.MemoryRecord     `cbor:"7,keyasint,omitempty"`
	PrunedTrigrams  map[uint32]bool          `cbor:"8,keyasint,omitempty"`
}

// CodeSearchHit is one RRF-ranked code file result.
type CodeSearchHit struct {
	Path  string  `json:"path"`
	Score float64 `json:"score"`
}

// SearchOptions configures query-time code search behavior.
type SearchOptions struct {
	TopK          int
	IncludeTests  bool
	ExtraRankings [][]string // e.g. opt-in local embedding cosine ranking fused via RRF(k=60)
}

// BuildCodeSearchIndex constructs a compact single-representation inverted BM25F + packed trigram index
// over repository source & test files (<=512 KiB, skipping minified bundles) and project memories.
func BuildCodeSearchIndex(repoRoot string, files []*astcore.FileFacts, memories []model.MemoryRecord, readBodies bool) *CodeSearchIndex {
	idx := &CodeSearchIndex{
		SchemaVersion:   model.SearchCacheSchemaVersion,
		TermPostings:    make(map[string][]TermPosting, len(files)*16),
		TrigramPostings: make(map[uint32][]uint32, len(files)*16),
		Memories:        memories,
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
		meta, tf, tris, ok := buildSingleDocPostings(root, f)
		if !ok {
			continue
		}
		docID := uint32(len(idx.Docs))
		idx.Docs = append(idx.Docs, meta)
		totalDL += meta.DocLen
		for tok, w := range tf {
			idx.TermPostings[tok] = append(idx.TermPostings[tok], TermPosting{DocID: docID, TF: float32(w)})
		}
		for _, tri := range tris {
			idx.TrigramPostings[tri] = append(idx.TrigramPostings[tri], docID)
		}
	}
	if len(idx.Docs) > 0 {
		idx.AvgDL = totalDL / float64(len(idx.Docs))
		idx.PrunedTrigrams = pruneStopTrigrams(idx.TrigramPostings, idx.PrunedTrigrams, len(idx.Docs))
	}
	return idx
}

// PatchCodeSearchIndex incrementally updates only modified/deleted files on an existing posting-list index
// without re-reading unchanged repository files from disk.
func PatchCodeSearchIndex(base *CodeSearchIndex, repoRoot string, updated []*astcore.FileFacts, deleted []string, memories []model.MemoryRecord) *CodeSearchIndex {
	if base == nil {
		return BuildCodeSearchIndex(repoRoot, updated, memories, repoRoot != "")
	}
	var root *os.Root
	if repoRoot != "" {
		root, _ = os.OpenRoot(repoRoot)
		if root != nil {
			defer root.Close()
		}
	}
	drop := make(map[string]bool, len(updated)+len(deleted))
	for _, p := range deleted {
		drop[p] = true
	}
	for _, f := range updated {
		if f != nil {
			drop[f.Path] = true
		}
	}

	next := &CodeSearchIndex{
		SchemaVersion:   model.SearchCacheSchemaVersion,
		Docs:            make([]CodeDocMeta, 0, len(base.Docs)+len(updated)),
		TermPostings:    make(map[string][]TermPosting, len(base.TermPostings)),
		TrigramPostings: make(map[uint32][]uint32, len(base.TrigramPostings)),
		Memories:        memories,
		PrunedTrigrams:  make(map[uint32]bool, len(base.PrunedTrigrams)),
	}
	for tri := range base.PrunedTrigrams {
		next.PrunedTrigrams[tri] = true
	}
	remap := make([]int32, len(base.Docs))
	totalDL := 0.0
	for oldID, d := range base.Docs {
		if drop[d.Path] {
			remap[oldID] = -1
			continue
		}
		newID := int32(len(next.Docs))
		remap[oldID] = newID
		next.Docs = append(next.Docs, d)
		totalDL += d.DocLen
	}
	for tok, plist := range base.TermPostings {
		var kept []TermPosting
		for _, p := range plist {
			if int(p.DocID) < len(remap) && remap[p.DocID] >= 0 {
				kept = append(kept, TermPosting{DocID: uint32(remap[p.DocID]), TF: p.TF})
			}
		}
		if len(kept) > 0 {
			next.TermPostings[tok] = kept
		}
	}
	for tri, dlist := range base.TrigramPostings {
		var kept []uint32
		for _, oldID := range dlist {
			if int(oldID) < len(remap) && remap[oldID] >= 0 {
				kept = append(kept, uint32(remap[oldID]))
			}
		}
		if len(kept) > 0 {
			next.TrigramPostings[tri] = kept
		}
	}

	for _, f := range updated {
		meta, tf, tris, ok := buildSingleDocPostings(root, f)
		if !ok {
			continue
		}
		docID := uint32(len(next.Docs))
		next.Docs = append(next.Docs, meta)
		totalDL += meta.DocLen
		for tok, w := range tf {
			next.TermPostings[tok] = append(next.TermPostings[tok], TermPosting{DocID: docID, TF: float32(w)})
		}
		for _, tri := range tris {
			if next.PrunedTrigrams[tri] {
				continue // Never resurrect already-pruned stop-trigrams on incremental edits!
			}
			next.TrigramPostings[tri] = append(next.TrigramPostings[tri], docID)
		}
	}
	if len(next.Docs) > 0 {
		next.AvgDL = totalDL / float64(len(next.Docs))
		next.PrunedTrigrams = pruneStopTrigrams(next.TrigramPostings, next.PrunedTrigrams, len(next.Docs))
	}
	return next
}

func buildSingleDocPostings(root *os.Root, f *astcore.FileFacts) (CodeDocMeta, map[string]float64, []uint32, bool) {
	if f == nil {
		return CodeDocMeta{}, nil, nil, false
	}
	tf := make(map[string]float64, 64)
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

	var contentHash uint64
	if root != nil {
		if raw, err := root.ReadFile(f.Path); err == nil && len(raw) > 0 && len(raw) <= maxIndexedBodyBytes && !isMinifiedSource(raw) {
			h := fnv.New64a()
			_, _ = h.Write(raw)
			contentHash = h.Sum64()
			bodyToks := extractCompactBodyTokens(string(raw), maxCompactBodyTerms)
			for _, bt := range bodyToks {
				tf[bt] += 0.8
				if triSource.Len() < 12288 {
					triSource.WriteString(bt)
					triSource.WriteByte(' ')
				}
			}
		}
	}
	if len(tf) == 0 {
		return CodeDocMeta{}, nil, nil, false
	}
	dl := 0.0
	for _, w := range tf {
		dl += w
	}
	meta := CodeDocMeta{
		Path:        f.Path,
		DocLen:      dl,
		IsTest:      astcore.IsTestFile(f.Path) || astcore.IsTestHelperFile(f.Path),
		ContentHash: contentHash,
	}
	return meta, tf, extractPackedTrigrams(triSource.String(), 1024), true
}

func isMinifiedSource(raw []byte) bool {
	if len(raw) < 2048 {
		return false
	}
	lines := 1
	for _, b := range raw {
		if b == '\n' {
			lines++
		}
	}
	return len(raw)/lines > maxMinifiedAvgLine
}

func pruneStopTrigrams(triPostings map[uint32][]uint32, pruned map[uint32]bool, totalDocs int) map[uint32]bool {
	if totalDocs < 10 {
		return pruned
	}
	maxDF := int(float64(totalDocs) * stopTrigramDFRatio)
	for tri, dlist := range triPostings {
		if len(dlist) > maxDF {
			delete(triPostings, tri)
			if pruned == nil {
				pruned = make(map[uint32]bool)
			}
			pruned[tri] = true
		}
	}
	return pruned
}

func extractPackedTrigrams(s string, maxCount int) []uint32 {
	if len(s) < 3 {
		return nil
	}
	seen := make(map[uint32]bool, min(maxCount, len(s)))
	out := make([]uint32, 0, min(maxCount, len(s)))
	for i := 0; i+3 <= len(s); i++ {
		a, b, c := s[i], s[i+1], s[i+2]
		if !isTriChar(a) || !isTriChar(b) || !isTriChar(c) {
			continue
		}
		key := uint32(a)<<16 | uint32(b)<<8 | uint32(c)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

// Search runs posting-list BM25F + packed trigram substring search (default test-tier weight 0.35x).
func (idx *CodeSearchIndex) Search(query string, topK int) []CodeSearchHit {
	return idx.SearchWithOptions(query, SearchOptions{TopK: topK})
}

// SearchWithOptions executes O(postings) inverted BM25F + trigram lookup fused via RRF(k=60),
// with configurable test-file weighting and optional local semantic embedding rankings.
func (idx *CodeSearchIndex) SearchWithOptions(query string, opts SearchOptions) []CodeSearchHit {
	if idx == nil || len(idx.Docs) == 0 || opts.TopK <= 0 {
		return nil
	}
	qTerms := TokenizeStemmed(query)
	qTris := extractPackedTrigrams(strings.ToLower(query), 48)
	if len(qTerms) == 0 && len(qTris) == 0 {
		return nil
	}

	type scored struct {
		docID uint32
		path  string
		score float64
	}
	testWeight := func(docID uint32) float64 {
		if !opts.IncludeTests && idx.Docs[docID].IsTest {
			return defaultTestWeight
		}
		return 1.0
	}

	// 1. O(postings) Fielded BM25F accumulation
	var bm25Paths []string
	if len(qTerms) > 0 {
		const k1, bParam = 1.5, 0.75
		nDocs := float64(len(idx.Docs))
		avgDL := max(1.0, idx.AvgDL)
		acc := make(map[uint32]float64, 64)
		seenQ := make(map[string]bool, len(qTerms))
		for _, qt := range qTerms {
			if seenQ[qt] {
				continue
			}
			seenQ[qt] = true
			plist := idx.TermPostings[qt]
			if len(plist) == 0 {
				continue
			}
			df := float64(len(plist))
			idf := math.Log(1.0 + (nDocs-df+0.5)/(df+0.5))
			for _, p := range plist {
				if int(p.DocID) >= len(idx.Docs) {
					continue
				}
				freq := float64(p.TF)
				dl := idx.Docs[p.DocID].DocLen
				acc[p.DocID] += idf * (freq * (k1 + 1.0)) / (freq + k1*(1.0-bParam+bParam*(dl/avgDL)))
			}
		}
		bm25List := make([]scored, 0, len(acc))
		for docID, sc := range acc {
			sc *= testWeight(docID)
			if sc > 0 {
				bm25List = append(bm25List, scored{docID: docID, path: idx.Docs[docID].Path, score: sc})
			}
		}
		slices.SortFunc(bm25List, func(a, b scored) int {
			if c := cmp.Compare(b.score, a.score); c != 0 {
				return c
			}
			return cmp.Compare(a.path, b.path)
		})
		bm25Paths = make([]string, len(bm25List))
		for i, x := range bm25List {
			bm25Paths[i] = x.path
		}
	}

	// 2. O(postings) Packed Trigram intersection (ignoring pruned stop-trigrams cleanly!)
	var triPaths []string
	if len(qTris) > 0 {
		hits := make(map[uint32]int, 64)
		activeQTris := 0
		for _, tri := range qTris {
			dlist := idx.TrigramPostings[tri]
			if len(dlist) == 0 {
				continue
			}
			activeQTris++
			for _, docID := range dlist {
				hits[docID]++
			}
		}
		if activeQTris >= min(2, len(qTris)) && activeQTris > 0 {
			minHits := min(2, activeQTris)
			triList := make([]scored, 0, len(hits))
			for docID, cnt := range hits {
				if int(docID) >= len(idx.Docs) || cnt < minHits {
					continue
				}
				ratio := float64(cnt) / float64(activeQTris)
				if ratio >= 0.30 {
					triList = append(triList, scored{
						docID: docID,
						path:  idx.Docs[docID].Path,
						score: ratio * testWeight(docID),
					})
				}
			}
			slices.SortFunc(triList, func(a, b scored) int {
				if c := cmp.Compare(b.score, a.score); c != 0 {
					return c
				}
				return cmp.Compare(a.path, b.path)
			})
			triPaths = make([]string, len(triList))
			for i, x := range triList {
				triPaths[i] = x.path
			}
		}
	}

	rankings := make([][]string, 0, 2+len(opts.ExtraRankings))
	if len(bm25Paths) > 0 {
		rankings = append(rankings, bm25Paths)
	}
	if len(triPaths) > 0 {
		rankings = append(rankings, triPaths)
	}
	for _, er := range opts.ExtraRankings {
		if len(er) > 0 {
			rankings = append(rankings, er)
		}
	}
	fused := ReciprocalRankFusion(60.0, rankings...)
	// Apply gentle test-tier post-scale so prod files beat equally-ranked tests unless IncludeTests=true.
	if !opts.IncludeTests {
		isTestByPath := make(map[string]bool, len(idx.Docs))
		for _, d := range idx.Docs {
			if d.IsTest {
				isTestByPath[d.Path] = true
			}
		}
		for p := range fused {
			if isTestByPath[p] {
				fused[p] *= defaultTestWeight
			}
		}
	}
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
	if len(out) > opts.TopK {
		out = out[:opts.TopK]
	}
	return out
}

// SearchMemories runs fielded Okapi BM25 + ASCII trigram overlap + kind priority boost
// (`invariant > pitfall > decision > convention`) + scope specificity boost over indexed MemoryRecords!
func (idx *CodeSearchIndex) SearchMemories(query string, topK int) []model.MemoryRecord {
	if idx == nil || len(idx.Memories) == 0 || topK <= 0 {
		return nil
	}
	qTerms := TokenizeStemmed(query)
	qTris := extractPackedTrigrams(strings.ToLower(query), 32)
	if len(qTerms) == 0 && len(qTris) == 0 {
		return nil
	}
	qTriSet := make(map[uint32]bool, len(qTris))
	for _, t := range qTris {
		qTriSet[t] = true
	}

	type memDoc struct {
		rec    model.MemoryRecord
		tf     map[string]float64
		dl     float64
		tris   []uint32
	}
	docs := make([]memDoc, 0, len(idx.Memories))
	df := make(map[string]int, len(idx.Memories)*8)
	totalDL := 0.0
	for _, m := range idx.Memories {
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
		rawTri := strings.ToLower(m.Scope + " " + m.Text + " " + strings.Join(m.Anchors, " "))
		docs = append(docs, memDoc{rec: m, tf: tf, dl: dl, tris: extractPackedTrigrams(rawTri, 256)})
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
		triBonus := 0.0
		if len(qTriSet) > 0 {
			mTri := 0
			for _, dt := range d.tris {
				if qTriSet[dt] {
					mTri++
				}
			}
			if mTri >= min(2, len(qTriSet)) {
				ratio := float64(mTri) / float64(len(qTriSet))
				if ratio >= 0.35 {
					triBonus = ratio * 0.8
				}
			}
		}
		sc := bm25 + triBonus
		if sc <= 0 {
			continue
		}
		sc *= memoryKindBoost(d.rec.Kind)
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
