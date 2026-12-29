package docindex

import (
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

const SearchCacheFileName = "search.cbor.zst"

// LoadOrBuildCodeSearchIndex loads `<cacheDir>/search.cbor.zst` when `digestKey` matches;
// otherwise builds it fresh (streaming body tokens cleanly from disk) and persists atomically.
func LoadOrBuildCodeSearchIndex(cacheDir, repoRoot, digestKey string, files []*astcore.FileFacts, memories []model.MemoryRecord) *CodeSearchIndex {
	if cacheDir != "" && digestKey != "" {
		if idx := loadSearchCache(cacheDir, digestKey); idx != nil {
			return idx
		}
		// Incremental fast-path: if a previous cached index exists and <=200 files changed/deleted,
		// patch only those files via PatchCodeSearchIndex instead of re-reading 5k-50k files from disk!
		if prev := loadSearchCacheAny(cacheDir); prev != nil && len(prev.Docs) > 0 && repoRoot != "" {
			if patched := tryIncrementalPatchSearch(prev, repoRoot, files, memories); patched != nil {
				patched.DigestKey = digestKey
				_ = saveSearchCache(cacheDir, patched)
				return patched
			}
		}
	}
	idx := BuildCodeSearchIndex(repoRoot, files, memories, repoRoot != "")
	idx.DigestKey = digestKey
	if cacheDir != "" && digestKey != "" && len(idx.Docs) > 0 {
		_ = saveSearchCache(cacheDir, idx)
	}
	return idx
}

func tryIncrementalPatchSearch(prev *CodeSearchIndex, repoRoot string, files []*astcore.FileFacts, memories []model.MemoryRecord) *CodeSearchIndex {
	prevHash := make(map[string]uint64, len(prev.Docs))
	prevOID := make(map[string]string, len(prev.Docs))
	for _, d := range prev.Docs {
		prevHash[d.Path] = d.ContentHash
		if d.BlobOID != "" {
			prevOID[d.Path] = d.BlobOID
		}
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer root.Close()

	seen := make(map[string]bool, len(files))
	var updated []*astcore.FileFacts
	for _, f := range files {
		if f == nil {
			continue
		}
		seen[f.Path] = true
		oldH, existed := prevHash[f.Path]
		if !existed {
			updated = append(updated, f)
			if len(updated) > 200 {
				return nil
			}
			continue
		}
		// Zero-I/O fast-path: clean tracked file with unchanged Git BlobOID skips disk ReadFile completely!
		if f.BlobOID != "" && prevOID[f.Path] == f.BlobOID {
			continue
		}
		// Dirty/untracked fallback: check FNV-64a content hash.
		raw, rErr := root.ReadFile(f.Path)
		var curH uint64
		if rErr == nil && len(raw) > 0 && len(raw) <= maxIndexedBodyBytes && !isMinifiedSource(raw) {
			h := fnv.New64a()
			_, _ = h.Write(raw)
			curH = h.Sum64()
		}
		if curH != oldH {
			updated = append(updated, f)
			if len(updated) > 200 {
				return nil
			}
		}
	}
	var deleted []string
	for p := range prevHash {
		if !seen[p] {
			deleted = append(deleted, p)
			if len(updated)+len(deleted) > 200 {
				return nil
			}
		}
	}
	return PatchCodeSearchIndex(prev, repoRoot, updated, deleted, memories)
}

// FindBestSnippetLine lazily reads a single top-K search hit from disk (via confined os.OpenRoot)
// and returns the 1-based line number and trimmed 1-line snippet best matching `query`.
func FindBestSnippetLine(repoRoot, relPath, query string) (int, string) {
	if repoRoot == "" || relPath == "" || strings.TrimSpace(query) == "" {
		return 0, ""
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return 0, ""
	}
	defer root.Close()
	raw, err := root.ReadFile(relPath)
	if err != nil || len(raw) == 0 || len(raw) > maxIndexedBodyBytes {
		return 0, ""
	}
	qLow := strings.ToLower(strings.TrimSpace(query))
	qTerms := TokenizeStemmed(query)
	bestLine := 0
	bestScore := 0
	bestText := ""
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		sc := 0
		if len(qLow) >= 3 && strings.Contains(low, qLow) {
			sc += 10
		}
		for _, qt := range qTerms {
			if strings.Contains(low, qt) {
				sc += 2
			}
		}
		if sc > bestScore {
			bestScore = sc
			bestLine = i + 1
			bestText = trimmed
		}
	}
	if runes := []rune(bestText); len(runes) > 110 {
		bestText = string(runes[:107]) + "..."
	}
	return bestLine, bestText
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

// TokenizeStemmed splits camelCase/snake_case/paths, filters code stopwords, and applies lightweight English stemming.
func TokenizeStemmed(s string) []string {
	return tokenizeSplitStem(s, isSearchStopWord)
}

func tokenizeSplitStem(s string, isStop func(string) bool) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 2 {
			tok := stemToken(strings.ToLower(cur.String()))
			if len(tok) >= 2 && (isStop == nil || !isStop(tok)) {
				out = append(out, tok)
			}
		}
		cur.Reset()
	}
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if i > 0 && unicode.IsUpper(r) {
				if unicode.IsLower(runes[i-1]) || (unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1])) {
					flush()
				}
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
	case strings.HasSuffix(w, "ation") && n > 6:
		// Align `validation`/`authentication`/`configuration` with `validate`/`validates`/`validating`/`validated` -> `validat`.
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
		strings.HasSuffix(w, "tches") || strings.HasSuffix(w, "nches") || strings.HasSuffix(w, "rches")) && n > 5:
		// Only strip `-es` after true sibilants (`matches->match`, `classes->class`, `boxes->box`, `branches->branch`);
		// silent-e plurals (`routes->route`, `types->type`, `files->file`, `rules->rule`, `caches->cache`, `nodes->node`, `edges->edge`)
		// fall through to `-s` so singular and plural match identically!
		return w[:n-2]
	case strings.HasSuffix(w, "s") && !strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is") && n > 4:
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

func isTriChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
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

func loadSearchCache(cacheDir, digestKey string) *CodeSearchIndex {
	idx := loadSearchCacheAny(cacheDir)
	if idx == nil || idx.DigestKey != digestKey {
		return nil
	}
	return idx
}

func loadSearchCacheAny(cacheDir string) *CodeSearchIndex {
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
	if idx.SchemaVersion != model.SearchCacheSchemaVersion {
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
