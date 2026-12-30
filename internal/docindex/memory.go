package docindex

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

const (
	MemoryJSONLRelPath = ".loup/memory.jsonl"
	MemoryMDRelPath    = ".loup/memory.md"
	MaxMemoryRecords   = 500
	MaxMemoryRunes     = 480
)

var (
	legacyAddedDateRe = model.NewLazyRegexp(`\s*\*\(added \d{4}-\d{2}-\d{2}\)\*\s*$`)
	memoryWriteMu     sync.Mutex
)

// LoadMemoryRecords loads active records from `.loup/memory.jsonl` merged with read-only legacy `.loup/memory.md`.
// JSONL records use last-write-wins by ID so a `decayed` tombstone suppresses a read-only `.loup/memory.md` entry,
// while a subsequent `active` JSONL record cleanly revives it.
func LoadMemoryRecords(repoRoot string) []model.MemoryRecord {
	if repoRoot == "" {
		return nil
	}
	var jsonlRecs []model.MemoryRecord
	if raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(MemoryJSONLRelPath))); err == nil && len(raw) > 0 {
		jsonlRecs = ParseMemoryJSONL(raw)
	}
	// Resolve JSONL records last-write-wins by ID so later active records revive earlier decayed tombstones.
	latestIdx := make(map[string]int, len(jsonlRecs))
	for i, r := range jsonlRecs {
		latestIdx[r.ID] = i
	}
	resolvedJSONL := make([]model.MemoryRecord, 0, len(latestIdx))
	suppressedLegacyIDs := make(map[string]bool)
	for i, r := range jsonlRecs {
		if latestIdx[r.ID] != i {
			continue
		}
		if r.Status == "decayed" || r.Status == "superseded" {
			suppressedLegacyIDs[r.ID] = true
		}
		resolvedJSONL = append(resolvedJSONL, r)
	}
	var all []model.MemoryRecord
	all = append(all, resolvedJSONL...)
	if raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(MemoryMDRelPath))); err == nil && len(raw) > 0 {
		for _, lr := range ParseMemoryMD(raw) {
			if suppressedLegacyIDs[lr.ID] {
				continue
			}
			all = append(all, lr)
		}
	}
	return DeduplicateActiveMemories(all)
}

// ParseMemoryJSONL parses newline-delimited JSON memory records (ignoring corrupt/unsafe lines).
func ParseMemoryJSONL(raw []byte) []model.MemoryRecord {
	recs, _ := InspectMemoryJSONL(raw)
	return recs
}

// InspectMemoryJSONL parses `.loup/memory.jsonl` and also reports 1-based line numbers of corrupt/malformed JSONL lines.
func InspectMemoryJSONL(raw []byte) ([]model.MemoryRecord, []int) {
	var out []model.MemoryRecord
	var badLines []int
	lineNo := 0
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		lineNo++
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if HasUnsafePromptRunes([]byte(t)) {
			badLines = append(badLines, lineNo)
			continue
		}
		var rec model.MemoryRecord
		if err := json.Unmarshal([]byte(t), &rec); err != nil {
			badLines = append(badLines, lineNo)
			continue
		}
		rec.Scope = NormalizeMemoryScope(rec.Scope)
		rec.Text = SanitizeMemoryText(rec.Text)
		if rec.Scope == "" || rec.Text == "" {
			badLines = append(badLines, lineNo)
			continue
		}
		rec.Kind = NormalizeMemoryKind(rec.Kind)
		if rec.Status == "" {
			rec.Status = "active"
		}
		if rec.ID == "" {
			rec.ID = MemoryRecordID(rec.Scope, rec.Text)
		}
		if len(rec.Anchors) > 0 {
			rec.Anchors = SanitizeMemoryAnchors(rec.Anchors)
		}
		out = append(out, rec)
	}
	return out, badLines
}

// ParseMemoryMD parses legacy `- [<scope>] <text>` bullets from `.loup/memory.md`.
func ParseMemoryMD(raw []byte) []model.MemoryRecord {
	var out []model.MemoryRecord
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "- [") || HasUnsafePromptRunes([]byte(t)) {
			continue
		}
		closeIdx := strings.IndexByte(t, ']')
		if closeIdx <= 3 {
			continue
		}
		scope := NormalizeMemoryScope(t[3:closeIdx])
		text := SanitizeMemoryText(t[closeIdx+1:])
		if scope == "" || text == "" {
			continue
		}
		out = append(out, model.MemoryRecord{
			ID:     MemoryRecordID(scope, text),
			Kind:   "invariant",
			Scope:  scope,
			Text:   text,
			Status: "active",
		})
	}
	return out
}

// DeduplicateActiveMemories filters out superseded/decayed records and collapses duplicates,
// preferring `.loup/memory.jsonl` entries when both formats contain the same (scope, text).
func DeduplicateActiveMemories(records []model.MemoryRecord) []model.MemoryRecord {
	superseded := make(map[string]bool)
	for _, r := range records {
		if r.Supersedes != "" {
			superseded[r.Supersedes] = true
		}
	}
	seen := make(map[string]bool, len(records))
	var out []model.MemoryRecord
	for _, r := range records {
		if r.Status == "superseded" || r.Status == "decayed" || superseded[r.ID] {
			continue
		}
		normKey := strings.ToLower(r.Scope) + "\x00" + strings.ToLower(strings.TrimSpace(legacyAddedDateRe.ReplaceAllString(r.Text, "")))
		if seen[normKey] {
			continue
		}
		seen[normKey] = true
		out = append(out, r)
	}
	return out
}

// AppendMemoryRecord safely appends one merge-safe JSONL record into `.loup/memory.jsonl`
// using os.OpenRoot confinement (rejects symlinks, control/Bidi runes, and exceeding MaxMemoryRecords).
// Returns (savedRecord, isDuplicate, err).
func AppendMemoryRecord(repoRoot string, rec model.MemoryRecord) (model.MemoryRecord, bool, error) {
	if HasUnsafePromptRunes([]byte(rec.Text)) || HasUnsafePromptRunes([]byte(rec.Scope)) || HasUnsafePromptRunes([]byte(rec.Supersedes)) {
		return model.MemoryRecord{}, false, errors.New("rejected unsafe control/unicode runes in memory text or scope")
	}
	for i, tag := range rec.Tags {
		if HasUnsafePromptRunes([]byte(tag)) {
			return model.MemoryRecord{}, false, errors.New("rejected unsafe control/unicode runes in memory tags")
		}
		rec.Tags[i] = SanitizeMemoryText(tag)
	}
	if len(rec.Anchors) > 0 {
		cleanAnchors, aErr := ValidateMemoryAnchors(rec.Anchors)
		if aErr != nil {
			return model.MemoryRecord{}, false, aErr
		}
		rec.Anchors = cleanAnchors
	}
	rec.Scope = NormalizeMemoryScope(rec.Scope)
	rec.Text = SanitizeMemoryText(rec.Text)
	if rec.Scope == "" || rec.Text == "" {
		return model.MemoryRecord{}, false, errors.New("scope and text are required")
	}
	if runes := []rune(rec.Text); len(runes) > MaxMemoryRunes {
		rec.Text = string(runes[:MaxMemoryRunes-3]) + "..."
	}
	rec.Kind = NormalizeMemoryKind(rec.Kind)
	rec.Status = "active"
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format("2006-01-02")
	}
	rec.ID = MemoryRecordID(rec.Scope, rec.Text)

	memoryWriteMu.Lock()
	defer memoryWriteMu.Unlock()

	var outRec model.MemoryRecord
	var outDup bool
	err := withMemoryFileLock(repoRoot, func() error {
		existing := LoadMemoryRecords(repoRoot)
		normNew := strings.ToLower(strings.TrimSpace(legacyAddedDateRe.ReplaceAllString(rec.Text, "")))
		for _, e := range existing {
			baseText := strings.ToLower(strings.TrimSpace(legacyAddedDateRe.ReplaceAllString(e.Text, "")))
			if strings.EqualFold(e.Scope, rec.Scope) && baseText == normNew {
				// Merge any new AST anchors / hashes into ALL active JSONL copies of this record
				// (matching DeduplicateActiveMemories semantics) using symlink-safe os.OpenRoot reads!
				if merged, changed := mergeRecordAnchors(e, rec); changed {
					loupDir := filepath.Join(repoRoot, ".loup")
					if info, lErr := os.Lstat(loupDir); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
						return errors.New("refused symlink at .loup")
					}
					fullPath := filepath.Join(repoRoot, filepath.FromSlash(MemoryJSONLRelPath))
					if info, lErr := os.Lstat(fullPath); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
						return errors.New("refused symlink at .loup/memory.jsonl")
					}
					var rawJSONL []byte
					if rt, oErr := os.OpenRoot(repoRoot); oErr == nil {
						rawJSONL, _ = rt.ReadFile(MemoryJSONLRelPath)
						_ = rt.Close()
					}
					allJSONL := ParseMemoryJSONL(rawJSONL)
					updated := false
					for i := range allJSONL {
						if allJSONL[i].ID == merged.ID && allJSONL[i].Status != "decayed" && allJSONL[i].Status != "superseded" {
							allJSONL[i] = merged
							updated = true
						}
					}
					if !updated {
						allJSONL = append(allJSONL, merged)
					}
					if wErr := writeMemoryJSONLUnlocked(repoRoot, allJSONL); wErr != nil {
						return wErr
					}
					outRec, outDup = merged, true
					return nil
				}
				outRec, outDup = e, true
				return nil
			}
		}
		if len(existing) >= MaxMemoryRecords {
			return fmt.Errorf("memory cap reached (%d records); run `loup kb prune` first", MaxMemoryRecords)
		}

		// Reject symlinks on `.loup` or `.loup/memory.jsonl` and confine write strictly to repoRoot!
		loupDir := filepath.Join(repoRoot, ".loup")
		if info, err := os.Lstat(loupDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refused symlink at .loup")
		}
		if err := os.MkdirAll(loupDir, 0o755); err != nil {
			return err
		}
		fullPath := filepath.Join(repoRoot, filepath.FromSlash(MemoryJSONLRelPath))
		if info, err := os.Lstat(fullPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refused symlink at .loup/memory.jsonl")
		}

		root, err := os.OpenRoot(repoRoot)
		if err != nil {
			return err
		}
		defer root.Close()

		// Ensure a missing trailing newline on a hand-edited JSONL file never concatenates two JSON objects!
		needLeadingNL := false
		if existingFile, rErr := root.Open(MemoryJSONLRelPath); rErr == nil {
			if st, sErr := existingFile.Stat(); sErr == nil && st.Size() > 0 {
				var last [1]byte
				if n, _ := existingFile.ReadAt(last[:], st.Size()-1); n == 1 && last[0] != '\n' {
					needLeadingNL = true
				}
			}
			_ = existingFile.Close()
		}

		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		payload := make([]byte, 0, len(encoded)+2)
		if needLeadingNL {
			payload = append(payload, '\n')
		}
		payload = append(payload, encoded...)
		payload = append(payload, '\n')

		f, err := root.OpenFile(MemoryJSONLRelPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, wErr := f.Write(payload)
		cErr := f.Close()
		if wErr != nil {
			return wErr
		}
		if cErr != nil {
			return cErr
		}
		outRec, outDup = rec, false
		return nil
	})
	return outRec, outDup, err
}

func withMemoryFileLock(repoRoot string, fn func() error) error {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		absRoot = repoRoot
	}
	if realRoot, rErr := filepath.EvalSymlinks(absRoot); rErr == nil && realRoot != "" {
		absRoot = realRoot
	}
	key := filepath.Clean(absRoot)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	sum := sha256.Sum256([]byte(key))
	lockPath := filepath.Join(os.TempDir(), "loup-memory-"+hex.EncodeToString(sum[:8])+".lock")
	return model.WithFileLock(lockPath, 10*time.Second, 40, 20*time.Millisecond, fn)
}

// AppendMemoryTombstone appends a merge-safe `status: "decayed"` tombstone record to `.loup/memory.jsonl`
// via O_APPEND (never rewrites or deletes existing lines, preventing git merge conflicts across branches!).
func AppendMemoryTombstone(repoRoot string, rec model.MemoryRecord) error {
	rec.Scope = NormalizeMemoryScope(rec.Scope)
	rec.Text = SanitizeMemoryText(rec.Text)
	if rec.ID == "" {
		rec.ID = MemoryRecordID(rec.Scope, rec.Text)
	}
	rec.Kind = NormalizeMemoryKind(rec.Kind)
	rec.Status = "decayed"
	rec.Supersedes = ""
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format("2006-01-02")
	}

	memoryWriteMu.Lock()
	defer memoryWriteMu.Unlock()

	return withMemoryFileLock(repoRoot, func() error {
		loupDir := filepath.Join(repoRoot, ".loup")
		if info, err := os.Lstat(loupDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refused symlink at .loup")
		}
		if err := os.MkdirAll(loupDir, 0o755); err != nil {
			return err
		}
		fullPath := filepath.Join(repoRoot, filepath.FromSlash(MemoryJSONLRelPath))
		if info, err := os.Lstat(fullPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("refused symlink at .loup/memory.jsonl")
		}
		root, err := os.OpenRoot(repoRoot)
		if err != nil {
			return err
		}
		defer root.Close()

		needLeadingNL := false
		if existingFile, rErr := root.Open(MemoryJSONLRelPath); rErr == nil {
			if st, sErr := existingFile.Stat(); sErr == nil && st.Size() > 0 {
				var last [1]byte
				if n, _ := existingFile.ReadAt(last[:], st.Size()-1); n == 1 && last[0] != '\n' {
					needLeadingNL = true
				}
			}
			_ = existingFile.Close()
		}
		encoded, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		payload := make([]byte, 0, len(encoded)+2)
		if needLeadingNL {
			payload = append(payload, '\n')
		}
		payload = append(payload, encoded...)
		payload = append(payload, '\n')

		f, err := root.OpenFile(MemoryJSONLRelPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, wErr := f.Write(payload)
		cErr := f.Close()
		if wErr != nil {
			return wErr
		}
		return cErr
	})
}

// WriteMemoryJSONL atomically replaces `.loup/memory.jsonl` using os.OpenRoot confinement & symlink rejection.
func WriteMemoryJSONL(repoRoot string, records []model.MemoryRecord) error {
	memoryWriteMu.Lock()
	defer memoryWriteMu.Unlock()
	return withMemoryFileLock(repoRoot, func() error {
		return writeMemoryJSONLUnlocked(repoRoot, records)
	})
}

func mergeRecordAnchors(existing, incoming model.MemoryRecord) (model.MemoryRecord, bool) {
	if len(incoming.Anchors) == 0 && len(incoming.AnchorHashes) == 0 && len(incoming.AnchorBodyHashes) == 0 {
		return existing, false
	}
	merged := existing
	changed := false
	seen := make(map[string]bool, len(existing.Anchors)+len(incoming.Anchors))
	var anchors []string
	for _, a := range existing.Anchors {
		if !seen[a] {
			seen[a] = true
			anchors = append(anchors, a)
		}
	}
	for _, a := range incoming.Anchors {
		if !seen[a] {
			seen[a] = true
			anchors = append(anchors, a)
			changed = true
		}
	}
	slices.Sort(anchors)
	merged.Anchors = anchors
	if len(incoming.AnchorHashes) > 0 {
		if merged.AnchorHashes == nil {
			merged.AnchorHashes = make(map[string]string, len(incoming.AnchorHashes))
		} else {
			cp := make(map[string]string, len(merged.AnchorHashes)+len(incoming.AnchorHashes))
			for k, v := range merged.AnchorHashes {
				cp[k] = v
			}
			merged.AnchorHashes = cp
		}
		for k, v := range incoming.AnchorHashes {
			if merged.AnchorHashes[k] != v {
				merged.AnchorHashes[k] = v
				changed = true
			}
		}
	}
	if len(incoming.AnchorBodyHashes) > 0 {
		if merged.AnchorBodyHashes == nil {
			merged.AnchorBodyHashes = make(map[string]string, len(incoming.AnchorBodyHashes))
		} else {
			cp := make(map[string]string, len(merged.AnchorBodyHashes)+len(incoming.AnchorBodyHashes))
			for k, v := range merged.AnchorBodyHashes {
				cp[k] = v
			}
			merged.AnchorBodyHashes = cp
		}
		for k, v := range incoming.AnchorBodyHashes {
			if merged.AnchorBodyHashes[k] != v {
				merged.AnchorBodyHashes[k] = v
				changed = true
			}
		}
	}
	return merged, changed
}

func writeMemoryJSONLUnlocked(repoRoot string, records []model.MemoryRecord) error {

	loupDir := filepath.Join(repoRoot, ".loup")
	if info, err := os.Lstat(loupDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refused symlink at .loup")
	}
	if err := os.MkdirAll(loupDir, 0o755); err != nil {
		return err
	}
	fullPath := filepath.Join(repoRoot, filepath.FromSlash(MemoryJSONLRelPath))
	if info, err := os.Lstat(fullPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refused symlink at .loup/memory.jsonl")
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer root.Close()

	var b strings.Builder
	for _, r := range records {
		enc, err := json.Marshal(r)
		if err != nil {
			continue
		}
		b.Write(enc)
		b.WriteByte('\n')
	}
	tmpRel := fmt.Sprintf(".loup/.memory.jsonl.tmp.%d", time.Now().UnixNano())
	tf, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, wErr := tf.WriteString(b.String())
	cErr := tf.Close()
	if wErr != nil {
		_ = root.Remove(tmpRel)
		return wErr
	}
	if cErr != nil {
		_ = root.Remove(tmpRel)
		return cErr
	}
	delays := []time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 30 * time.Millisecond, 50 * time.Millisecond, 80 * time.Millisecond}
	var renameErr error
	for i := range len(delays) + 1 {
		if renameErr = root.Rename(tmpRel, MemoryJSONLRelPath); renameErr == nil {
			return nil
		}
		if i < len(delays) {
			time.Sleep(delays[i])
		}
	}
	_ = root.Remove(tmpRel)
	return renameErr
}

// SortMemoriesBySpecificity sorts memories most-specific scope first (exact file > dir > glob > global `*`)
// so global rules never starve file-specific invariants!
func SortMemoriesBySpecificity(records []model.MemoryRecord) []model.MemoryRecord {
	out := slices.Clone(records)
	slices.SortFunc(out, func(a, b model.MemoryRecord) int {
		if c := cmp.Compare(MemoryScopeSpecificity(b.Scope), MemoryScopeSpecificity(a.Scope)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

// MemoryScopeSpecificity returns 4 (exact file), 3 (subpath/dir), 2 (scoped glob), 0 (global wildcard).
func MemoryScopeSpecificity(scope string) int {
	sc := NormalizeMemoryScope(scope)
	if sc == "" || sc == "*" || sc == "**" || sc == "." {
		return 0
	}
	if strings.ContainsAny(sc, "*?[") {
		if strings.Contains(sc, "/") {
			return 2
		}
		return 1
	}
	if strings.Contains(filepath.Base(sc), ".") {
		return 4
	}
	return 3
}

// MemoryScopeMatchesPath checks if a memory scope applies to relPath or its domain.
func MemoryScopeMatchesPath(relPath, scope string) bool {
	p := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./")
	sc := NormalizeMemoryScope(scope)
	if p == "" || sc == "" {
		return false
	}
	if sc == "*" || sc == "**" || sc == "." {
		return true
	}
	if p == sc || graph.InferDomain(p) == sc {
		return true
	}
	if strings.ContainsAny(sc, "*?[") {
		return graph.MatchGlobPath(sc, p)
	}
	prefix := strings.TrimSuffix(sc, "/")
	return prefix != "" && (p == prefix || strings.HasPrefix(p, prefix+"/"))
}

func MemoryRecordID(scope, text string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(scope) + "\x00" + strings.ToLower(text)))
	return "m-" + hex.EncodeToString(sum[:3])
}

func NormalizeMemoryKind(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "decision", "pitfall", "convention", "invariant", "term":
		return strings.ToLower(strings.TrimSpace(k))
	default:
		return "invariant"
	}
}

func NormalizeMemoryScope(s string) string {
	s = strings.NewReplacer("[", "", "]", "").Replace(SanitizeMemoryText(s))
	s = strings.ReplaceAll(s, `\`, "/")
	s = strings.TrimPrefix(s, "./")
	if s != "/" {
		s = strings.TrimSuffix(s, "/")
	}
	return strings.TrimSpace(s)
}

func isUnsafePromptRune(r rune) bool {
	if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
		return true // Unicode Bidi overrides/isolates
	}
	if r >= 0xE0000 && r <= 0xE007F {
		return true // Unicode Tags block
	}
	if (r >= 0xE0100 && r <= 0xE01EF) || (r >= 0xFE00 && r <= 0xFE0E) {
		return true // GlassWorm Variation Selectors Supplement + VS1-VS15
	}
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x00AD, 0xFEFF:
		return true // Zero-width / invisible spoof runes
	}
	return false
}

func SanitizeMemoryText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r < 0x20 || isUnsafePromptRune(r) || r == 0xFE0F {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// HasUnsafePromptRunes detects invisible Unicode Bidi, Tags, GlassWorm Variation Selectors,
// and zero-width spoof codepoints (aligned with verify/security_text.go; strips valid leading UTF-8 BOM).
func HasUnsafePromptRunes(raw []byte) bool {
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		raw = raw[3:]
	}
	var prev rune
	for _, r := range string(raw) {
		if isUnsafePromptRune(r) {
			return true
		}
		// Reject stray or consecutive U+FE0F (GlassWorm payload packing while allowing single emoji VS16 after symbol)
		if r == 0xFE0F && (prev == 0 || prev == 0xFE0F || prev < 0x2000) {
			return true
		}
		prev = r
	}
	return false
}
