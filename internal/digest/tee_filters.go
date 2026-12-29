package digest

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/pelletier/go-toml/v2"
	"github.com/seaG7/Loup/internal/model"
)

const (
	wrapLogsDirName       = "wrap-logs"
	maxStoredWrapLogs     = 50
	maxWrapFilterRegexes  = 64
	maxWrapFilterPatBytes = 512
)

var (
	wrapLogIDRe       = model.NewLazyRegexp(`^[a-f0-9]{8,16}$`)
	largeQuantifierRe = model.NewLazyRegexp(`\{(\d+)(?:,(\d*))?\}`)
	teeSecretPatterns = []*model.LazyRegexp{model.NewLazyRegexp(`(?s)-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----`), model.NewLazyRegexp(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`), model.NewLazyRegexp(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`), model.NewLazyRegexp(`\bAKIA[0-9A-Z]{16}\b`), model.NewLazyRegexp(`\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b`), model.NewLazyRegexp(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), model.NewLazyRegexp(`(?i)\b(authorization:\s*bearer\s+)[^\s"']+`), model.NewLazyRegexp(`(?i)\b((?:api_?key|secret|password|passwd|access_?token|private_?key)\s*[:=]\s*["']?)[^\s"',;]{8,}`)}
)

// WrapFilter defines a declarative user/repo command output compaction filter from `.loup/filters.toml`.
type WrapFilter struct {
	Name          string           `toml:"name"`
	MatchCommand  string           `toml:"match_command"` // Prefix match against normalized command or cmd_class
	StripPatterns []string         `toml:"strip"`
	KeepPatterns  []string         `toml:"keep"`
	MaxLines      int              `toml:"max_lines"`
	DropBlank     bool             `toml:"drop_blank"`
	stripRe       []*regexp.Regexp `toml:"-"`
	keepRe        []*regexp.Regexp `toml:"-"`
}

type filtersFile struct {
	Filters []WrapFilter `toml:"filters"`
}

// ParseWrapFilters validates and compiles declarative `.loup/filters.toml` rules with strict DoS bounds:
// max 64 total regexes, each <= 512 bytes, rejecting bounded quantifiers > 100.
func ParseWrapFilters(raw []byte) ([]WrapFilter, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var doc filtersFile
	if err := toml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse filters.toml: %w", err)
	}
	totalRe := 0
	out := make([]WrapFilter, 0, len(doc.Filters))
	for _, f := range doc.Filters {
		f.MatchCommand = strings.ToLower(strings.TrimSpace(f.MatchCommand))
		if f.MatchCommand == "" {
			continue
		}
		compileList := func(pats []string) ([]*regexp.Regexp, error) {
			res := make([]*regexp.Regexp, 0, len(pats))
			for _, pat := range pats {
				totalRe++
				if totalRe > maxWrapFilterRegexes {
					return nil, fmt.Errorf("filters.toml exceeds max %d regexes", maxWrapFilterRegexes)
				}
				if err := validateSafeFilterRegex(pat); err != nil {
					return nil, err
				}
				re, err := regexp.Compile(pat)
				if err != nil {
					return nil, fmt.Errorf("invalid filter regex %q: %w", pat, err)
				}
				res = append(res, re)
			}
			return res, nil
		}
		var err error
		if f.stripRe, err = compileList(f.StripPatterns); err != nil {
			return nil, err
		}
		if f.keepRe, err = compileList(f.KeepPatterns); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func validateSafeFilterRegex(pat string) error {
	if len(pat) > maxWrapFilterPatBytes {
		return fmt.Errorf("filter regex exceeds %d-byte limit", maxWrapFilterPatBytes)
	}
	matches := largeQuantifierRe.FindAllStringSubmatch(pat, -1)
	if len(matches) > 2 {
		return fmt.Errorf("filter regex has %d bounded quantifiers (max 2 to prevent NFA compile blowup)", len(matches))
	}
	prod := 1
	for _, m := range matches {
		bound := 1
		if n, err := strconv.Atoi(m[1]); err == nil {
			if n > 100 {
				return fmt.Errorf("filter regex quantifier {%d} exceeds limit 100", n)
			}
			bound = max(bound, n)
		}
		if len(m) >= 3 && m[2] != "" {
			if n2, err := strconv.Atoi(m[2]); err == nil {
				if n2 > 100 {
					return fmt.Errorf("filter regex quantifier {,%d} exceeds limit 100", n2)
				}
				bound = max(bound, n2)
			}
		}
		prod *= bound
		if prod > 200 {
			return fmt.Errorf("filter regex quantifier product %d exceeds limit 200", prod)
		}
	}
	return nil
}

// LoadWrapFiltersFromBytes parses and merges HEAD-trusted repo `.loup/filters.toml` and optional user `~/.config/loup/filters.toml`.
func LoadWrapFiltersFromBytes(repoHeadBytes, userBytes []byte) ([]WrapFilter, error) {
	var all []WrapFilter
	if len(repoHeadBytes) > 0 {
		rf, err := ParseWrapFilters(repoHeadBytes)
		if err != nil {
			return nil, err
		}
		all = append(all, rf...)
	}
	if len(userBytes) > 0 {
		uf, err := ParseWrapFilters(userBytes)
		if err != nil {
			return nil, err
		}
		all = append(all, uf...)
	}
	return all, nil
}

func applyWrapFilters(cmdClass, fullCmd string, lines []string, filters []WrapFilter) (bool, []string) {
	if len(filters) == 0 {
		return false, nil
	}
	lowClass := strings.ToLower(strings.TrimSpace(cmdClass))
	lowFull := strings.ToLower(strings.TrimSpace(fullCmd))
	var matched *WrapFilter
	for i := range filters {
		mc := filters[i].MatchCommand
		if lowClass == mc || strings.HasPrefix(lowClass, mc+" ") || lowFull == mc || strings.HasPrefix(lowFull, mc+" ") {
			matched = &filters[i]
			break
		}
	}
	if matched == nil {
		return false, nil
	}
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if matched.DropBlank && strings.TrimSpace(ln) == "" {
			continue
		}
		if len(matched.keepRe) > 0 {
			keep := false
			for _, re := range matched.keepRe {
				if re.MatchString(ln) {
					keep = true
					break
				}
			}
			if !keep {
				continue
			}
		}
		strip := false
		for _, re := range matched.stripRe {
			if re.MatchString(ln) {
				strip = true
				break
			}
		}
		if strip {
			continue
		}
		out = append(out, ln)
	}
	if matched.MaxLines > 0 && len(out) > matched.MaxLines {
		omitted := len(out) - matched.MaxLines
		out = append(out[:matched.MaxLines], fmt.Sprintf("... (+%d lines omitted by filter %q)", omitted, cmp.Or(matched.Name, matched.MatchCommand)))
	}
	return true, out
}

// ScrubLogSecrets redacts obvious credentials/tokens/private keys before writing a local wrap tee log.
func ScrubLogSecrets(raw []byte) []byte {
	s := string(raw)
	for i, re := range teeSecretPatterns {
		if i >= 6 {
			s = re.ReplaceAllString(s, "${1}[REDACTED]")
		} else {
			s = re.ReplaceAllString(s, "[REDACTED_SECRET]")
		}
	}
	return []byte(s)
}

// WrapLogMeta stores compact non-secret metadata in `<id>.meta.json` alongside `<id>.log.zst`
// so `loup wrap recall <id>` can attribute recall token spend back to the exact wrapped `cmd_class`.
type WrapLogMeta struct {
	CmdClass string `json:"cmd_class"`
	ExitCode int    `json:"exit_code,omitzero"`
	RawBytes int    `json:"raw_bytes,omitzero"`
	RawLines int    `json:"raw_lines,omitzero"`
}

// SaveWrapLog persists a secret-scrubbed, zstd-compressed raw command log into `<cacheDir>/wrap-logs/<id>.log.zst`
// (`0o700` dir / `0o600` files) along with its `<id>.meta.json` sidecar, pruning oldest logs beyond `maxStoredWrapLogs`.
// Returns ("", nil) for secret-bearing commands or empty logs.
func SaveWrapLog(cacheDir string, args []string, raw []byte) (string, error) {
	return SaveWrapLogWithMeta(cacheDir, args, raw, 0)
}

// SaveWrapLogWithMeta saves a wrap log and writes a `<id>.meta.json` sidecar with CmdClass & exit code.
func SaveWrapLogWithMeta(cacheDir string, args []string, raw []byte, exitCode int) (string, error) {
	if cacheDir == "" || len(raw) == 0 || IsSecretBearingCommand(args) {
		return "", nil
	}
	dir := filepath.Join(cacheDir, wrapLogsDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(rnd[:])

	scrubbed := ScrubLogSecrets(raw)
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		return "", err
	}
	compressed := enc.EncodeAll(scrubbed, make([]byte, 0, len(scrubbed)/4))
	_ = enc.Close()

	target := filepath.Join(dir, id+".log.zst")
	tmp, err := os.CreateTemp(dir, "wrap-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	_ = os.Chmod(tmpName, 0o600)
	if _, err := tmp.Write(compressed); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	_, cmdClass := ClassifyCommand(args)
	meta := WrapLogMeta{
		CmdClass: cmdClass,
		ExitCode: exitCode,
		RawBytes: len(raw),
		RawLines: bytes.Count(raw, []byte{'\n'}) + 1,
	}
	if metaBytes, mErr := json.Marshal(meta); mErr == nil {
		_ = model.AtomicWriteFile(filepath.Join(dir, id+".meta.json"), metaBytes, 0o600)
	}
	pruneWrapLogs(dir, maxStoredWrapLogs)
	return id, nil
}

// LoadWrapLogMeta loads `<cacheDir>/wrap-logs/<id>.meta.json` if present (strictly validates `id`).
func LoadWrapLogMeta(cacheDir, id string) (WrapLogMeta, bool) {
	id = strings.TrimSpace(id)
	if cacheDir == "" || !wrapLogIDRe.MatchString(id) {
		return WrapLogMeta{}, false
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, wrapLogsDirName, id+".meta.json"))
	if err != nil {
		return WrapLogMeta{}, false
	}
	var meta WrapLogMeta
	if json.Unmarshal(raw, &meta) != nil {
		return WrapLogMeta{}, false
	}
	return meta, true
}

func pruneWrapLogs(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= keep {
		return
	}
	type item struct {
		name  string
		mtime int64
	}
	var items []item
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".log.zst") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			items = append(items, item{name: e.Name(), mtime: fi.ModTime().UnixNano()})
		}
	}
	if len(items) <= keep {
		return
	}
	slices.SortFunc(items, func(a, b item) int { return cmp.Compare(b.mtime, a.mtime) })
	for _, old := range items[keep:] {
		_ = os.Remove(filepath.Join(dir, old.name))
		id := strings.TrimSuffix(old.name, ".log.zst")
		_ = os.Remove(filepath.Join(dir, id+".meta.json"))
	}
}

// RemoveWrapLog deletes a saved wrap log and its metadata sidecar (e.g. when zero-inflation falls back to raw output).
func RemoveWrapLog(cacheDir, id string) {
	if cacheDir == "" || !wrapLogIDRe.MatchString(id) {
		return
	}
	dir := filepath.Join(cacheDir, wrapLogsDirName)
	_ = os.Remove(filepath.Join(dir, id+".log.zst"))
	_ = os.Remove(filepath.Join(dir, id+".meta.json"))
}

const (
	defaultRecallBudgetChars = 10000 // ~2500 tokens hard cap (prevents 34k-token recall dumps!)
	maxRecallLineChars       = 400
)

func clipRecallLine(ln string) string {
	if len(ln) <= maxRecallLineChars {
		return ln
	}
	// UTF-8 safe byte boundary truncation
	cut := maxRecallLineChars
	for cut > 0 && (ln[cut]&0xC0) == 0x80 {
		cut--
	}
	return ln[:cut] + "...(truncated)"
}

// RecallWrapLog retrieves a filtered slice of a locally stored wrap log (`loup wrap recall <id>`)
// under the default 2,500-token (~10,000-char) hard ceiling.
func RecallWrapLog(cacheDir, id string, startLine, endLine int, grepPat string, tailN int) (string, error) {
	return RecallWrapLogWithBudget(cacheDir, id, startLine, endLine, grepPat, tailN, defaultRecallBudgetChars)
}

// LatestWrapLogID returns the most recently saved wrap log ID in `<cacheDir>/wrap-logs` (for `--last`).
func LatestWrapLogID(cacheDir string) (string, error) {
	if cacheDir == "" {
		return "", fmt.Errorf("no wrap log cache directory")
	}
	dir := filepath.Join(cacheDir, wrapLogsDirName)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("no saved wrap logs found")
	}
	var bestID string
	var bestTime time.Time
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".log.zst") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".log.zst")
		if !wrapLogIDRe.MatchString(id) {
			continue
		}
		if fi, sErr := e.Info(); sErr == nil {
			if bestID == "" || fi.ModTime().After(bestTime) {
				bestID = id
				bestTime = fi.ModTime()
			}
		}
	}
	if bestID == "" {
		return "", fmt.Errorf("no saved wrap logs found")
	}
	return bestID, nil
}

// RecallWrapLogWithBudget retrieves a filtered slice of a locally stored wrap log bounded by BOTH
// per-line soft cap (`maxRecallLineChars`) and total `maxChars` budget (<=0 uses `defaultRecallBudgetChars`).
// Strictly validates `id` against `^[a-f0-9]{8,16}$` to guarantee zero path traversal.
func RecallWrapLogWithBudget(cacheDir, id string, startLine, endLine int, grepPat string, tailN, maxChars int) (string, error) {
	return RecallWrapLogWithContext(cacheDir, id, startLine, endLine, grepPat, 0, tailN, maxChars)
}

// RecallWrapLogWithContext supports `-C <contextLines>` surrounding `--grep` matches.
func RecallWrapLogWithContext(cacheDir, id string, startLine, endLine int, grepPat string, grepCtx, tailN, maxChars int) (string, error) {
	id = strings.TrimSpace(id)
	if !wrapLogIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid wrap log id %q (expected 8-16 lowercase hex chars)", id)
	}
	if maxChars <= 0 {
		maxChars = defaultRecallBudgetChars
	}
	full := filepath.Join(cacheDir, wrapLogsDirName, id+".log.zst")
	compressed, err := os.ReadFile(full)
	if err != nil {
		return "", fmt.Errorf("read wrap log %s: %w", id, err)
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(64*1024*1024))
	if err != nil {
		return "", err
	}
	defer dec.Close()
	raw, err := dec.DecodeAll(compressed, nil)
	if err != nil {
		return "", fmt.Errorf("decompress wrap log %s: %w", id, err)
	}

	text := StripANSI(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")

	if grepPat != "" {
		if err := validateSafeFilterRegex(grepPat); err != nil {
			return "", err
		}
		re, err := regexp.Compile(grepPat)
		if err != nil {
			return "", fmt.Errorf("invalid --grep regex: %w", err)
		}
		ctxN := max(0, min(grepCtx, 20))
		emitted := make(map[int]bool)
		var b strings.Builder
		matches := 0
		lastEmitted := -1
		for i, ln := range lines {
			if !re.MatchString(ln) {
				continue
			}
			matches++
			lo := max(0, i-ctxN)
			hi := min(len(lines)-1, i+ctxN)
			if lastEmitted >= 0 && lo > lastEmitted+1 && ctxN > 0 {
				b.WriteString("--\n")
			}
			budgetHit := false
			for j := lo; j <= hi; j++ {
				if emitted[j] {
					continue
				}
				emitted[j] = true
				sep := "-"
				if j == i || re.MatchString(lines[j]) {
					sep = ":"
				}
				entry := fmt.Sprintf("%d%s %s\n", j+1, sep, clipRecallLine(lines[j]))
				if b.Len() > 0 && b.Len()+len(entry) > maxChars {
					fmt.Fprintf(&b, "... (capped at %d chars budget; narrow --grep or --lines)\n", maxChars)
					budgetHit = true
					break
				}
				b.WriteString(entry)
				lastEmitted = j
			}
			if budgetHit || matches >= 200 {
				if !budgetHit && matches >= 200 {
					b.WriteString("... (capped at 200 matching lines)\n")
				}
				break
			}
		}
		if matches == 0 {
			return fmt.Sprintf("(no lines matched %q in wrap log %s)\n", grepPat, id), nil
		}
		return b.String(), nil
	}

	if startLine > 0 || endLine > 0 {
		lo := max(1, startLine)
		hi := endLine
		if hi <= 0 || hi > len(lines) {
			hi = len(lines)
		}
		if lo > hi {
			return fmt.Sprintf("(empty range %d:%d; log has %d lines)\n", lo, hi, len(lines)), nil
		}
		if hi-lo+1 > 400 {
			hi = lo + 399
		}
		var b strings.Builder
		for i := lo; i <= hi; i++ {
			entry := fmt.Sprintf("%d: %s\n", i, clipRecallLine(lines[i-1]))
			if b.Len() > 0 && b.Len()+len(entry) > maxChars {
				fmt.Fprintf(&b, "... (capped at %d chars budget at line %d; pass --lines %d:%d or higher --budget)\n", maxChars, i, i, hi)
				break
			}
			b.WriteString(entry)
		}
		return b.String(), nil
	}

	n := tailN
	if n <= 0 {
		n = 80
	}
	if n > 400 {
		n = 400
	}
	start := max(0, len(lines)-n)
	// Build from tail backwards when budget-constrained so the newest failure lines at the bottom are ALWAYS kept!
	entries := make([]string, 0, len(lines)-start)
	used := 0
	truncatedHead := false
	for i := len(lines) - 1; i >= start; i-- {
		entry := fmt.Sprintf("%d: %s\n", i+1, clipRecallLine(lines[i]))
		if len(entries) > 0 && used+len(entry) > maxChars {
			truncatedHead = true
			break
		}
		entries = append(entries, entry)
		used += len(entry)
	}
	slices.Reverse(entries)
	var b strings.Builder
	if truncatedHead {
		fmt.Fprintf(&b, "... (older tail lines omitted to fit %d chars budget; pass --lines or higher --budget)\n", maxChars)
	}
	for _, e := range entries {
		b.WriteString(e)
	}
	return b.String(), nil
}
