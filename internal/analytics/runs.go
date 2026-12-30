package analytics

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

const (
	RunsFileName     = "runs.jsonl"
	runsLockFileName = "runs.lock"
	runsLockStale    = 5 * time.Second
)

// AppendRunEvent scrubs PII/secrets and appends a forward-compatible CommitRunEvent to <cacheDir>/runs.jsonl.
func AppendRunEvent(cacheDir string, ev model.CommitRunEvent) error {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return fmt.Errorf("mkdir analytics dir: %w", err)
	}
	ev.SchemaVersion = cmp.Or(ev.SchemaVersion, 1)
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ScrubRunEvent(&ev)

	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	runsPath := filepath.Join(cacheDir, RunsFileName)
	appendRaw := func() error {
		var f *os.File
		var oErr error
		for attempt := range 6 {
			f, oErr = os.OpenFile(runsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
			if oErr == nil {
				break
			}
			if attempt < 5 {
				time.Sleep(time.Duration(attempt+1) * 2 * time.Millisecond)
			}
		}
		if oErr != nil {
			return oErr
		}
		_, wErr := f.Write(append(raw, '\n'))
		cErr := f.Close()
		if wErr != nil {
			return wErr
		}
		return cErr
	}

	// Non-hook writers acquire the nonce-owned runs.lock when compacting/appending so
	// concurrent compaction can never race between Seek(origSize) and Rename!
	if ev.Source != "hook" {
		if lErr := model.WithFileLock(filepath.Join(cacheDir, runsLockFileName), runsLockStale, 25, 10*time.Millisecond, func() error {
			if err := appendRaw(); err != nil {
				return err
			}
			if info, sErr := os.Stat(runsPath); sErr == nil && info.Size() > 4*1024*1024 {
				compactRunsJSONLAt(cacheDir, runsPath, 2000, time.Now().UTC())
			}
			return nil
		}); lErr != nil {
			// Fallback if lock busy: still append directly without compacting.
			if err := appendRaw(); err != nil {
				return err
			}
		}
		tracePath := filepath.Join(cacheDir, HookTraceFileName)
		if info, sErr := os.Stat(tracePath); sErr == nil && info.Size() > maxHookTraceBytes {
			trimHookTraceFile(cacheDir, tracePath, keepHookTraceLines)
		}
		return nil
	}

	return appendRaw()
}

func withRunsLock(cacheDir string, fn func()) error {
	if cacheDir == "" {
		fn()
		return nil
	}
	return model.WithFileLock(filepath.Join(cacheDir, runsLockFileName), runsLockStale, 25, 10*time.Millisecond, func() error {
		fn()
		return nil
	})
}

func compactRunsJSONL(cacheDir, runsPath string, keepLines int) {
	_ = withRunsLock(cacheDir, func() {
		compactRunsJSONLAt(cacheDir, runsPath, keepLines, time.Now().UTC())
	})
}

// compactRunsJSONLAt bounds runs.jsonl while preserving ALL events within the last 90 days
// (up to max90dLines, plus latest per-rule markers if 90d itself overflows) so 8-week ROI charts
// and 90-day DeadFor90Days detection never lose active history.
func compactRunsJSONLAt(cacheDir, runsPath string, keepLines int, now time.Time) {
	raw, err := os.ReadFile(runsPath)
	if err != nil {
		return
	}
	origSize := int64(len(raw))
	var lines [][]byte
	start := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\n' {
			if i > start {
				lines = append(lines, raw[start:i])
			}
			start = i + 1
		}
	}
	if start < len(raw) {
		lines = append(lines, raw[start:])
	}
	if len(lines) <= keepLines {
		return
	}

	cutoff := now.Add(-90 * 24 * time.Hour)
	const (
		max90dLines       = 10000
		maxCompactedBytes = 3 * 1024 * 1024 // Guarantees post-compaction file stays well below the 4 MiB trigger!
	)
	keepIdx := make([]bool, len(lines))
	keptCount := 0
	keptBytes := 0

	// Always keep the newest `keepLines` lines first (respecting maxCompactedBytes after newest 500 lines).
	tailStart := max(0, len(lines)-keepLines)
	for i := len(lines) - 1; i >= tailStart; i-- {
		lineBytes := len(lines[i]) + 1
		if keptCount >= 500 && keptBytes+lineBytes > maxCompactedBytes {
			tailStart = i + 1
			break
		}
		keepIdx[i] = true
		keptCount++
		keptBytes += lineBytes
	}

	// Also retain lines within the 90-day window (scanning newest-to-oldest up to max90dLines & maxCompactedBytes),
	// plus at least one newest 90-day occurrence of any ruleID dropped above the cap!
	seenRuleInKept := make(map[string]bool)
	type hdr struct {
		Timestamp        time.Time      `json:"ts"`
		FindingsByRule   map[string]int `json:"findings"`
		AdvisoriesByRule map[string]int `json:"advisories"`
	}
	for i := tailStart; i < len(lines); i++ {
		if !keepIdx[i] {
			continue
		}
		var h hdr
		if json.Unmarshal(lines[i], &h) == nil {
			for rid := range h.FindingsByRule {
				seenRuleInKept[rid] = true
			}
			for rid := range h.AdvisoriesByRule {
				seenRuleInKept[rid] = true
			}
		}
	}
	for i := tailStart - 1; i >= 0; i-- {
		var h hdr
		if json.Unmarshal(lines[i], &h) != nil || h.Timestamp.IsZero() {
			continue
		}
		if h.Timestamp.Before(cutoff) {
			continue
		}
		lineBytes := len(lines[i]) + 1
		if keptCount < max90dLines && keptBytes+lineBytes <= maxCompactedBytes {
			keepIdx[i] = true
			keptCount++
			keptBytes += lineBytes
			for rid := range h.FindingsByRule {
				seenRuleInKept[rid] = true
			}
			for rid := range h.AdvisoriesByRule {
				seenRuleInKept[rid] = true
			}
			continue
		}
		// Over cap: still preserve one newest 90d marker per unseen ruleID!
		needMarker := false
		for rid := range h.FindingsByRule {
			if !seenRuleInKept[rid] {
				needMarker = true
				seenRuleInKept[rid] = true
			}
		}
		for rid := range h.AdvisoriesByRule {
			if !seenRuleInKept[rid] {
				needMarker = true
				seenRuleInKept[rid] = true
			}
		}
		if needMarker {
			keepIdx[i] = true
			keptCount++
			keptBytes += lineBytes
		}
	}
	if keptCount >= len(lines) {
		return
	}

	tmp, err := os.CreateTemp(cacheDir, "runs-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	for i, ln := range lines {
		if !keepIdx[i] {
			continue
		}
		if _, wErr := tmp.Write(ln); wErr != nil {
			cleanupTmp()
			return
		}
		if _, wErr := tmp.Write([]byte{'\n'}); wErr != nil {
			cleanupTmp()
			return
		}
	}
	// Preserve any concurrent hook appends written while compaction was building the temp file!
	if rf, rErr := os.Open(runsPath); rErr == nil {
		if st, sErr := rf.Stat(); sErr == nil && st.Size() > origSize {
			if _, seekErr := rf.Seek(origSize, io.SeekStart); seekErr == nil {
				if _, copyErr := io.Copy(tmp, rf); copyErr != nil {
					_ = rf.Close()
					cleanupTmp()
					return
				}
			}
		}
		_ = rf.Close()
	}
	if tmp.Sync() != nil || tmp.Close() != nil {
		_ = os.Remove(tmpName)
		return
	}
	_ = model.RenameWithRetry(tmpName, runsPath)
}

// LoadRunEvents reads all valid JSONL CommitRunEvents (forward-compatible: ignores unknown fields & corrupt lines).
func LoadRunEvents(cacheDir string) ([]model.CommitRunEvent, error) {
	f, err := os.Open(filepath.Join(cacheDir, RunsFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var events []model.CommitRunEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 32*1024), 2*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev model.CommitRunEvent
		if err := json.Unmarshal(line, &ev); err == nil && ev.SchemaVersion >= 1 {
			events = append(events, ev)
		}
	}
	return events, sc.Err()
}

// MergeRunFiles deduplicates and batch-merges multiple CI artifact `runs.jsonl` files into <destCacheDir>/runs.jsonl.
// Scrubs PII before deduplication, skips self-merge, checks scanner errors, and compacts once at the end!
func MergeRunFiles(destCacheDir string, srcPaths []string) (int, error) {
	if err := os.MkdirAll(destCacheDir, 0o755); err != nil {
		return 0, fmt.Errorf("mkdir analytics dir: %w", err)
	}
	destPath := filepath.Join(destCacheDir, RunsFileName)
	destInfo, _ := os.Stat(destPath)

	mergedCount := 0
	var mergeErr error
	if lockErr := withRunsLock(destCacheDir, func() {
		existing, err := LoadRunEvents(destCacheDir)
		if err != nil {
			mergeErr = err
			return
		}
		seen := make(map[string]bool, len(existing))
		for _, ev := range existing {
			seen[RunEventDedupKey(ev)] = true
		}

		var toAppend [][]byte
		for _, p := range srcPaths {
			if srcInfo, sErr := os.Stat(p); sErr == nil && destInfo != nil && os.SameFile(srcInfo, destInfo) {
				continue // Never self-merge runs.jsonl into itself!
			}
			f, oErr := os.Open(p)
			if oErr != nil {
				mergeErr = fmt.Errorf("open %s: %w", p, oErr)
				return
			}
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 32*1024), 2*1024*1024)
			for sc.Scan() {
				line := sc.Bytes()
				if len(line) == 0 {
					continue
				}
				var ev model.CommitRunEvent
				if json.Unmarshal(line, &ev) != nil || ev.SchemaVersion < 1 {
					continue
				}
				ev.SchemaVersion = cmp.Or(ev.SchemaVersion, 1)
				ScrubRunEvent(&ev)
				k := RunEventDedupKey(ev)
				if seen[k] {
					continue
				}
				seen[k] = true
				if raw, mErr := json.Marshal(ev); mErr == nil {
					toAppend = append(toAppend, append(raw, '\n'))
				}
			}
			scErr := sc.Err()
			_ = f.Close()
			if scErr != nil {
				mergeErr = fmt.Errorf("scan %s: %w", p, scErr)
				return
			}
		}

		if len(toAppend) == 0 {
			return
		}
		outF, err := os.OpenFile(destPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			mergeErr = err
			return
		}
		for _, raw := range toAppend {
			if _, wErr := outF.Write(raw); wErr != nil {
				_ = outF.Close()
				mergeErr = wErr
				return
			}
		}
		if err := outF.Close(); err != nil {
			mergeErr = err
			return
		}
		if info, sErr := os.Stat(destPath); sErr == nil && info.Size() > 4*1024*1024 {
			compactRunsJSONLAt(destCacheDir, destPath, 2000, time.Now().UTC())
		}
		mergedCount = len(toAppend)
	}); lockErr != nil && mergeErr == nil {
		return 0, fmt.Errorf("acquire runs lock: %w", lockErr)
	}
	return mergedCount, mergeErr
}

// SyncDemotedAdvisories persists advisory-only rules flagged with AutoDemote under North Star §7
// to `<cacheDir>/advisory-demoted.json`. Stores per-rule `DemotedAt` timestamps (never reset on
// subsequent syncs!) so a suppressed rule stays demoted for its 90-day TTL without 30-day sliding-window
// oscillation (`20 -> 19 -> 0` rolloff), and expires cleanly after 90 days for re-evaluation.
func SyncDemotedAdvisories(cacheDir string, health []RuleHealth, now time.Time) ([]string, error) {
	if cacheDir == "" {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	const demoteTTL = 90 * 24 * time.Hour

	demotedAt := make(map[string]time.Time)
	dst := filepath.Join(cacheDir, model.DemotedAdvisoriesFileName)
	if raw, err := os.ReadFile(dst); err == nil && len(raw) > 0 {
		var prev model.DemotedAdvisories
		if json.Unmarshal(raw, &prev) == nil {
			for _, id := range prev.Rules {
				if id == "" {
					continue
				}
				ts := prev.DemotedAt[id]
				if ts.IsZero() {
					ts = prev.UpdatedAt
				}
				if !ts.IsZero() && now.Sub(ts) <= demoteTTL {
					demotedAt[id] = ts.UTC()
				}
			}
		}
	}

	for _, h := range health {
		if h.RuleID == "" {
			continue
		}
		if h.AutoDemote {
			if _, exists := demotedAt[h.RuleID]; !exists {
				demotedAt[h.RuleID] = now.UTC()
			}
		}
	}

	demoted := make([]string, 0, len(demotedAt))
	for id := range demotedAt {
		demoted = append(demoted, id)
	}
	slices.Sort(demoted)

	if len(demoted) == 0 {
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, nil
	}
	payload, err := json.MarshalIndent(model.DemotedAdvisories{
		SchemaVersion: 1,
		UpdatedAt:     now.UTC(),
		Rules:         demoted,
		DemotedAt:     demotedAt,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := model.AtomicWriteFile(dst, append(payload, '\n'), 0o644); err != nil {
		return nil, err
	}
	return demoted, nil
}

// RefreshDemotedAdvisories reloads `<cacheDir>/runs.jsonl`, evaluates 30-day advisory health,
// and updates `<cacheDir>/advisory-demoted.json`.
func RefreshDemotedAdvisories(cacheDir string, now time.Time) ([]string, error) {
	if cacheDir == "" {
		return nil, nil
	}
	events, err := LoadRunEvents(cacheDir)
	if err != nil || len(events) == 0 {
		return nil, err
	}
	m := AggregateRuns(events, nil, now)
	return SyncDemotedAdvisories(cacheDir, m.RuleHealth, now)
}
