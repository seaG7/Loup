package analytics

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

const RunsFileName = "runs.jsonl"

var piiPathRe = regexp.MustCompile(`(?i)(/Users/[^/\s]+/|/home/[^/\s]+/|[A-Z]:[/\\]Users[/\\][^/\\\s]+[/\\])`)

// RuleHealth tracks brutal, ungameable signal-to-noise for a single rule.
type RuleHealth struct {
	RuleID              string    `json:"rule_id"`
	FiredCount          int       `json:"fired_count"`
	FixedInNextCommit   int       `json:"fixed_in_next_commit"`
	OverriddenCount     int       `json:"overridden_count"`
	LastFired           time.Time `json:"last_fired,omitzero"`
	DeadFor90Days       bool      `json:"dead_for_90_days,omitzero"`
}

// WeeklyBucket aggregates real weekly ROI metrics (last 8 ISO weeks) for trend sparklines.
type WeeklyBucket struct {
	WeekStart         string  `json:"week_start"` // YYYY-MM-DD (Monday UTC)
	Runs              int     `json:"runs"`
	CompletedSessions int     `json:"completed_sessions,omitzero"`
	FirstGreenRate    float64 `json:"first_green_rate"`
	TokensSaved       int     `json:"tokens_saved"`
	PreCICatches      int     `json:"pre_ci_catches"`
}

// RunMetrics aggregates Metrics #2 (Failure-to-Green), #4 (Integrity & Suppression Pressure),
// and #5 (Brutal Loup Self-Audit: Digest 1-Shot Fix Rate & Rule Health) from runs.jsonl.
type RunMetrics struct {
	TotalRuns                 int                        `json:"total_runs"`
	TotalSessions             int                        `json:"total_sessions,omitzero"`
	FirstGreenRate            float64                    `json:"first_green_rate"`
	AvgFailToGreenCycles      float64                    `json:"avg_fail_to_green_cycles"`
	MeanTriesToGreen          float64                    `json:"mean_tries_to_green,omitzero"`
	FailureTaxonomy           map[model.FailureClass]int `json:"failure_taxonomy"`
	InfraFlakyRatio           float64                    `json:"infra_flaky_ratio"`
	TotalIntegrityBlocks      int                        `json:"total_integrity_blocks"`
	LoopBreaks                int                        `json:"loop_breaks,omitzero"`
	AutofixesApplied          int                        `json:"autofixes_applied,omitzero"`
	ExternalFindingsByAdapter map[string]int             `json:"ext_findings,omitzero"`
	SuppressionPressure       map[string]int             `json:"suppression_pressure"`
	DigestRuns                int                        `json:"digest_runs"`
	Digest1ShotFixed          int                        `json:"digest_1shot_fixed"`
	Digest1ShotFixRate        float64                    `json:"digest_1shot_fix_rate"`
	TotalTokensSaved          int                        `json:"total_tokens_saved,omitzero"`
	PreCICatches              int                        `json:"pre_ci_catches,omitzero"`
	RecentPassSeries          []float64                  `json:"recent_pass_series,omitzero"`
	ASTCloneTrend             []float64                  `json:"ast_clone_trend,omitzero"`
	WeeklyBuckets             []WeeklyBucket             `json:"weekly_buckets,omitzero"`
	RuleHealth                []RuleHealth               `json:"rule_health,omitzero"`
}

// AppendRunEvent scrubs PII/paths and appends a forward-compatible CommitRunEvent to <cacheDir>/runs.jsonl.
func AppendRunEvent(cacheDir string, ev model.CommitRunEvent) error {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return fmt.Errorf("mkdir analytics dir: %w", err)
	}
	ev.SchemaVersion = cmp.Or(ev.SchemaVersion, 1)
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ev.Branch = scrubPII(ev.Branch)

	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	runsPath := filepath.Join(cacheDir, RunsFileName)
	f, err := os.OpenFile(runsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, wErr := f.Write(append(raw, '\n'))
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	if cErr != nil {
		return cErr
	}
	// Keep local runs.jsonl bounded (<4 MiB -> trim to newest 2000 lines atomically).
	if info, sErr := os.Stat(runsPath); sErr == nil && info.Size() > 4*1024*1024 {
		compactRunsJSONL(cacheDir, runsPath, 2000)
	}
	return nil
}

const (
	runsLockFileName = "runs.lock"
	runsLockStale    = 5 * time.Second
)

func withRunsLock(cacheDir string, fn func()) {
	if cacheDir == "" {
		fn()
		return
	}
	_ = os.MkdirAll(cacheDir, 0o755)
	lockPath := filepath.Join(cacheDir, runsLockFileName)
	acquired := false
	for range 25 {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			acquired = true
			break
		}
		if info, sErr := os.Stat(lockPath); sErr == nil && time.Since(info.ModTime()) > runsLockStale {
			_ = os.Remove(lockPath)
			continue
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !acquired {
		return // Skip compaction cleanly if another process is actively compacting
	}
	defer func() { _ = os.Remove(lockPath) }()
	fn()
}

func compactRunsJSONL(cacheDir, runsPath string, keepLines int) {
	withRunsLock(cacheDir, func() {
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
	const max90dLines = 10000
	keepIdx := make([]bool, len(lines))
	keptCount := 0
	recentCount := 0

	// Always keep the newest `keepLines` lines first.
	tailStart := max(0, len(lines)-keepLines)
	for i := tailStart; i < len(lines); i++ {
		keepIdx[i] = true
		keptCount++
	}

	// Also retain lines within the 90-day window (scanning newest-to-oldest up to max90dLines),
	// plus at least one newest 90-day occurrence of any ruleID dropped above max90dLines!
	seenRuleInKept := make(map[string]bool)
	type hdr struct {
		Timestamp      time.Time      `json:"ts"`
		FindingsByRule map[string]int `json:"findings"`
	}
	for i := tailStart; i < len(lines); i++ {
		var h hdr
		if json.Unmarshal(lines[i], &h) == nil {
			for rid := range h.FindingsByRule {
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
		recentCount++
		if keptCount < max90dLines {
			keepIdx[i] = true
			keptCount++
			for rid := range h.FindingsByRule {
				seenRuleInKept[rid] = true
			}
			continue
		}
		// Over max90dLines: still preserve one newest 90d marker per unseen ruleID!
		needMarker := false
		for rid := range h.FindingsByRule {
			if !seenRuleInKept[rid] {
				needMarker = true
				seenRuleInKept[rid] = true
			}
		}
		if needMarker {
			keepIdx[i] = true
			keptCount++
		}
	}
	_ = recentCount
	if keptCount >= len(lines) {
		return
	}

	tmp, err := os.CreateTemp(cacheDir, "runs-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	for i, ln := range lines {
		if !keepIdx[i] {
			continue
		}
		_, _ = tmp.Write(ln)
		_, _ = tmp.Write([]byte{'\n'})
	}
	_ = tmp.Sync()
	if tmp.Close() != nil {
		_ = os.Remove(tmpName)
		return
	}
	for range 5 {
		if os.Rename(tmpName, runsPath) == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = os.Remove(tmpName)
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

// AggregateRuns computes Failure-to-Green, Failure Taxonomy, Suppression Pressure,
// Digest 1-Shot Fix Rate, and Rule Health from chronological CommitRunEvents.
func AggregateRuns(events []model.CommitRunEvent, knownCustomRuleIDs []string, now time.Time) *RunMetrics {
	m := &RunMetrics{
		FailureTaxonomy:     make(map[model.FailureClass]int),
		SuppressionPressure: make(map[string]int),
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	sorted := slices.Clone(events)
	slices.SortFunc(sorted, func(a, b model.CommitRunEvent) int {
		return a.Timestamp.Compare(b.Timestamp)
	})

	// Track per-branch failure streaks until a green commit!
	failStreakByBranch := make(map[string]int)
	var completedCycles []int
	firstGreenCount := 0
	totalFailures := 0

	healthMap := make(map[string]*RuleHealth)
	ensureRule := func(id string) *RuleHealth {
		if h, ok := healthMap[id]; ok {
			return h
		}
		h := &RuleHealth{RuleID: id}
		healthMap[id] = h
		return h
	}
	for _, cid := range knownCustomRuleIDs {
		ensureRule("CUSTOM:" + cid)
	}

	lastCheckByBranch := make(map[string]model.CommitRunEvent)
	lastDigestByBranch := make(map[string]model.CommitRunEvent)
	creditedLocalFixes := make(map[string]bool)

	for _, ev := range sorted {
		branch := cmp.Or(ev.Branch, "default")
		src := ev.Source
		isCheckEvent := src == "" || src == "check" || src == "ci"
		isDigestEvent := src == "" || src == "digest" || src == "wrap"

		// Aggregate ROI proof: tokens saved & pre-CI catches!
		if ev.TokensSavedEst > 0 {
			m.TotalTokensSaved += ev.TokensSavedEst
		} else if ev.DigestRawLines > ev.DigestOutLines && ev.DigestOutLines > 0 {
			m.TotalTokensSaved += (ev.DigestRawLines - ev.DigestOutLines) * 12
		}
		if ev.HookBlocked > 0 {
			m.PreCICatches += ev.HookBlocked
		} else if src == "check" && !ev.Passed {
			m.PreCICatches++
		}

		// Strictly partition per-stream prev tracking so `wrap` NEVER inflates RuleHealth.FixedInNextCommit
		// and `check` NEVER inflates Digest1ShotFixed!
		// Allow local working-tree fix loops (`wrap`/`check` on same HEAD SHA with advancing timestamp),
		// while still deduplicating same-SHA CI re-runs (`src == ""` or `src == "ci"`).
		if isDigestEvent {
			if prev, hasPrev := lastDigestByBranch[branch]; hasPrev && !prev.Passed {
				sameSHA := prev.CommitSHA != "" && prev.CommitSHA == ev.CommitSHA
				localWrapLoop := src == "wrap" && prev.Source == "wrap" && ev.Timestamp.After(prev.Timestamp)
				// Causal match: require same command class AND same target when recorded so
				// `go test ./pkgA` (FAIL) followed by `go test ./pkgB` (PASS) NEVER inflates Digest1ShotFixed!
				sameCmd := (prev.CmdClass == "" || ev.CmdClass == "" || prev.CmdClass == ev.CmdClass) &&
					(prev.CmdTarget == "" || ev.CmdTarget == "" || prev.CmdTarget == ev.CmdTarget)
				if sameCmd && (!sameSHA || localWrapLoop) && prev.DigestRawLines > 0 && hasNonInfraFailure(prev) {
					m.DigestRuns++
					if ev.Passed || totalNonInfraFailures(ev.FailureClasses) < totalNonInfraFailures(prev.FailureClasses) {
						m.Digest1ShotFixed++
					}
				}
			}
			lastDigestByBranch[branch] = ev
		}
		prevCheck, hadPrevCheck := lastCheckByBranch[branch]
		if isCheckEvent {
			if hadPrevCheck && !prevCheck.Passed {
				sameSHA := prevCheck.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA
				localCheckLoop := src == "check" && prevCheck.Source == "check" && ev.Timestamp.After(prevCheck.Timestamp)
				if !sameSHA || localCheckLoop {
					for ruleID := range prevCheck.FindingsByRule {
						if ev.FindingsByRule[ruleID] == 0 && ev.OverridesByRule[ruleID] == 0 {
							if sameSHA {
								key := branch + "\x00" + ev.CommitSHA + "\x00" + ruleID
								if creditedLocalFixes[key] {
									continue // Cap local working-tree fix credit to once per (branch, HEAD SHA, ruleID)
								}
								creditedLocalFixes[key] = true
							}
							ensureRule(ruleID).FixedInNextCommit++
						}
					}
				}
			}
			lastCheckByBranch[branch] = ev
		}

		// Strictly partition TotalRuns, FirstGreenRate & AvgFailToGreenCycles to check/ci events.
		// Deduplicate consecutive clean-tree PASS runs on identical (branch, CommitSHA) so re-running
		// `loup check` twice on an already-clean tree does NOT artificially inflate FirstGreenRate!
		if isCheckEvent {
			dupCleanPass := ev.Passed && hadPrevCheck && prevCheck.Passed &&
				ev.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA &&
				ev.LinesChanged == 0 && prevCheck.LinesChanged == 0
			if !dupCleanPass {
				m.TotalRuns++
				if ev.Passed {
					m.RecentPassSeries = append(m.RecentPassSeries, 100)
					streak := failStreakByBranch[branch]
					completedCycles = append(completedCycles, streak)
					if streak == 0 {
						firstGreenCount++
					}
					failStreakByBranch[branch] = 0
				} else {
					m.RecentPassSeries = append(m.RecentPassSeries, 0)
					failStreakByBranch[branch]++
				}
				if len(m.RecentPassSeries) > 16 {
					m.RecentPassSeries = m.RecentPassSeries[len(m.RecentPassSeries)-16:]
				}
			}
		}

		for fc, cnt := range ev.FailureClasses {
			m.FailureTaxonomy[fc] += cnt
			totalFailures += cnt
		}
		for ruleID, cnt := range ev.FindingsByRule {
			h := ensureRule(ruleID)
			h.FiredCount += cnt
			if ev.Timestamp.After(h.LastFired) {
				h.LastFired = ev.Timestamp
			}
			m.TotalIntegrityBlocks += cnt
		}
		for ruleID, cnt := range ev.OverridesByRule {
			ensureRule(ruleID).OverriddenCount += cnt
		}
		for k, cnt := range ev.SuppressionPressure {
			m.SuppressionPressure[k] += cnt
		}
		m.LoopBreaks += ev.LoopBreaks
		m.AutofixesApplied += ev.AutofixesApplied
		if len(ev.ExternalFindingsByAdapter) > 0 {
			if m.ExternalFindingsByAdapter == nil {
				m.ExternalFindingsByAdapter = make(map[string]int)
			}
			for ad, cnt := range ev.ExternalFindingsByAdapter {
				m.ExternalFindingsByAdapter[ad] += cnt
			}
		}
		if ev.ASTCloneRatio > 0 {
			m.ASTCloneTrend = append(m.ASTCloneTrend, ev.ASTCloneRatio*100)
			if len(m.ASTCloneTrend) > 16 {
				m.ASTCloneTrend = m.ASTCloneTrend[len(m.ASTCloneTrend)-16:]
			}
		}
	}

	if len(completedCycles) > 0 {
		m.TotalSessions = len(completedCycles)
		m.FirstGreenRate = float64(firstGreenCount) / float64(len(completedCycles))
		sum := 0
		for _, c := range completedCycles {
			sum += c
		}
		m.AvgFailToGreenCycles = float64(sum) / float64(len(completedCycles))
		m.MeanTriesToGreen = m.AvgFailToGreenCycles + 1.0
	}
	if totalFailures > 0 {
		m.InfraFlakyRatio = float64(m.FailureTaxonomy[model.FailInfraFlaky]) / float64(totalFailures)
	}
	if m.DigestRuns > 0 {
		m.Digest1ShotFixRate = float64(m.Digest1ShotFixed) / float64(m.DigestRuns)
	}
	m.WeeklyBuckets = buildWeeklyBuckets(sorted, now, 8)

	cutoff90 := now.Add(-90 * 24 * time.Hour)
	// Never flag brand-new rules as "dead for 90 days" unless runs.jsonl spans at least 90 days!
	has90dHistory := len(sorted) > 0 && !sorted[0].Timestamp.After(cutoff90)
	for _, h := range healthMap {
		if (h.FiredCount == 0 && has90dHistory) || (h.FiredCount > 0 && h.LastFired.Before(cutoff90)) {
			h.DeadFor90Days = true
		}
		m.RuleHealth = append(m.RuleHealth, *h)
	}
	slices.SortFunc(m.RuleHealth, func(a, b RuleHealth) int {
		if c := cmp.Compare(b.FiredCount, a.FiredCount); c != 0 {
			return c
		}
		return cmp.Compare(a.RuleID, b.RuleID)
	})
	return m
}

func hasNonInfraFailure(ev model.CommitRunEvent) bool {
	if len(ev.FindingsByRule) > 0 {
		return true
	}
	if len(ev.FailureClasses) == 0 {
		return true
	}
	for fc, cnt := range ev.FailureClasses {
		if fc != model.FailInfraFlaky && cnt > 0 {
			return true
		}
	}
	return false
}

func failureClassesReduced(prev, cur map[model.FailureClass]int) bool {
	for fc, cnt := range prev {
		if fc == model.FailInfraFlaky {
			continue
		}
		if cnt > 0 && cur[fc] < cnt {
			return true
		}
	}
	return false
}

func totalNonInfraFailures(classes map[model.FailureClass]int) int {
	total := 0
	for fc, cnt := range classes {
		if fc == model.FailInfraFlaky {
			continue
		}
		total += cnt
	}
	return total
}

func scrubPII(s string) string {
	return piiPathRe.ReplaceAllString(s, "<home>/")
}

// buildWeeklyBuckets groups chronological events into the last N Monday-UTC weekly buckets
// using true per-branch FirstGreenRate (matching RunMetrics.FirstGreenRate semantics!).
func buildWeeklyBuckets(sorted []model.CommitRunEvent, now time.Time, weeks int) []WeeklyBucket {
	if len(sorted) == 0 || weeks <= 0 {
		return nil
	}
	type acc struct {
		runs, firstGreens, completed, tokens, catches int
	}
	byWeek := make(map[string]*acc)
	failStreak := make(map[string]int)
	lastCheckByBranch := make(map[string]model.CommitRunEvent)
	mondayOf := func(t time.Time) string {
		u := t.UTC()
		wd := int(u.Weekday())
		if wd == 0 {
			wd = 7
		}
		mon := u.AddDate(0, 0, -(wd - 1))
		return mon.Format("2006-01-02")
	}
	cutoff := now.UTC().AddDate(0, 0, -(weeks * 7))
	for _, ev := range sorted {
		if ev.Timestamp.IsZero() {
			continue
		}
		branch := cmp.Or(ev.Branch, "default")
		src := ev.Source
		isCheck := src == "" || src == "check" || src == "ci"
		inWindow := !ev.Timestamp.Before(cutoff)

		var a *acc
		if inWindow {
			wk := mondayOf(ev.Timestamp)
			a = byWeek[wk]
			if a == nil {
				a = &acc{}
				byWeek[wk] = a
			}
		}

		if isCheck {
			prevCheck, hadPrev := lastCheckByBranch[branch]
			lastCheckByBranch[branch] = ev
			dupCleanPass := ev.Passed && hadPrev && prevCheck.Passed &&
				ev.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA &&
				ev.LinesChanged == 0 && prevCheck.LinesChanged == 0
			if !dupCleanPass {
				if ev.Passed {
					if inWindow {
						a.runs++
						a.completed++
						if failStreak[branch] == 0 {
							a.firstGreens++
						}
					}
					failStreak[branch] = 0
				} else {
					if inWindow {
						a.runs++
					}
					failStreak[branch]++
				}
			}
		}
		if !inWindow {
			continue
		}
		if ev.TokensSavedEst > 0 {
			a.tokens += ev.TokensSavedEst
		} else if ev.DigestRawLines > ev.DigestOutLines && ev.DigestOutLines > 0 {
			a.tokens += (ev.DigestRawLines - ev.DigestOutLines) * 12
		}
		if ev.HookBlocked > 0 {
			a.catches += ev.HookBlocked
		} else if src == "check" && !ev.Passed {
			a.catches++
		}
	}
	keys := make([]string, 0, len(byWeek))
	for k := range byWeek {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > weeks {
		keys = keys[len(keys)-weeks:]
	}
	out := make([]WeeklyBucket, 0, len(keys))
	for _, k := range keys {
		a := byWeek[k]
		fgr := 0.0
		if a.completed > 0 {
			fgr = float64(a.firstGreens) / float64(a.completed)
		}
		out = append(out, WeeklyBucket{
			WeekStart:         k,
			Runs:              a.runs,
			CompletedSessions: a.completed,
			FirstGreenRate:    fgr,
			TokensSaved:       a.tokens,
			PreCICatches:      a.catches,
		})
	}
	return out
}

// MergeRunFiles deduplicates and batch-merges multiple CI artifact `runs.jsonl` files into <destCacheDir>/runs.jsonl.
// Scrubs PII before deduplication, skips self-merge, checks scanner errors, and compacts once at the end!
func MergeRunFiles(destCacheDir string, srcPaths []string) (int, error) {
	if err := os.MkdirAll(destCacheDir, 0o755); err != nil {
		return 0, fmt.Errorf("mkdir analytics dir: %w", err)
	}
	destPath := filepath.Join(destCacheDir, RunsFileName)
	destInfo, _ := os.Stat(destPath)

	existing, err := LoadRunEvents(destCacheDir)
	if err != nil {
		return 0, err
	}
	eventKey := func(ev model.CommitRunEvent) string {
		return fmt.Sprintf("%d|%s|%s|%s|%t|%d|%d", ev.Timestamp.UTC().UnixNano(), ev.Branch, ev.CommitSHA, ev.Source, ev.Passed, ev.TokensSavedEst, ev.HookBlocked)
	}
	seen := make(map[string]bool, len(existing))
	for _, ev := range existing {
		ev.Branch = scrubPII(ev.Branch)
		seen[eventKey(ev)] = true
	}

	var toAppend [][]byte
	for _, p := range srcPaths {
		if srcInfo, sErr := os.Stat(p); sErr == nil && destInfo != nil && os.SameFile(srcInfo, destInfo) {
			continue // Never self-merge runs.jsonl into itself!
		}
		f, oErr := os.Open(p)
		if oErr != nil {
			return 0, fmt.Errorf("open %s: %w", p, oErr)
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
			ev.Branch = scrubPII(ev.Branch)
			k := eventKey(ev)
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
			return 0, fmt.Errorf("scan %s: %w", p, scErr)
		}
	}

	if len(toAppend) == 0 {
		return 0, nil
	}
	outF, err := os.OpenFile(destPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, err
	}
	for _, raw := range toAppend {
		if _, wErr := outF.Write(raw); wErr != nil {
			_ = outF.Close()
			return 0, wErr
		}
	}
	if err := outF.Close(); err != nil {
		return 0, err
	}
	if info, sErr := os.Stat(destPath); sErr == nil && info.Size() > 4*1024*1024 {
		compactRunsJSONL(destCacheDir, destPath, 2000)
	}
	return len(toAppend), nil
}
