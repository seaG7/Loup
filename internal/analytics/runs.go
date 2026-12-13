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

// RunMetrics aggregates Metrics #2 (Failure-to-Green), #4 (Integrity & Suppression Pressure),
// and #5 (Brutal Loup Self-Audit: Digest 1-Shot Fix Rate & Rule Health) from runs.jsonl.
type RunMetrics struct {
	TotalRuns            int                        `json:"total_runs"`
	FirstGreenRate       float64                    `json:"first_green_rate"`
	AvgFailToGreenCycles float64                    `json:"avg_fail_to_green_cycles"`
	FailureTaxonomy      map[model.FailureClass]int `json:"failure_taxonomy"`
	InfraFlakyRatio      float64                    `json:"infra_flaky_ratio"`
	TotalIntegrityBlocks int                        `json:"total_integrity_blocks"`
	SuppressionPressure  map[string]int             `json:"suppression_pressure"`
	DigestRuns           int                        `json:"digest_runs"`
	Digest1ShotFixed     int                        `json:"digest_1shot_fixed"`
	Digest1ShotFixRate   float64                    `json:"digest_1shot_fix_rate"`
	RecentPassSeries     []float64                  `json:"recent_pass_series,omitzero"`
	RuleHealth           []RuleHealth               `json:"rule_health,omitzero"`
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
	f, err := os.OpenFile(filepath.Join(cacheDir, RunsFileName), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	return err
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
		TotalRuns:           len(events),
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

	lastByBranch := make(map[string]model.CommitRunEvent)

	for _, ev := range sorted {
		branch := cmp.Or(ev.Branch, "default")

		// Check if this commit C+1 fixed the previous commit C's failures & digest!
		// Exclude same-SHA re-runs and pure infra_flaky failures so Digest1ShotFixRate cannot be gamed by flakiness.
		if prev, hasPrev := lastByBranch[branch]; hasPrev && !prev.Passed {
			sameSHA := prev.CommitSHA != "" && prev.CommitSHA == ev.CommitSHA
			if !sameSHA {
				if prev.DigestRawLines > 0 && hasNonInfraFailure(prev) {
					m.DigestRuns++
					if ev.Passed || failureClassesReduced(prev.FailureClasses, ev.FailureClasses) {
						m.Digest1ShotFixed++
					}
				}
				for ruleID := range prev.FindingsByRule {
					if ev.FindingsByRule[ruleID] == 0 && ev.OverridesByRule[ruleID] == 0 {
						ensureRule(ruleID).FixedInNextCommit++
					}
				}
			}
		}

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

		lastByBranch[branch] = ev
	}

	if len(completedCycles) > 0 {
		m.FirstGreenRate = float64(firstGreenCount) / float64(len(completedCycles))
		sum := 0
		for _, c := range completedCycles {
			sum += c
		}
		m.AvgFailToGreenCycles = float64(sum) / float64(len(completedCycles))
	}
	if totalFailures > 0 {
		m.InfraFlakyRatio = float64(m.FailureTaxonomy[model.FailInfraFlaky]) / float64(totalFailures)
	}
	if m.DigestRuns > 0 {
		m.Digest1ShotFixRate = float64(m.Digest1ShotFixed) / float64(m.DigestRuns)
	}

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

func scrubPII(s string) string {
	return piiPathRe.ReplaceAllString(s, "<home>/")
}
