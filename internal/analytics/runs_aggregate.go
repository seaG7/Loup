package analytics

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

// RuleHealth tracks brutal, ungameable signal-to-noise for a single rule.
type RuleHealth struct {
	RuleID                string    `json:"rule_id"`
	FiredCount            int       `json:"fired_count"`
	FixedInNextCommit     int       `json:"fixed_in_next_commit"`
	OverriddenCount       int       `json:"overridden_count"`
	AdvisoryFired30d      int       `json:"advisory_fired_30d,omitzero"`
	AdvisoryFixed30d      int       `json:"advisory_fixed_30d,omitzero"`
	AdvisoryOverridden30d int       `json:"advisory_overridden_30d,omitzero"`
	AutoDemote            bool      `json:"auto_demote,omitzero"`
	Status                string    `json:"status,omitzero"`
	LastFired             time.Time `json:"last_fired,omitzero"`
	DeadFor90Days         bool      `json:"dead_for_90_days,omitzero"`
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
	WrapRuns                  int                        `json:"wrap_runs,omitzero"`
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
	TokensInjected            int                        `json:"tokens_injected,omitzero"`
	NetTokenDelta             int                        `json:"net_token_delta,omitzero"`
	PreCICatches              int                        `json:"pre_ci_catches,omitzero"`
	MemoryStaleCount          int                        `json:"memory_stale,omitzero"`
	RecentPassSeries          []float64                  `json:"recent_pass_series,omitzero"`
	ASTCloneTrend             []float64                  `json:"ast_clone_trend,omitzero"`
	WeeklyBuckets             []WeeklyBucket             `json:"weekly_buckets,omitzero"`
	RuleHealth                []RuleHealth               `json:"rule_health,omitzero"`
}

// CountPreCICatches computes the canonical, deduplicated Pre-CI Catches counter shared across
// `loup stats`, `loup stats --gain`, `loup stats --health`, and `map.html#metrics` so repeated
// identical local checks at the same SHA/state never double-count catches.
func CountPreCICatches(events []model.CommitRunEvent) int {
	sorted := slices.Clone(events)
	slices.SortFunc(sorted, func(a, b model.CommitRunEvent) int {
		return a.Timestamp.Compare(b.Timestamp)
	})
	catches := 0
	lastCheckByBranch := make(map[string]model.CommitRunEvent)
	for _, ev := range sorted {
		branch := cmp.Or(ev.Branch, "default")
		src := ev.Source
		isCheckEvent := src == "" || src == "check" || src == "ci" || src == "mcp_verify"
		prevCheck, hadPrevCheck := lastCheckByBranch[branch]
		dupSameCheckState := isCheckEvent && hadPrevCheck &&
			ev.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA &&
			ev.Source == prevCheck.Source &&
			ev.LinesChanged == prevCheck.LinesChanged &&
			ev.Passed == prevCheck.Passed &&
			maps.Equal(ev.FindingsByRule, prevCheck.FindingsByRule) &&
			maps.Equal(ev.AdvisoriesByRule, prevCheck.AdvisoriesByRule) &&
			maps.Equal(ev.OverridesByRule, prevCheck.OverridesByRule)
		if ev.HookBlocked > 0 {
			catches += ev.HookBlocked
		} else if !dupSameCheckState && (src == "" || src == "check" || src == "mcp_verify") && !ev.Passed {
			catches++
		}
		if isCheckEvent {
			lastCheckByBranch[branch] = ev
		}
	}
	return catches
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
	lastDigestByTarget := make(map[string]model.CommitRunEvent)
	pendingHookRulesByBranch := make(map[string]map[string]bool)
	creditedLocalFixes := make(map[string]bool)
	creditedAdvFixes := make(map[string]bool)
	cutoff30 := now.Add(-30 * 24 * time.Hour)

	for _, ev := range sorted {
		branch := cmp.Or(ev.Branch, "default")
		src := ev.Source
		isCheckEvent := src == "" || src == "check" || src == "ci" || src == "mcp_verify"
		isDigestEvent := src == "" || src == "digest" || src == "wrap" || src == "test"
		inLast30d := !ev.Timestamp.IsZero() && !ev.Timestamp.Before(cutoff30)

		if src == "wrap" || src == "digest" || src == "test" {
			m.WrapRuns++
		}
		if ev.MemoryStaleCount > 0 {
			m.MemoryStaleCount = ev.MemoryStaleCount
		}

		prevCheck, hadPrevCheck := lastCheckByBranch[branch]
		dupSameCheckState := isCheckEvent && hadPrevCheck &&
			ev.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA &&
			ev.Source == prevCheck.Source &&
			ev.LinesChanged == prevCheck.LinesChanged &&
			ev.Passed == prevCheck.Passed &&
			maps.Equal(ev.FindingsByRule, prevCheck.FindingsByRule) &&
			maps.Equal(ev.AdvisoriesByRule, prevCheck.AdvisoriesByRule) &&
			maps.Equal(ev.OverridesByRule, prevCheck.OverridesByRule)

		// Aggregate honest ROI proof from measured byte savings only (zero synthetic multipliers!).
		// Exclude exit-2 hook block messages and lightweight `cmd`/`check_noop`/`snapshot` telemetry.
		isLightTelemetry := src == "cmd" || src == "check_noop" || src == "snapshot"
		if !isLightTelemetry {
			if ev.TokensSavedEst > 0 {
				m.TotalTokensSaved += ev.TokensSavedEst
			}
			if ev.HookBlocked == 0 {
				m.TokensInjected += ev.TokensInjectedEst
			}
		}

		// Key digest/wrap/test causality per (branch, CmdClass, CmdTarget) so interleaved `git diff`
		// NEVER clobbers an in-flight `go test ./pkg` failure, and require ev.Passed == true for 1-Shot Fix!
		if isDigestEvent {
			digKey := branch + "\x00" + ev.CmdClass + "\x00" + ev.CmdTarget
			if ev.CmdClass == "" && ev.CmdTarget == "" {
				digKey = branch
			}
			if prev, hasPrev := lastDigestByTarget[digKey]; hasPrev && !prev.Passed {
				sameSHA := prev.CommitSHA != "" && prev.CommitSHA == ev.CommitSHA
				localLoop := (src == "wrap" || src == "test" || src == "digest") && ev.Timestamp.After(prev.Timestamp)
				if (!sameSHA || localLoop) && prev.DigestRawLines > 0 && hasNonInfraFailure(prev) {
					m.DigestRuns++
					if ev.Passed {
						m.Digest1ShotFixed++
					}
				}
			}
			lastDigestByTarget[digKey] = ev
		}

		// Track hook-blocked rules so they earn honest FixedInNextCommit when resolved on the next check/ci!
		if src == "hook" && !ev.Passed && len(ev.FindingsByRule) > 0 {
			if pendingHookRulesByBranch[branch] == nil {
				pendingHookRulesByBranch[branch] = make(map[string]bool)
			}
			for ruleID := range ev.FindingsByRule {
				pendingHookRulesByBranch[branch][ruleID] = true
			}
		}

		if isCheckEvent {
			if hadPrevCheck && !dupSameCheckState {
				sameSHA := prevCheck.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA
				localCheckLoop := (src == "check" || src == "mcp_verify") && (prevCheck.Source == "check" || prevCheck.Source == "mcp_verify") && ev.Timestamp.After(prevCheck.Timestamp)
				if !sameSHA || localCheckLoop {
					if !prevCheck.Passed {
						for ruleID := range prevCheck.FindingsByRule {
							if ev.FindingsByRule[ruleID] == 0 && ev.OverridesByRule[ruleID] == 0 {
								if sameSHA {
									key := branch + "\x00" + ev.CommitSHA + "\x00" + ruleID
									if creditedLocalFixes[key] {
										continue
									}
									creditedLocalFixes[key] = true
								}
								ensureRule(ruleID).FixedInNextCommit++
							}
						}
					}
					canCreditAdvisoryFix := (sameSHA && localCheckLoop) || (!sameSHA && src == "ci" && prevCheck.Source == "ci")
					if canCreditAdvisoryFix {
						prevInLast30d := !prevCheck.Timestamp.IsZero() && !prevCheck.Timestamp.Before(cutoff30)
						for ruleID := range prevCheck.AdvisoriesByRule {
							if ev.AdvisoriesByRule[ruleID] == 0 && ev.FindingsByRule[ruleID] == 0 && ev.OverridesByRule[ruleID] == 0 {
								if sameSHA {
									key := branch + "\x00" + ev.CommitSHA + "\x00" + ruleID
									if creditedAdvFixes[key] {
										continue
									}
									creditedAdvFixes[key] = true
								}
								rh := ensureRule(ruleID)
								rh.FixedInNextCommit++
								if prevInLast30d {
									rh.AdvisoryFixed30d++
								}
							}
						}
					}
				}
			}
			if pending := pendingHookRulesByBranch[branch]; len(pending) > 0 {
				for ruleID := range pending {
					if ev.FindingsByRule[ruleID] == 0 && ev.OverridesByRule[ruleID] == 0 {
						key := branch + "\x00" + ev.CommitSHA + "\x00" + ruleID
						if !creditedLocalFixes[key] {
							creditedLocalFixes[key] = true
							ensureRule(ruleID).FixedInNextCommit++
						}
						delete(pending, ruleID)
					}
				}
			}
			lastCheckByBranch[branch] = ev
		}

		if isCheckEvent {
			dupSamePass := ev.Passed && hadPrevCheck && prevCheck.Passed &&
				ev.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA &&
				ev.Source == prevCheck.Source &&
				ev.LinesChanged == prevCheck.LinesChanged &&
				ev.BlastRadiusNodes == prevCheck.BlastRadiusNodes
			if !dupSamePass && !dupSameCheckState {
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

		if !dupSameCheckState {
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
			for ruleID, cnt := range ev.AdvisoriesByRule {
				h := ensureRule(ruleID)
				h.FiredCount += cnt
				if inLast30d && cnt > 0 {
					h.AdvisoryFired30d++
				}
				if ev.Timestamp.After(h.LastFired) {
					h.LastFired = ev.Timestamp
				}
			}
			for ruleID, cnt := range ev.OverridesByRule {
				h := ensureRule(ruleID)
				h.OverriddenCount += cnt
				if inLast30d && cnt > 0 && ev.AdvisoriesByRule[ruleID] > 0 && ev.FindingsByRule[ruleID] == 0 {
					h.AdvisoryOverridden30d++
				}
				if ev.Timestamp.After(h.LastFired) {
					h.LastFired = ev.Timestamp
				}
			}
			for k, cnt := range ev.SuppressionPressure {
				m.SuppressionPressure[k] += cnt
			}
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
	m.NetTokenDelta = m.TotalTokensSaved - m.TokensInjected
	m.WeeklyBuckets = buildWeeklyBuckets(sorted, now, 8)

	cutoff90 := now.Add(-90 * 24 * time.Hour)
	has90dHistory := len(sorted) > 0 && !sorted[0].Timestamp.After(cutoff90)
	for _, h := range healthMap {
		totalFires := max(h.FiredCount, h.OverriddenCount)
		if (totalFires == 0 && has90dHistory) || (totalFires > 0 && !h.LastFired.IsZero() && h.LastFired.Before(cutoff90)) {
			h.DeadFor90Days = true
		}
		if h.AdvisoryFired30d >= 20 {
			lowFixRate := h.AdvisoryFixed30d*10 < h.AdvisoryFired30d
			highOverrideRate := h.AdvisoryOverridden30d*4 > h.AdvisoryFired30d
			if lowFixRate || highOverrideRate {
				h.AutoDemote = true
			}
		}
		switch {
		case h.AutoDemote:
			h.Status = "AUTO_DEMOTE"
		case h.DeadFor90Days:
			h.Status = "Dead >90d"
		case totalFires >= 5 && h.OverriddenCount*2 >= totalFires:
			h.Status = "Noisy"
		default:
			h.Status = "Healthy"
		}
		m.RuleHealth = append(m.RuleHealth, *h)
	}
	m.PreCICatches = CountPreCICatches(sorted)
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
		isCheck := src == "" || src == "check" || src == "ci" || src == "mcp_verify"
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

		dupSameCheck := false
		if isCheck {
			prevCheck, hadPrev := lastCheckByBranch[branch]
			lastCheckByBranch[branch] = ev
			dupSameCheck = hadPrev &&
				ev.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA &&
				ev.Source == prevCheck.Source &&
				ev.LinesChanged == prevCheck.LinesChanged &&
				ev.Passed == prevCheck.Passed &&
				maps.Equal(ev.FindingsByRule, prevCheck.FindingsByRule) &&
				maps.Equal(ev.AdvisoriesByRule, prevCheck.AdvisoriesByRule) &&
				maps.Equal(ev.OverridesByRule, prevCheck.OverridesByRule)
			dupSamePass := ev.Passed && hadPrev && prevCheck.Passed &&
				ev.CommitSHA != "" && prevCheck.CommitSHA == ev.CommitSHA &&
				ev.Source == prevCheck.Source &&
				ev.LinesChanged == prevCheck.LinesChanged &&
				ev.BlastRadiusNodes == prevCheck.BlastRadiusNodes
			if !dupSamePass && !dupSameCheck {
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
		}
		if ev.HookBlocked > 0 {
			a.catches += ev.HookBlocked
		} else if !dupSameCheck && (src == "" || src == "check" || src == "mcp_verify") && !ev.Passed {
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

func isCustomRuleID(id string) bool {
	return strings.HasPrefix(id, "CUSTOM:")
}
