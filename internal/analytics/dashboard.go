package analytics

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

// FullReport bundles all ungameable analytics pillars for CLI, Markdown, and unified Studio (map.html#metrics) rendering.
type FullReport struct {
	RepoName   string                 `json:"repo_name"`
	WindowDays int                    `json:"window_days,omitzero"`
	Survival   *SurvivalReport        `json:"survival"`
	Entropy    *EntropyReport         `json:"entropy"`
	Hotspots   *HotspotReport         `json:"hotspots,omitzero"`
	Knowledge  *KnowledgeReport       `json:"knowledge,omitzero"`
	Runs       *RunMetrics       `json:"runs"`
	Gain       *GainSummary      `json:"gain,omitzero"`
	HookTrace  *HookTraceSummary `json:"hook_trace,omitzero"`
}

// Sparkline renders a compact Unicode sparkline (`▁▂▃▄▅▆▇█`) for terminal KPIs and METRICS.md.
func Sparkline(values []float64) string {
	if len(values) == 0 {
		return "—"
	}
	bars := []rune("▁▂▃▄▅▆▇█")
	lo, hi := values[0], values[0]
	for _, v := range values[1:] {
		lo = min(lo, v)
		hi = max(hi, v)
	}
	var b strings.Builder
	span := hi - lo
	for _, v := range values {
		idx := 0
		if span > 1e-9 {
			idx = int(((v - lo) / span) * float64(len(bars)-1))
			idx = max(0, min(len(bars)-1, idx))
		}
		b.WriteRune(bars[idx])
	}
	return b.String()
}

// FormatCLI renders a brutal, high-signal terminal analytics report.
func (r *FullReport) FormatCLI() string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP BRUTAL ANALYTICS: %s ===\n", r.RepoName)

	if r.Survival != nil {
		if r.Survival.InsufficientHistory {
			fmt.Fprintf(&b, "\n[1. 14-Day Code Survival] insufficient_history (%d commits scanned; need >=50)\n", r.Survival.CommitsScanned)
		} else {
			fmt.Fprintf(&b, "\n[1. 14-Day Code Survival] Overall Rework: %.1f%% (%d commits, skipped %d bulk / %d bot)\n",
				r.Survival.OverallReworkRate*100, r.Survival.CommitsScanned, r.Survival.BulkCommitsSkipped, r.Survival.BotCommitsSkipped)
		}
		for i, m := range r.Survival.Modules {
			if i >= 5 {
				break
			}
			fmt.Fprintf(&b, "  • %-22s rework=%5.1f%%  (%d/%d lines rewritten within 14d)\n",
				m.Domain, m.ReworkRate*100, m.RewrittenIn14d, m.AddedLines)
		}
	}

	if r.Entropy != nil {
		fmt.Fprintf(&b, "\n[2. AST Slop & Structural Entropy] Clone Ratio: %.1f%% (%d/%d funcs >=10 LOC)\n",
			r.Entropy.ASTCloneRatio*100, r.Entropy.ClonedFunctions, r.Entropy.TotalFunctions)
		if len(r.Entropy.TopClonePairs) > 0 {
			b.WriteString("  Top AST Clone Pairs (Day-1 structural diagnostic):\n")
			for _, cp := range r.Entropy.TopClonePairs {
				fmt.Fprintf(&b, "    • %s\n", cp)
			}
		}
		if len(r.Entropy.ToxicFiles) > 0 {
			fmt.Fprintf(&b, "  Context-Toxic (>800 LOC): %s\n", strings.Join(r.Entropy.ToxicFiles[:min(5, len(r.Entropy.ToxicFiles))], ", "))
		}
		if len(r.Entropy.HighFanInModules) > 0 {
			fmt.Fprintf(&b, "  High-Fan-In Modules: %s\n", strings.Join(r.Entropy.HighFanInModules, ", "))
		}
		if len(r.Entropy.HiddenCoChanges) > 0 {
			b.WriteString("  Hidden Co-Change Coupling (non-import pairs):\n")
			for _, cc := range r.Entropy.HiddenCoChanges[:min(5, len(r.Entropy.HiddenCoChanges))] {
				fmt.Fprintf(&b, "    • %s <-> %s (P=%.0f%%, lift=%.1fx, n=%d)\n", cc.FileA, cc.FileB, cc.ConditionalP*100, cc.Lift, cc.SharedCommits)
			}
		}
	}

	hasRunData := r.Runs != nil && (r.Runs.TotalRuns > 0 || r.Runs.WrapRuns > 0 || r.Runs.TotalTokensSaved > 0 || r.Runs.TokensInjected > 0 || r.Runs.PreCICatches > 0 || r.Runs.DigestRuns > 0 || r.Runs.TotalIntegrityBlocks > 0 || r.Runs.LoopBreaks > 0 || r.Runs.AutofixesApplied > 0)
	if hasRunData {
		winTag := ""
		if r.WindowDays > 0 {
			winTag = fmt.Sprintf(" (last %dd)", r.WindowDays)
		}
		fmt.Fprintf(&b, "\n[3. CI Failure-to-Green & Self-Audit%s] Runs=%d | First-Green=%.1f%% | Avg Fail Cycles=%.2f | Infra-Flaky=%.1f%%\n",
			winTag, r.Runs.TotalRuns, r.Runs.FirstGreenRate*100, r.Runs.AvgFailToGreenCycles, r.Runs.InfraFlakyRatio*100)
		netSign := "+"
		if r.Runs.NetTokenDelta < 0 {
			netSign = ""
		}
		fmt.Fprintf(&b, "  Net Token Balance: %s%d tok (saved ~%d | injected ~%d) | Pre-CI Catches: %d | Loop-Breaks: %d | Autofixes: %d\n",
			netSign, r.Runs.NetTokenDelta, r.Runs.TotalTokensSaved, r.Runs.TokensInjected, r.Runs.PreCICatches, r.Runs.LoopBreaks, r.Runs.AutofixesApplied)
		if r.Gain != nil && r.Gain.ROIVerdict != "" {
			fmt.Fprintf(&b, "  ROI Verdict: %s (recalled ~%d tok | wrap inflations=%d)\n",
				r.Gain.ROIVerdict, r.Gain.TokensRecalled, r.Gain.WrapInflations)
		}
		fmt.Fprintf(&b, "  Integrity Blocks: %d | Digest 1-Shot Fix Rate: %.1f%% (%d/%d) | Wrapped/Test Runs: %d\n",
			r.Runs.TotalIntegrityBlocks, r.Runs.Digest1ShotFixRate*100, r.Runs.Digest1ShotFixed, r.Runs.DigestRuns, r.Runs.WrapRuns)
		if r.Runs.MemoryStaleCount > 0 {
			fmt.Fprintf(&b, "  Stale Memory Anchors: %d (run `loup kb check` to inspect/reverify)\n", r.Runs.MemoryStaleCount)
		}
		if r.HookTrace != nil && r.HookTrace.TotalCalls > 0 {
			fmt.Fprintf(&b, "  Hook Activity (%d calls: noop=%d autowrap=%d restores=%d timeouts=%d | overall p50=%dms p95=%dms):\n",
				r.HookTrace.TotalCalls, r.HookTrace.NoOpCalls, r.HookTrace.AutoWraps, r.HookTrace.Restores, r.HookTrace.Timeouts, r.HookTrace.OverallP50, r.HookTrace.OverallP95)
			for _, ph := range r.HookTrace.ByPhase {
				fmt.Fprintf(&b, "    • %-13s calls=%-4d p50=%dms p95=%dms (noop=%d jit=%d wrap=%d blk=%d to=%d)\n",
					ph.Phase, ph.Calls, ph.P50Ms, ph.P95Ms, ph.NoOp, ph.JIT, ph.AutoWrap, ph.Blocked, ph.Timeout)
			}
		} else if r.Gain != nil && r.Gain.HookSamples > 0 {
			fmt.Fprintf(&b, "  Hook Latency: p50=%dms p95=%dms (n=%d)\n", r.Gain.HookP50Ms, r.Gain.HookP95Ms, r.Gain.HookSamples)
		}
		if len(r.Runs.FailureTaxonomy) > 0 {
			var parts []string
			for fc, cnt := range r.Runs.FailureTaxonomy {
				if cnt > 0 {
					parts = append(parts, fmt.Sprintf("%s=%d", fc, cnt))
				}
			}
			slices.Sort(parts)
			if len(parts) > 0 {
				fmt.Fprintf(&b, "  Failure Taxonomy: %s\n", strings.Join(parts, ", "))
			}
		}
		if len(r.Runs.ExternalFindingsByAdapter) > 0 {
			var parts []string
			for ad, cnt := range r.Runs.ExternalFindingsByAdapter {
				if cnt > 0 {
					parts = append(parts, fmt.Sprintf("%s=%d", ad, cnt))
				}
			}
			slices.Sort(parts)
			if len(parts) > 0 {
				fmt.Fprintf(&b, "  External Scanners: %s\n", strings.Join(parts, ", "))
			}
		}
		if len(r.Runs.WeeklyBuckets) >= 2 {
			vals := make([]float64, len(r.Runs.WeeklyBuckets))
			for i, wb := range r.Runs.WeeklyBuckets {
				vals[i] = float64(wb.TokensSaved)
			}
			fmt.Fprintf(&b, "  8-Week Tokens Saved Trend (%d wks): %s\n", len(r.Runs.WeeklyBuckets), Sparkline(vals))
		}
		if len(r.Runs.SuppressionPressure) > 0 {
			var parts []string
			for k, v := range r.Runs.SuppressionPressure {
				parts = append(parts, fmt.Sprintf("%s=%d", k, v))
			}
			slices.Sort(parts)
			fmt.Fprintf(&b, "  Suppression Pressure: %s\n", strings.Join(parts, ", "))
		}
		topRules := activeRuleHealthRows(r.Runs.RuleHealth, 8)
		if len(topRules) > 0 {
			b.WriteString("  Rule Health (top triggered):\n")
			for _, rh := range topRules {
				status := cmp.Or(rh.Status, "ok")
				if status == "Healthy" {
					status = "ok"
				} else if rh.AutoDemote {
					status = "AUTO_DEMOTE"
				} else if rh.DeadFor90Days {
					status = "dead>90d"
				} else {
					denom := max(rh.FiredCount, rh.OverriddenCount)
					if denom >= 5 && rh.OverriddenCount*2 >= denom {
						status = "NOISY"
					}
				}
				fmt.Fprintf(&b, "    • %-32s fired=%-4d fixed=%-4d(%3.0f%%) overridden=%-4d(%3.0f%%) [%s]\n",
					rh.RuleID, rh.FiredCount, rh.FixedInNextCommit, ruleFixPct(rh), rh.OverriddenCount, ruleOvrPct(rh), status)
			}
		}
	} else {
		b.WriteString("\n[3. CI Runs & Self-Audit] No recorded runs yet (run `loup check` / `loup test` / `loup wrap`).\n")
	}

	if r.Hotspots != nil && len(r.Hotspots.TopHotspots) > 0 {
		b.WriteString("\n[4. Maintenance Hotspots (90d Churn x Complexity)]\n")
		for _, h := range r.Hotspots.TopHotspots[:min(5, len(r.Hotspots.TopHotspots))] {
			fmt.Fprintf(&b, "  • %-36s churn90d=%-3d  hotspot=%.1f\n", h.Path, h.Churn90d, h.HotspotScore)
		}
	}
	if r.Knowledge != nil && r.Knowledge.BusFactor > 0 {
		fmt.Fprintf(&b, "\n[5. Knowledge Distribution] Repo Bus Factor: %d | Islands: %d | Bottlenecks: %d\n",
			r.Knowledge.BusFactor, len(r.Knowledge.KnowledgeIslands), len(r.Knowledge.Bottlenecks))
		for _, isl := range r.Knowledge.KnowledgeIslands[:min(3, len(r.Knowledge.KnowledgeIslands))] {
			fmt.Fprintf(&b, "  • Island: %s (owner=%s %.0f%%, hotspot=%.1f)\n", isl.Path, isl.PrimaryAuthor, isl.OwnerShare*100, isl.HotspotScore)
		}
		for _, bn := range r.Knowledge.Bottlenecks[:min(3, len(r.Knowledge.Bottlenecks))] {
			fmt.Fprintf(&b, "  • Bottleneck: %s (%d authors / %d commits in 30d)\n", bn.Path, bn.DistinctAuthors30d, bn.Commits30d)
		}
	}

	return b.String()
}

// GainClassRow tracks per-command-class compression & token savings from `loup wrap` / `loup digest`.
type GainClassRow struct {
	Class       string `json:"class"`
	Runs        int    `json:"runs"`
	RawLines    int    `json:"raw_lines"`
	OutLines    int    `json:"out_lines"`
	TokensSaved int    `json:"tokens_saved"`
}

// defaultJITMultiTurnFactor estimates multi-turn KV input re-read cost for persistent JIT context injections (North Star §3).
const defaultJITMultiTurnFactor = 10

// WindowTrendDelta compares trailing 7d telemetry against the preceding 7d window.
type WindowTrendDelta struct {
	CurrRuns        int `json:"curr_runs"`
	PrevRuns        int `json:"prev_runs"`
	CurrTokensSaved int `json:"curr_tokens_saved"`
	PrevTokensSaved int `json:"prev_tokens_saved"`
	TokensDelta     int `json:"tokens_delta"`
	CurrCatches     int `json:"curr_catches"`
	PrevCatches     int `json:"prev_catches"`
	CatchesDelta    int `json:"catches_delta"`
}

// GainSummary is the transparent 3-Pillar Net-Token Balance Sheet for `loup stats --gain`:
//   1. Compression Efficiency (TokensSaved - TokensRecalled - WrapInflationTokens)
//   2. JIT Context Cost (JITTokensInjected + multi-turn estimate, excluding exit-2 blocks)
//   3. Guardrail Value (PreCICatches, BlockTokensExcluded, LoopBreaks, AutofixesApplied)
type GainSummary struct {
	WindowDays    int    `json:"window_days,omitzero"`
	WindowLabel   string `json:"window_label,omitzero"`
	LowSampleNote string `json:"low_sample_note,omitzero"`
	TotalRuns     int    `json:"total_runs"`

	// Pillar 1: Compression Efficiency
	TokensSaved          int `json:"tokens_saved"`
	TokensRecalled       int `json:"tokens_recalled,omitzero"`
	WrapInflations       int `json:"wrap_inflations,omitzero"`
	WrapInflationTokens  int `json:"wrap_inflation_tokens,omitzero"`
	NetCompressionTokens int `json:"net_compression_tokens"`

	// Pillar 2: JIT Context Cost (excludes exit 2 block messages)
	JITTokensInjected   int `json:"jit_tokens_injected"`
	JITMultiTurnCostEst int `json:"jit_multiturn_cost_est,omitzero"`

	// Combined token balance (NetCompressionTokens - JITTokensInjected)
	TokensInjected int    `json:"tokens_injected"`
	NetTokenDelta  int    `json:"net_token_delta"`
	ROIVerdict     string `json:"roi_verdict,omitzero"`

	// Pillar 3: Guardrail Value (Prevented Defects)
	PreCICatches        int                `json:"pre_ci_catches"`
	BlockTokensExcluded int                `json:"block_tokens_excluded,omitzero"`
	LoopBreaks          int                `json:"loop_breaks"`
	AutofixesApplied    int                `json:"autofixes_applied"`
	HookSamples         int                `json:"hook_samples"`
	HookP50Ms           int                `json:"hook_p50_ms"`
	HookP95Ms           int                `json:"hook_p95_ms"`
	StopP95BudgetMs     int                `json:"stop_p95_budget_ms,omitzero"`
	HookTotalWallMs     int                `json:"hook_total_wall_ms,omitzero"`
	HookByPhase         []HookPhaseStats   `json:"hook_by_phase,omitzero"`
	HookTrace           *HookTraceSummary  `json:"hook_trace,omitzero"`
	TopRules            []RuleHealth       `json:"top_rules,omitzero"`
	ByClass             []GainClassRow     `json:"by_class,omitzero"`
	RecallByClass       map[string]int     `json:"recall_by_class,omitzero"`
	LocalCheckRuns      int                `json:"local_check_runs,omitzero"`
	LocalCheckPassed    int                `json:"local_check_passed,omitzero"`
	CICheckRuns         int                `json:"ci_check_runs,omitzero"`
	CICheckPassed       int                `json:"ci_check_passed,omitzero"`
	CacheSamples        int                `json:"cache_samples,omitzero"`
	CacheHitPct         float64            `json:"cache_hit_pct,omitzero"`
	CacheHitByKind      map[string]float64 `json:"cache_hit_by_kind,omitzero"`
	AvgDurationBySource map[string]int     `json:"avg_dur_ms,omitzero"`
	CtxTruncatedCount   int                `json:"ctx_truncated,omitzero"`
	UnusedCommands60d   []string           `json:"unused_commands_60d,omitzero"`
	Trend7d             *WindowTrendDelta  `json:"trend_7d,omitzero"`
}

// BuildGainSummary computes the honest 3-pillar Net-Token Balance Sheet
// plus pre-CI catches and hook latency percentiles from recorded CommitRunEvents.
func BuildGainSummary(events []model.CommitRunEvent) GainSummary {
	return BuildGainSummaryWithTrace(events, HookTraceSummary{}, 0)
}

// BuildGainSummaryWithTrace enriches GainSummary with microsecond-accurate per-phase hook traces
// (including silent no-op hooks, auto-wraps, and compaction restores) and top triggered rule health.
func BuildGainSummaryWithTrace(events []model.CommitRunEvent, trace HookTraceSummary, days int) GainSummary {
	return BuildGainSummaryWithOptions(events, trace, days, 150)
}

// BuildGainSummaryWithOptions is BuildGainSummaryWithTrace with an explicit Stop hook p95 latency budget
// (platform- and scale-aware via DefaultStopP95BudgetMs).
func BuildGainSummaryWithOptions(events []model.CommitRunEvent, trace HookTraceSummary, days, stopP95BudgetMs int) GainSummary {
	return BuildGainSummaryWithVerdictTrace(events, trace, nil, days, stopP95BudgetMs)
}

// BuildGainSummaryWithVerdictTrace computes the Net-Token Balance Sheet using `trace` for window totals
// and an optional rolling `verdictTrace` (when non-nil) for ROI Verdict hook-health checks so old
// pre-fix timeouts do not permanently poison the verdict.
func BuildGainSummaryWithVerdictTrace(events []model.CommitRunEvent, trace HookTraceSummary, verdictTrace *HookTraceSummary, days, stopP95BudgetMs int) GainSummary {
	return BuildGainSummaryWithAgg(events, trace, verdictTrace, nil, days, stopP95BudgetMs)
}

// BuildGainSummaryWithAgg reuses a pre-computed *RunMetrics when available (avoiding double AggregateRuns in --health).
func BuildGainSummaryWithAgg(events []model.CommitRunEvent, trace HookTraceSummary, verdictTrace *HookTraceSummary, preAgg *RunMetrics, days, stopP95BudgetMs int) GainSummary {
	byCls := make(map[string]*GainClassRow)
	var sum GainSummary
	sum.WindowDays = days
	if stopP95BudgetMs > 0 {
		sum.StopP95BudgetMs = stopP95BudgetMs
	} else {
		sum.StopP95BudgetMs = 150
	}
	var hookLatUs []int
	phaseDursUs := make(map[string][]int)
	recallByClass := make(map[string]int)
	totalCacheHits, totalCacheMisses := 0, 0
	cacheByKind := make(map[string][2]int)
	durSumBySrc := make(map[string]int)
	durCntBySrc := make(map[string]int)

	for _, ev := range events {
		totalCacheHits += ev.CacheHits
		totalCacheMisses += ev.CacheMisses
		for k, st := range ev.CacheStatsByKind {
			cur := cacheByKind[k]
			cur[0] += st.Hits
			cur[1] += st.Misses
			cacheByKind[k] = cur
		}
		if ev.DurationMs > 0 {
			srcKey := cmp.Or(ev.Source, "check")
			durSumBySrc[srcKey] += ev.DurationMs
			durCntBySrc[srcKey]++
		}
		if ev.Source == "ctx" && ev.Truncated {
			sum.CtxTruncatedCount++
		}
		if ev.Source == "check" {
			sum.LocalCheckRuns++
			if ev.Passed {
				sum.LocalCheckPassed++
			}
		} else if ev.Source == "ci" {
			sum.CICheckRuns++
			if ev.Passed {
				sum.CICheckPassed++
			}
		}
		sum.LoopBreaks += ev.LoopBreaks
		sum.AutofixesApplied += ev.AutofixesApplied
		if ev.Source == "hook" {
			durUs := -1
			if ev.HookDurationUs > 0 {
				durUs = ev.HookDurationUs
			} else if ev.HookDurationMs > 0 {
				durUs = ev.HookDurationMs * 1000
			}
			if durUs >= 0 {
				hookLatUs = append(hookLatUs, durUs)
				if ph := strings.TrimPrefix(ev.CmdClass, "hook:"); ph != "" && ph != ev.CmdClass {
					phaseDursUs[ph] = append(phaseDursUs[ph], durUs)
				}
			}
		}

		switch ev.Source {
		case "cmd", "check_noop", "snapshot":
			// Lightweight command invocation/snapshot telemetry must NEVER enter JIT or inflation buckets!
		case "wrap_recall":
			sum.TokensRecalled += ev.TokensInjectedEst
			if ev.TokensInjectedEst > 0 {
				rc := cmp.Or(ev.RecallOf, "unknown")
				recallByClass[rc] += ev.TokensInjectedEst
			}
		case "wrap", "test", "digest":
			cls := cmp.Or(ev.CmdClass, ev.Source)
			a := byCls[cls]
			if a == nil {
				a = &GainClassRow{Class: cls}
				byCls[cls] = a
			}
			a.Runs++
			a.RawLines += ev.DigestRawLines
			a.OutLines += ev.DigestOutLines
			a.TokensSaved += ev.TokensSavedEst
			sum.TokensSaved += ev.TokensSavedEst
			sum.TotalRuns++
			if ev.TokensInjectedEst > 0 && ev.LoopBreaks == 0 {
				sum.WrapInflations++
				sum.WrapInflationTokens += ev.TokensInjectedEst
			}
		case "ctx", "mcp":
			cls := cmp.Or(ev.CmdClass, ev.Source)
			a := byCls[cls]
			if a == nil {
				a = &GainClassRow{Class: cls}
				byCls[cls] = a
			}
			a.Runs++
			a.RawLines += ev.DigestRawLines
			a.OutLines += ev.DigestOutLines
			a.TokensSaved += ev.TokensSavedEst
			sum.TokensSaved += ev.TokensSavedEst
			sum.TotalRuns++
			if ev.TokensInjectedEst > 0 {
				sum.JITTokensInjected += ev.TokensInjectedEst
			}
		default:
			if ev.TokensSavedEst > 0 {
				sum.TokensSaved += ev.TokensSavedEst
			}
			if ev.HookBlocked > 0 {
				// Pillar 3: exit-2 block messages are guardrail catches, NOT JIT overhead!
				sum.BlockTokensExcluded += ev.TokensInjectedEst
			} else if ev.TokensInjectedEst > 0 {
				sum.JITTokensInjected += ev.TokensInjectedEst
			}
		}
	}

	if len(recallByClass) > 0 {
		sum.RecallByClass = recallByClass
	}
	if totalCacheHits+totalCacheMisses > 0 {
		sum.CacheSamples = totalCacheHits + totalCacheMisses
		sum.CacheHitPct = float64(totalCacheHits) * 100 / float64(sum.CacheSamples)
	}
	traceLoopBreaks := 0
	for _, ph := range trace.ByPhase {
		traceLoopBreaks += ph.LoopBreak
	}
	if traceLoopBreaks > sum.LoopBreaks {
		sum.LoopBreaks = traceLoopBreaks
	}
	if len(cacheByKind) > 0 {
		sum.CacheHitByKind = make(map[string]float64, len(cacheByKind))
		for k, hm := range cacheByKind {
			if hm[0]+hm[1] > 0 {
				sum.CacheHitByKind[k] = float64(hm[0]) * 100 / float64(hm[0]+hm[1])
			}
		}
	}
	if len(durCntBySrc) > 0 {
		sum.AvgDurationBySource = make(map[string]int, len(durCntBySrc))
		for k, cnt := range durCntBySrc {
			sum.AvgDurationBySource[k] = durSumBySrc[k] / cnt
		}
	}
	sum.PreCICatches = CountPreCICatches(events)
	sum.UnusedCommands60d = computeUnusedCommands60d(events, time.Now().UTC())
	sum.Trend7d = computeWindowTrend7d(events, time.Now().UTC())
	sum.NetCompressionTokens = sum.TokensSaved - sum.TokensRecalled - sum.WrapInflationTokens
	sum.JITMultiTurnCostEst = sum.JITTokensInjected * defaultJITMultiTurnFactor
	sum.TokensInjected = sum.JITTokensInjected + sum.TokensRecalled + sum.WrapInflationTokens
	sum.NetTokenDelta = sum.NetCompressionTokens - sum.JITTokensInjected
	if sum.StopP95BudgetMs <= 0 {
		sum.StopP95BudgetMs = 150
	}
	populateGainHookStats(&sum, trace, hookLatUs, phaseDursUs)
	sum.ROIVerdict = computeGainROIVerdictWithTrace(sum, verdictTrace)

	if preAgg != nil {
		sum.TopRules = activeRuleHealthRows(preAgg.RuleHealth, 8)
	} else if len(events) > 0 {
		agg := AggregateRuns(events, nil, time.Now().UTC())
		sum.TopRules = activeRuleHealthRows(agg.RuleHealth, 8)
	}

	rows := make([]GainClassRow, 0, len(byCls))
	for _, a := range byCls {
		rows = append(rows, *a)
	}
	slices.SortFunc(rows, func(a, b GainClassRow) int {
		if c := cmp.Compare(b.TokensSaved, a.TokensSaved); c != 0 {
			return c
		}
		return cmp.Compare(a.Class, b.Class)
	})
	sum.ByClass = rows
	return sum
}

func activeRuleHealthRows(all []RuleHealth, limit int) []RuleHealth {
	var out []RuleHealth
	for _, rh := range all {
		if rh.FiredCount > 0 || rh.OverriddenCount > 0 {
			out = append(out, rh)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

// FormatGainCLI renders `loup stats --gain` as a transparent Net-Token Balance Sheet.
func FormatGainCLI(events []model.CommitRunEvent) string {
	return FormatGainSummaryCLI(BuildGainSummary(events))
}

// FormatGainSummaryCLI renders a precomputed GainSummary (with optional --days window & hook trace).
func FormatGainSummaryCLI(s GainSummary) string {
	var b strings.Builder
	winLabel := s.WindowLabel
	if winLabel == "" {
		winLabel = "all time"
		if s.WindowDays > 0 {
			winLabel = fmt.Sprintf("last %dd", s.WindowDays)
		}
	}
	fmt.Fprintf(&b, "=== LOUP TOKEN GAIN SUMMARY [%s] (%d compressed/ctx runs, ~%d tokens saved) ===\n", winLabel, s.TotalRuns, s.TokensSaved)
	if s.LowSampleNote != "" {
		fmt.Fprintf(&b, "  Note:              %s\n", s.LowSampleNote)
	}
	sign := "+"
	if s.NetTokenDelta < 0 {
		sign = ""
	}
	hookLatStr := "p50=n/a p95=n/a"
	if s.HookSamples > 0 {
		hookLatStr = fmt.Sprintf("p50=%dms p95=%dms wall=%s (n=%d)", s.HookP50Ms, s.HookP95Ms, formatWallMs(s.HookTotalWallMs), s.HookSamples)
	}
	fmt.Fprintf(&b, "  Net Token Balance: %s%d tok  (saved ~%d | injected ~%d)\n", sign, s.NetTokenDelta, s.TokensSaved, s.TokensInjected)
	if s.ROIVerdict != "" {
		fmt.Fprintf(&b, "  ROI Verdict:       %s\n", s.ROIVerdict)
	}
	compSign := "+"
	if s.NetCompressionTokens < 0 {
		compSign = ""
	}
	fmt.Fprintf(&b, "  [1. Compression]   %s%d tok  (saved ~%d | recalled ~%d | inflations=%d)\n",
		compSign, s.NetCompressionTokens, s.TokensSaved, s.TokensRecalled, s.WrapInflations)
	fmt.Fprintf(&b, "  [2. JIT Cost]      ~%d tok  (multi-turn est ~%d tok; exit-2 blocks excluded: ~%d tok)\n",
		s.JITTokensInjected, s.JITMultiTurnCostEst, s.BlockTokensExcluded)
	fmt.Fprintf(&b, "  [3. Guardrails]    Pre-CI Catches: %d  (loop breaks=%d | autofixes=%d) | Hook latency: %s\n",
		s.PreCICatches, s.LoopBreaks, s.AutofixesApplied, hookLatStr)
	if s.HookTrace != nil && s.HookTrace.TotalCalls > 0 {
		noopPct := float64(s.HookTrace.NoOpCalls) / float64(s.HookTrace.TotalCalls) * 100
		fmt.Fprintf(&b, "  Hook Activity:     %d calls (%.0f%% silent no-op | autowrap=%d | restores=%d | timeouts=%d)\n",
			s.HookTrace.TotalCalls, noopPct, s.HookTrace.AutoWraps, s.HookTrace.Restores, s.HookTrace.Timeouts)
		for _, ph := range s.HookByPhase {
			fmt.Fprintf(&b, "    %-15s calls=%-4d p50=%dms p95=%dms\n", ph.Phase, ph.Calls, ph.P50Ms, ph.P95Ms)
		}
		if len(s.HookTrace.TimeoutReasons) > 0 {
			fmt.Fprintf(&b, "  Timeout Reasons:   %s\n", formatTopCountMap(s.HookTrace.TimeoutReasons, 4))
		}
		if len(s.HookTrace.SlowReasons) > 0 {
			fmt.Fprintf(&b, "  Slow Hook Reasons: %s\n", formatTopCountMap(s.HookTrace.SlowReasons, 4))
		}
	} else if len(s.HookByPhase) > 0 {
		for _, ph := range s.HookByPhase {
			fmt.Fprintf(&b, "    hook:%-10s samples=%-4d p50=%dms p95=%dms\n", ph.Phase, ph.Calls, ph.P50Ms, ph.P95Ms)
		}
	}
	if len(s.ByClass) == 0 {
		b.WriteString("  (no wrap/test/ctx telemetry recorded yet — run `loup test`, `loup ctx`, or `loup wrap -- <cmd>`)\n")
	} else {
		for _, a := range s.ByClass {
			pct := 0.0
			if a.RawLines > 0 {
				pct = float64(max(0, a.RawLines-a.OutLines)) / float64(a.RawLines) * 100
			}
			fmt.Fprintf(&b, "  %-20s runs=%-4d lines=%d->%d (%.0f%%)  saved~%d tok\n",
				a.Class, a.Runs, a.RawLines, a.OutLines, pct, a.TokensSaved)
		}
	}
	if len(s.RecallByClass) > 0 {
		type rcRow struct {
			cls string
			tok int
		}
		rows := make([]rcRow, 0, len(s.RecallByClass))
		for k, v := range s.RecallByClass {
			rows = append(rows, rcRow{cls: k, tok: v})
		}
		slices.SortFunc(rows, func(a, b rcRow) int {
			if c := cmp.Compare(b.tok, a.tok); c != 0 {
				return c
			}
			return cmp.Compare(a.cls, b.cls)
		})
		parts := make([]string, 0, min(len(rows), 4))
		for _, r := range rows[:min(len(rows), 4)] {
			parts = append(parts, fmt.Sprintf("%s(~%d tok)", r.cls, r.tok))
		}
		fmt.Fprintf(&b, "  Recall Offenders:  %s\n", strings.Join(parts, ", "))
	}
	if s.LocalCheckRuns > 0 && s.CICheckRuns > 0 {
		fmt.Fprintf(&b, "  Check Pass Split:  local %d/%d (%.0f%%) | CI %d/%d (%.0f%%)\n",
			s.LocalCheckPassed, s.LocalCheckRuns, float64(s.LocalCheckPassed)*100/float64(s.LocalCheckRuns),
			s.CICheckPassed, s.CICheckRuns, float64(s.CICheckPassed)*100/float64(s.CICheckRuns))
	} else if s.LocalCheckRuns > 0 {
		fmt.Fprintf(&b, "  Check Pass Rate:   local %d/%d (%.0f%%)\n",
			s.LocalCheckPassed, s.LocalCheckRuns, float64(s.LocalCheckPassed)*100/float64(s.LocalCheckRuns))
	} else if s.CICheckRuns > 0 {
		fmt.Fprintf(&b, "  Check Pass Rate:   CI %d/%d (%.0f%%)\n",
			s.CICheckPassed, s.CICheckRuns, float64(s.CICheckPassed)*100/float64(s.CICheckRuns))
	}
	if s.CacheSamples > 0 || s.CacheHitPct > 0 {
		kindStr := ""
		if len(s.CacheHitByKind) > 0 {
			var parts []string
			for _, k := range []string{"facts", "graph", "docs"} {
				if v, ok := s.CacheHitByKind[k]; ok {
					parts = append(parts, fmt.Sprintf("%s=%.0f%%", k, v))
				}
			}
			if len(parts) > 0 {
				kindStr = " (" + strings.Join(parts, " ") + ")"
			}
		}
		fmt.Fprintf(&b, "  Index Cache Hit:   %.1f%%%s\n", s.CacheHitPct, kindStr)
	}
	if s.Trend7d != nil && s.Trend7d.PrevRuns > 0 {
		fmt.Fprintf(&b, "  7d vs Prev 7d:     saved %+d tok (%d vs %d) | catches %+d (%d vs %d) | runs %d vs %d\n",
			s.Trend7d.TokensDelta, s.Trend7d.CurrTokensSaved, s.Trend7d.PrevTokensSaved,
			s.Trend7d.CatchesDelta, s.Trend7d.CurrCatches, s.Trend7d.PrevCatches,
			s.Trend7d.CurrRuns, s.Trend7d.PrevRuns)
	}
	if len(s.TopRules) > 0 {
		b.WriteString("  Top Triggered Rules:\n")
		for _, rh := range s.TopRules {
			st := cmp.Or(rh.Status, "Healthy")
			fmt.Fprintf(&b, "    %-32s fired=%-4d fixed=%-4d(%3.0f%%) overridden=%-4d(%3.0f%%) [%s]\n",
				rh.RuleID, rh.FiredCount, rh.FixedInNextCommit, ruleFixPct(rh), rh.OverriddenCount, ruleOvrPct(rh), st)
		}
	}
	if len(s.UnusedCommands60d) > 0 {
		fmt.Fprintf(&b, "  60d Kill-Switch:   unused commands (0 runs / 60d): %s\n", strings.Join(s.UnusedCommands60d, ", "))
	}
	return b.String()
}

// FormatGainMarkdown renders the Net-Token Balance Sheet as a Markdown table.
func FormatGainMarkdown(events []model.CommitRunEvent) string {
	return FormatGainSummaryMarkdown(BuildGainSummary(events))
}

// FormatGainSummaryMarkdown renders a precomputed GainSummary as a Markdown table.
func FormatGainSummaryMarkdown(s GainSummary) string {
	var b strings.Builder
	b.WriteString("## Loup Net-Token Balance Sheet\n\n")
	b.WriteString("| Metric | Value |\n| :--- | ---: |\n")
	fmt.Fprintf(&b, "| Compression Saved (`wrap` / `test` / `ctx`) | ~%d |\n", s.TokensSaved)
	fmt.Fprintf(&b, "| Wrap Recalled (`wrap recall`) / Inflations | ~%d / %d |\n", s.TokensRecalled, s.WrapInflations)
	fmt.Fprintf(&b, "| Net Compression Tokens | ~%d |\n", s.NetCompressionTokens)
	fmt.Fprintf(&b, "| JIT Context Cost (multi-turn est) | ~%d (~%d) |\n", s.JITTokensInjected, s.JITMultiTurnCostEst)
	sign := "+"
	if s.NetTokenDelta < 0 {
		sign = ""
	}
	fmt.Fprintf(&b, "| **Net Token Delta** | **%s%d** |\n", sign, s.NetTokenDelta)
	if s.ROIVerdict != "" {
		fmt.Fprintf(&b, "| **ROI Verdict** | %s |\n", s.ROIVerdict)
	}
	fmt.Fprintf(&b, "| Pre-CI Catches (exit-2 block tokens excluded) | %d (~%d tok) |\n", s.PreCICatches, s.BlockTokensExcluded)
	fmt.Fprintf(&b, "| Loop Breaks / Autofixes | %d / %d |\n", s.LoopBreaks, s.AutofixesApplied)
	if s.HookSamples > 0 {
		fmt.Fprintf(&b, "| Hook Latency (p50 / p95 / wall) | %dms / %dms / %s (n=%d) |\n", s.HookP50Ms, s.HookP95Ms, formatWallMs(s.HookTotalWallMs), s.HookSamples)
	} else {
		b.WriteString("| Hook Latency (p50 / p95 / wall) | n/a |\n")
	}
	if len(s.UnusedCommands60d) > 0 {
		fmt.Fprintf(&b, "| 60d Kill-Switch (0 runs / 60d) | `%s` |\n", strings.Join(s.UnusedCommands60d, "`, `"))
	}
	return b.String()
}

func computeGainROIVerdict(s GainSummary) string {
	return computeGainROIVerdictWithTrace(s, nil)
}

func computeGainROIVerdictWithTrace(s GainSummary, verdictTrace *HookTraceSummary) string {
	stopBudgetMs := cmp.Or(s.StopP95BudgetMs, 150)
	var preCalls, preP95Ms, stopCalls, stopTimeouts, stopP95Ms int
	rollingSuffix := ""
	if verdictTrace != nil {
		// Strictly evaluate hook health against the rolling trace (even if 0 recent calls -> 0 recent timeouts!).
		rollingSuffix = " [rolling 14d]"
		preCalls = verdictTrace.PreCalls
		preP95Ms = verdictTrace.PreP95Ms
		stopCalls = verdictTrace.StopCalls
		stopTimeouts = verdictTrace.StopTimeouts
		stopP95Ms = verdictTrace.StopP95Ms
	} else if s.HookTrace != nil && s.HookTrace.TotalCalls > 0 {
		preCalls = s.HookTrace.PreCalls
		preP95Ms = s.HookTrace.PreP95Ms
		stopCalls = s.HookTrace.StopCalls
		stopTimeouts = s.HookTrace.StopTimeouts
		stopP95Ms = s.HookTrace.StopP95Ms
	} else {
		for _, ph := range s.HookByPhase {
			switch ph.Phase {
			case "pre":
				preCalls = ph.Calls
				preP95Ms = ph.P95Ms
			case "stop":
				stopCalls = ph.Calls
				stopTimeouts = ph.Timeout
				stopP95Ms = ph.P95Ms
			}
		}
	}
	var degraded []string
	var warnings []string
	if stopCalls > 0 {
		if stopTimeouts > 0 && stopTimeouts*100 >= stopCalls {
			degraded = append(degraded, fmt.Sprintf("Stop timeout rate %d/%d (>=1%%)", stopTimeouts, stopCalls))
		}
		if stopP95Ms > stopBudgetMs {
			degraded = append(degraded, fmt.Sprintf("Stop p95 %dms > %dms", stopP95Ms, stopBudgetMs))
		}
	}
	if s.WrapInflations > 0 {
		warnings = append(warnings, fmt.Sprintf("%d wrap inflation(s)", s.WrapInflations))
	}
	if preCalls >= 5 && preP95Ms > 25 {
		warnings = append(warnings, fmt.Sprintf("PreToolUse p95 %dms > 25ms", preP95Ms))
	}
	if s.PreCICatches == 0 {
		if s.JITTokensInjected > 0 && s.JITMultiTurnCostEst > s.NetCompressionTokens {
			warnings = append(warnings, "JIT multi-turn token cost exceeds compression savings with 0 catches")
		} else if s.NetTokenDelta < 0 {
			warnings = append(warnings, "net negative tokens with 0 catches")
		}
	} else if s.JITTokensInjected > 0 && s.JITMultiTurnCostEst > s.NetCompressionTokens+s.PreCICatches*1500 {
		warnings = append(warnings, "JIT multi-turn token cost heavily exceeds compression savings + catch value")
	}
	if len(degraded) > 0 {
		all := append(degraded, warnings...)
		return fmt.Sprintf("DEGRADED%s (%s — check hook trace)", rollingSuffix, strings.Join(all, "; "))
	}
	if len(warnings) > 0 {
		if s.WrapInflations > 0 && len(warnings) == 1 {
			return "INFLATION WARNING (wrap expanded short output — check Zero-Inflation Contract)"
		}
		if preCalls >= 5 && preP95Ms > 25 && len(warnings) == 1 {
			return "LATENCY WARNING (PreToolUse p95 > 25ms — check hook trace)"
		}
		return fmt.Sprintf("OVERHEAD WARNING%s (%s)", rollingSuffix, strings.Join(warnings, "; "))
	}
	if s.NetTokenDelta > 0 {
		return "NET POSITIVE"
	}
	if s.PreCICatches > 0 {
		return "NET POSITIVE (guardrail catches active)"
	}
	return "NEUTRAL (no compressed runs or catches recorded yet)"
}

func populateGainHookStats(sum *GainSummary, trace HookTraceSummary, hookLatUs []int, phaseDursUs map[string][]int) {
	if trace.TotalCalls > 0 {
		tCopy := trace
		sum.HookTrace = &tCopy
		sum.HookSamples = trace.TotalCalls
		sum.HookP50Ms = trace.OverallP50
		sum.HookP95Ms = trace.OverallP95
		sum.HookTotalWallMs = int((trace.TotalWallUs + 500) / 1000)
		sum.HookByPhase = trace.ByPhase
		return
	}
	if len(hookLatUs) == 0 {
		return
	}
	var totalUs int64
	for _, d := range hookLatUs {
		totalUs += int64(d)
	}
	sum.HookTotalWallMs = int((totalUs + 500) / 1000)
	slices.Sort(hookLatUs)
	sum.HookSamples = len(hookLatUs)
	sum.HookP50Ms = ceilUsToMs(hookLatUs[(len(hookLatUs)-1)*50/100])
	sum.HookP95Ms = ceilUsToMs(hookLatUs[(len(hookLatUs)-1)*95/100])
	for ph, durs := range phaseDursUs {
		slices.Sort(durs)
		p50Us := durs[(len(durs)-1)*50/100]
		p95Us := durs[(len(durs)-1)*95/100]
		sum.HookByPhase = append(sum.HookByPhase, HookPhaseStats{
			Phase: ph,
			Calls: len(durs),
			P50Ms: ceilUsToMs(p50Us),
			P95Ms: ceilUsToMs(p95Us),
			P50Us: p50Us,
			P95Us: p95Us,
		})
	}
	slices.SortFunc(sum.HookByPhase, func(a, b HookPhaseStats) int { return cmp.Compare(a.Phase, b.Phase) })
}

// ComputeUnusedCommands60d implements the North Star §7 60-day Kill Switch across `source: "cmd"`
// and canonical command telemetry: only fires once event history spans >= 60 days, returning any
// tracked secondary command with 0 invocations in the last 60 days (excluding zero-write `doctor`).
func ComputeUnusedCommands60d(events []model.CommitRunEvent, now time.Time) []string {
	return computeUnusedCommands60d(events, now)
}

func computeUnusedCommands60d(events []model.CommitRunEvent, now time.Time) []string {
	if len(events) == 0 {
		return nil
	}
	var oldest time.Time
	cutoff60 := now.Add(-60 * 24 * time.Hour)
	used := make(map[string]bool)
	for _, ev := range events {
		if ev.Timestamp.IsZero() {
			continue
		}
		if oldest.IsZero() || ev.Timestamp.Before(oldest) {
			oldest = ev.Timestamp
		}
		if ev.Timestamp.Before(cutoff60) {
			continue
		}
		switch ev.Source {
		case "cmd":
			if c := strings.ToLower(strings.TrimSpace(ev.CmdClass)); c != "" {
				used[c] = true
			}
		case "check", "check_noop", "ci":
			used["check"] = true
		case "ctx":
			used["ctx"] = true
		case "wrap", "digest":
			used["wrap"] = true
		case "test":
			used["test"] = true
		}
	}
	if oldest.IsZero() || now.Sub(oldest) < 60*24*time.Hour {
		return nil
	}
	tracked := []string{"check", "ctx", "test", "wrap", "map", "review", "kb"}
	var unused []string
	for _, cmd := range tracked {
		if !used[cmd] {
			unused = append(unused, cmd)
		}
	}
	return unused
}

func formatWallMs(ms int) string {
	if ms >= 1000 {
		return fmt.Sprintf("%.2fs", float64(ms)/1000.0)
	}
	return fmt.Sprintf("%dms", ms)
}

// RenderMarkdown produces docs/loup/METRICS.md (reliable Markdown tables + Unicode sparklines).
func (r *FullReport) RenderMarkdown() string {
	var b strings.Builder
	b.WriteString("<!-- Code generated by loup stats. DO NOT EDIT. -->\n")
	fmt.Fprintf(&b, "# Engineering & AI Efficiency Metrics (%s)\n\n", r.RepoName)

	cloneSpark := "—"
	if r.Runs != nil && len(r.Runs.ASTCloneTrend) >= 2 {
		cloneSpark = "`" + Sparkline(r.Runs.ASTCloneTrend) + "`"
	}

	b.WriteString("| Metric | Value | Trend / Sparkline | Notes |\n| :--- | :---: | :---: | :--- |\n")
	if r.Survival != nil && !r.Survival.InsufficientHistory {
		fmt.Fprintf(&b, "| 14-Day Rework Rate | **%.1f%%** | — | %d commits scanned (bulk/bot filtered) |\n",
			r.Survival.OverallReworkRate*100, r.Survival.CommitsScanned)
	}
	if r.Entropy != nil {
		fmt.Fprintf(&b, "| AST Clone Ratio (Type-2/3) | **%.1f%%** | %s | %d/%d functions >=10 LOC |\n",
			r.Entropy.ASTCloneRatio*100, cloneSpark, r.Entropy.ClonedFunctions, r.Entropy.TotalFunctions)
		fmt.Fprintf(&b, "| Hidden Co-Change Pairs | **%d** | — | Non-import CodeScene pairs (lift > 2.0) |\n",
			len(r.Entropy.HiddenCoChanges))
	}
	if r.Runs != nil {
		runSpark := "—"
		if len(r.Runs.WeeklyBuckets) >= 2 {
			var wkFGR []float64
			for _, wb := range r.Runs.WeeklyBuckets {
				if wb.CompletedSessions > 0 || wb.Runs > 0 {
					wkFGR = append(wkFGR, wb.FirstGreenRate*100)
				}
			}
			if len(wkFGR) >= 2 {
				runSpark = "`" + Sparkline(wkFGR) + "`"
			}
		} else if len(r.Runs.RecentPassSeries) >= 2 {
			runSpark = "`" + Sparkline(r.Runs.RecentPassSeries) + "`"
		}
		if r.Runs.TotalRuns > 0 {
			fmt.Fprintf(&b, "| CI First-Green Rate | **%.1f%%** | %s | %d recorded runs (avg %.2f fail cycles) |\n",
				r.Runs.FirstGreenRate*100, runSpark, r.Runs.TotalRuns, r.Runs.AvgFailToGreenCycles)
		}
		if r.Runs.DigestRuns > 0 {
			fmt.Fprintf(&b, "| Digest 1-Shot Fix Rate | **%.1f%%** | — | %d/%d post-digest commits fixed |\n",
				r.Runs.Digest1ShotFixRate*100, r.Runs.Digest1ShotFixed, r.Runs.DigestRuns)
		}
		if r.Runs.TotalTokensSaved > 0 {
			fmt.Fprintf(&b, "| Estimated Tokens Saved | **~%d** | — | Compressed via `loup wrap` / `loup test` / `loup ctx` |\n",
				r.Runs.TotalTokensSaved)
		}
		if r.Runs.PreCICatches > 0 {
			fmt.Fprintf(&b, "| Pre-CI Blocker Catches | **%d** | — | Blocked locally by `loup hook` / `loup check` before push |\n",
				r.Runs.PreCICatches)
		}
		if r.Runs.LoopBreaks > 0 {
			fmt.Fprintf(&b, "| Hook Retry Loop-Breaks | **%d** | — | 3-strike retry escalations caught by hook loop-breaker |\n",
				r.Runs.LoopBreaks)
		}
	}

	if r.Survival != nil && len(r.Survival.Modules) > 0 {
		b.WriteString("\n## 14-Day Rework by Domain\n\n| Domain | Rework % | Rewritten / Added Lines |\n| :--- | :---: | :---: |\n")
		for _, m := range r.Survival.Modules[:min(8, len(r.Survival.Modules))] {
			fmt.Fprintf(&b, "| `%s` | **%.1f%%** | %d / %d |\n", m.Domain, m.ReworkRate*100, m.RewrittenIn14d, m.AddedLines)
		}
	}
	if r.Entropy != nil && len(r.Entropy.HiddenCoChanges) > 0 {
		b.WriteString("\n## Hidden Co-Change Hotspots (Non-Import Pairs)\n\n| File A | File B | P(B|A) | Lift | Shared Commits |\n| :--- | :--- | :---: | :---: | :---: |\n")
		for _, cc := range r.Entropy.HiddenCoChanges[:min(8, len(r.Entropy.HiddenCoChanges))] {
			fmt.Fprintf(&b, "| `%s` | `%s` | %.0f%% | %.1fx | %d |\n", cc.FileA, cc.FileB, cc.ConditionalP*100, cc.Lift, cc.SharedCommits)
		}
	}
	if r.Hotspots != nil && len(r.Hotspots.TopHotspots) > 0 {
		b.WriteString("\n## Maintenance Hotspots (90d Churn x Complexity)\n\n| File | 90d Churn | Hotspot Score |\n| :--- | :---: | :---: |\n")
		for _, h := range r.Hotspots.TopHotspots[:min(8, len(r.Hotspots.TopHotspots))] {
			fmt.Fprintf(&b, "| `%s` | %d | %.1f |\n", h.Path, h.Churn90d, h.HotspotScore)
		}
	}
	if r.Knowledge != nil && r.Knowledge.BusFactor > 0 {
		fmt.Fprintf(&b, "\n## Knowledge Distribution\n\n- **Repo Bus Factor:** %d\n- **Knowledge Islands (>=85%% single owner on hotspot):** %d\n- **Coordination Bottlenecks (>=4 authors / 30d):** %d\n",
			r.Knowledge.BusFactor, len(r.Knowledge.KnowledgeIslands), len(r.Knowledge.Bottlenecks))
	}

	return b.String()
}
