package analytics

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

func ruleFixPct(rh RuleHealth) float64 {
	denom := max(rh.FiredCount, 1)
	p := float64(rh.FixedInNextCommit) * 100 / float64(denom)
	if p > 100 {
		return 100
	}
	return p
}

func ruleOvrPct(rh RuleHealth) float64 {
	denom := max(rh.FiredCount, rh.OverriddenCount, 1)
	p := float64(rh.OverriddenCount) * 100 / float64(denom)
	if p > 100 {
		return 100
	}
	return p
}

func ruleAdvFixPct(rh RuleHealth) float64 {
	denom := max(rh.AdvisoryFired30d, 1)
	p := float64(rh.AdvisoryFixed30d) * 100 / float64(denom)
	if p > 100 {
		return 100
	}
	return p
}

func ruleAdvOvrPct(rh RuleHealth) float64 {
	denom := max(rh.AdvisoryFired30d, rh.AdvisoryOverridden30d, 1)
	p := float64(rh.AdvisoryOverridden30d) * 100 / float64(denom)
	if p > 100 {
		return 100
	}
	return p
}

func formatTopCountMap(m map[string]int, limit int) string {
	type kv struct {
		k string
		v int
	}
	rows := make([]kv, 0, len(m))
	for k, v := range m {
		if v > 0 {
			rows = append(rows, kv{k: k, v: v})
		}
	}
	slices.SortFunc(rows, func(a, b kv) int {
		if c := cmp.Compare(b.v, a.v); c != 0 {
			return c
		}
		return cmp.Compare(a.k, b.k)
	})
	n := min(len(rows), max(1, limit))
	parts := make([]string, 0, n)
	for _, r := range rows[:n] {
		parts = append(parts, fmt.Sprintf("%s=%d", r.k, r.v))
	}
	return strings.Join(parts, ", ")
}

func computeWindowTrend7d(events []model.CommitRunEvent, now time.Time) *WindowTrendDelta {
	if len(events) == 0 {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cut7 := now.Add(-7 * 24 * time.Hour)
	cut14 := now.Add(-14 * 24 * time.Hour)
	var td WindowTrendDelta
	var currEvents, prevEvents []model.CommitRunEvent
	for _, ev := range events {
		if ev.Timestamp.IsZero() || ev.Timestamp.Before(cut14) {
			continue
		}
		isCurr := !ev.Timestamp.Before(cut7)
		if isCurr {
			td.CurrRuns++
			td.CurrTokensSaved += ev.TokensSavedEst
			currEvents = append(currEvents, ev)
		} else {
			td.PrevRuns++
			td.PrevTokensSaved += ev.TokensSavedEst
			prevEvents = append(prevEvents, ev)
		}
	}
	td.CurrCatches = CountPreCICatches(currEvents)
	td.PrevCatches = CountPreCICatches(prevEvents)
	if td.CurrRuns == 0 && td.PrevRuns == 0 {
		return nil
	}
	td.TokensDelta = td.CurrTokensSaved - td.PrevTokensSaved
	td.CatchesDelta = td.CurrCatches - td.PrevCatches
	return &td
}

// CommandLatencyStats summarizes p50/p95 CLI duration for a command source (`check`, `ctx`, `wrap`, `test`).
type CommandLatencyStats struct {
	Source string `json:"source"`
	Runs   int    `json:"runs"`
	P50Ms  int    `json:"p50_ms"`
	P95Ms  int    `json:"p95_ms"`
}

// PhaseLatencyStats summarizes p50/p95 internal pipeline phase timings (`ev.PhaseMs`).
type PhaseLatencyStats struct {
	Phase string `json:"phase"`
	Runs  int    `json:"runs"`
	P50Ms int    `json:"p50_ms"`
	P95Ms int    `json:"p95_ms"`
}

const SpawnProbeFileName = "spawn-probe.json"

// SpawnProbe stores the last measured OS process-spawn latency written during `loup init` / `loup init --upgrade`
// so `loup stats --health` surfaces Defender overhead read-only without executing subprocesses.
type SpawnProbe struct {
	OS        string    `json:"os"`
	Binary    string    `json:"binary,omitzero"`
	SpawnMs   int       `json:"spawn_ms"`
	CheckedAt time.Time `json:"checked_at"`
}

// LoadSpawnProbe reads `<sharedDir>/spawn-probe.json` read-only (returns nil if missing/invalid).
func LoadSpawnProbe(sharedDir string) *SpawnProbe {
	if sharedDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(sharedDir, SpawnProbeFileName))
	if err != nil || len(raw) == 0 {
		return nil
	}
	var sp SpawnProbe
	if json.Unmarshal(raw, &sp) != nil || sp.SpawnMs <= 0 {
		return nil
	}
	return &sp
}

// SaveSpawnProbe atomically writes `<sharedDir>/spawn-probe.json`.
func SaveSpawnProbe(sharedDir string, sp SpawnProbe) error {
	if sharedDir == "" || sp.SpawnMs <= 0 {
		return nil
	}
	_ = os.MkdirAll(sharedDir, 0o700)
	raw, err := json.Marshal(sp)
	if err != nil {
		return err
	}
	return model.AtomicWriteFile(filepath.Join(sharedDir, SpawnProbeFileName), raw, 0o600)
}

// HealthReport is the compact self-diagnostics payload rendered by `loup stats --health`.
type HealthReport struct {
	Status             string                `json:"status"` // HEALTHY | WARNING | DEGRADED
	WindowLabel        string                `json:"window"`
	LowSampleNote      string                `json:"low_sample_note,omitzero"`
	ROIVerdict         string                `json:"roi_verdict"`
	NetTokenDelta      int                   `json:"net_token_delta"`
	PreP95Ms           int                   `json:"pre_p95_ms,omitzero"`
	PreBudgetMs        int                   `json:"pre_budget_ms"`
	StopP95Ms          int                   `json:"stop_p95_ms,omitzero"`
	StopBudgetMs       int                   `json:"stop_budget_ms"`
	StopTimeouts       int                   `json:"stop_timeouts,omitzero"`
	StopCalls          int                   `json:"stop_calls,omitzero"`
	OSSpawnMs          int                   `json:"os_spawn_ms,omitzero"`
	TimeoutReasons     map[string]int        `json:"timeout_reasons,omitzero"`
	SlowReasons        map[string]int        `json:"slow_reasons,omitzero"`
	CacheSamples       int                   `json:"cache_samples,omitzero"`
	CacheHitPct        float64               `json:"cache_hit_pct,omitzero"`
	CacheHitByKind     map[string]float64    `json:"cache_hit_by_kind,omitzero"`
	CommandLatencies   []CommandLatencyStats `json:"command_latencies,omitzero"`
	PhaseLatencies     []PhaseLatencyStats   `json:"phase_latencies,omitzero"`
	AgentCounts        map[string]int        `json:"agent_counts,omitzero"`
	AgentNotes         []string              `json:"agent_notes,omitzero"`
	CtxTruncatedCount  int                   `json:"ctx_truncated,omitzero"`
	LocalCheckRuns     int                   `json:"local_check_runs,omitzero"`
	LocalCheckPassed   int                   `json:"local_check_passed,omitzero"`
	CICheckRuns        int                   `json:"ci_check_runs,omitzero"`
	CICheckPassed      int                   `json:"ci_check_passed,omitzero"`
	AutoDemoteRules    []RuleHealth          `json:"auto_demote_rules,omitzero"`
	NoisyRules         []RuleHealth          `json:"noisy_rules,omitzero"`
	DeadRules90d       []string              `json:"dead_rules_90d,omitzero"`
	ActiveDemotedRules []string              `json:"active_demoted_rules,omitzero"`
	MemoryStaleCount   int                   `json:"memory_stale,omitzero"`
	Trend7d            *WindowTrendDelta     `json:"trend_7d,omitzero"`
	Issues             []string              `json:"issues,omitzero"`
}

// LoadDemotedAdvisoryRules reads currently persisted locally demoted advisory rule IDs.
func LoadDemotedAdvisoryRules(cacheDir string) []string {
	if cacheDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, model.DemotedAdvisoriesFileName))
	if err != nil || len(raw) == 0 {
		return nil
	}
	var d model.DemotedAdvisories
	if json.Unmarshal(raw, &d) != nil {
		return nil
	}
	return d.Rules
}

// BuildHealthReport aggregates operational harness health (hooks, cache, command latency, rules, memory).
// Uniformly enforces North Star §7 PreToolUse p95 <= 25ms target!
func BuildHealthReport(
	events []model.CommitRunEvent,
	trace HookTraceSummary,
	verdictTrace *HookTraceSummary,
	runM *RunMetrics,
	gain GainSummary,
	activeDemoted []string,
	windowLabel string,
) HealthReport {
	const preBudgetMs = 25 // North Star §7 uniform in-process PreToolUse p95 target
	stopBudgetMs := cmp.Or(gain.StopP95BudgetMs, 150)
	evalTrace := trace
	if verdictTrace != nil {
		evalTrace = *verdictTrace
	}
	rep := HealthReport{
		Status:             "HEALTHY",
		WindowLabel:        cmp.Or(windowLabel, "all time"),
		ROIVerdict:         gain.ROIVerdict,
		NetTokenDelta:      gain.NetTokenDelta,
		PreP95Ms:           evalTrace.PreP95Ms,
		PreBudgetMs:        preBudgetMs,
		StopP95Ms:          evalTrace.StopP95Ms,
		StopBudgetMs:       stopBudgetMs,
		StopTimeouts:       evalTrace.StopTimeouts,
		StopCalls:          evalTrace.StopCalls,
		TimeoutReasons:     evalTrace.TimeoutReasons,
		SlowReasons:        evalTrace.SlowReasons,
		CacheSamples:       gain.CacheSamples,
		CacheHitPct:        gain.CacheHitPct,
		CacheHitByKind:     gain.CacheHitByKind,
		CtxTruncatedCount:  gain.CtxTruncatedCount,
		LocalCheckRuns:     gain.LocalCheckRuns,
		LocalCheckPassed:   gain.LocalCheckPassed,
		CICheckRuns:        gain.CICheckRuns,
		CICheckPassed:      gain.CICheckPassed,
		ActiveDemotedRules: activeDemoted,
		Trend7d:            gain.Trend7d,
	}
	if runM != nil {
		rep.MemoryStaleCount = runM.MemoryStaleCount
		for _, rh := range runM.RuleHealth {
			switch {
			case rh.AutoDemote:
				rep.AutoDemoteRules = append(rep.AutoDemoteRules, rh)
			case rh.Status == "Noisy":
				rep.NoisyRules = append(rep.NoisyRules, rh)
			case rh.DeadFor90Days:
				rep.DeadRules90d = append(rep.DeadRules90d, rh.RuleID)
			}
		}
	}

	// Command latency percentiles by Source + internal PhaseMs + Agent breakdown
	dursBySrc := make(map[string][]int)
	dursByPhase := make(map[string][]int)
	agentCounts := make(map[string]int)
	for _, ev := range events {
		if ev.DurationMs > 0 {
			src := cmp.Or(ev.Source, "check")
			dursBySrc[src] = append(dursBySrc[src], ev.DurationMs)
		}
		for ph, ms := range ev.PhaseMs {
			if ph != "" && ms > 0 {
				dursByPhase[ph] = append(dursByPhase[ph], ms)
			}
		}
		if ev.Source != "hook" {
			if ag := strings.TrimSpace(ev.Agent); ag != "" {
				agentCounts[ag]++
			}
		}
	}
	for ag, cnt := range evalTrace.ByAgent {
		if ag != "" && cnt > 0 {
			agentCounts[ag] += cnt
		}
	}
	if len(agentCounts) > 0 {
		rep.AgentCounts = agentCounts
		totalAg := 0
		for _, c := range agentCounts {
			totalAg += c
		}
		if agCnt := agentCounts["antigravity"]; agCnt > 0 && totalAg > 0 && agCnt*10 >= totalAg*9 {
			rep.AgentNotes = append(rep.AgentNotes, "antigravity ignores PreToolUse additionalContext (JIT invariants are delivered via SessionStart / `loup ctx`)")
		}
	}
	for src, durs := range dursBySrc {
		slices.Sort(durs)
		rep.CommandLatencies = append(rep.CommandLatencies, CommandLatencyStats{
			Source: src,
			Runs:   len(durs),
			P50Ms:  durs[(len(durs)-1)*50/100],
			P95Ms:  durs[(len(durs)-1)*95/100],
		})
	}
	slices.SortFunc(rep.CommandLatencies, func(a, b CommandLatencyStats) int {
		return cmp.Compare(a.Source, b.Source)
	})
	for ph, durs := range dursByPhase {
		slices.Sort(durs)
		rep.PhaseLatencies = append(rep.PhaseLatencies, PhaseLatencyStats{
			Phase: ph,
			Runs:  len(durs),
			P50Ms: durs[(len(durs)-1)*50/100],
			P95Ms: durs[(len(durs)-1)*95/100],
		})
	}
	slices.SortFunc(rep.PhaseLatencies, func(a, b PhaseLatencyStats) int {
		if c := cmp.Compare(b.P95Ms, a.P95Ms); c != 0 {
			return c
		}
		return cmp.Compare(a.Phase, b.Phase)
	})

	degraded := false
	warning := false
	if evalTrace.StopCalls > 0 {
		if evalTrace.StopTimeouts > 0 && evalTrace.StopTimeouts*100 >= evalTrace.StopCalls {
			degraded = true
			rep.Issues = append(rep.Issues, fmt.Sprintf("Stop hook timeout rate %d/%d (>=1%%)", evalTrace.StopTimeouts, evalTrace.StopCalls))
		}
		if evalTrace.StopP95Ms > stopBudgetMs {
			degraded = true
			rep.Issues = append(rep.Issues, fmt.Sprintf("Stop hook p95 %dms exceeds %dms budget", evalTrace.StopP95Ms, stopBudgetMs))
		}
	}
	if evalTrace.PreCalls >= 5 && evalTrace.PreP95Ms > preBudgetMs {
		warning = true
		rep.Issues = append(rep.Issues, fmt.Sprintf("PreToolUse p95 %dms exceeds %dms North Star budget", evalTrace.PreP95Ms, preBudgetMs))
	}
	if gain.WrapInflations > 0 {
		warning = true
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d wrap inflation(s) violated Zero-Inflation Contract", gain.WrapInflations))
	}
	if len(rep.AutoDemoteRules) > 0 {
		warning = true
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d noisy advisory rule(s) qualify for AUTO_DEMOTE (run `loup stats --adapt`)", len(rep.AutoDemoteRules)))
	}
	if rep.MemoryStaleCount > 0 {
		warning = true
		rep.Issues = append(rep.Issues, fmt.Sprintf("%d stale memory anchor(s) (run `loup kb reverify --stale`)", rep.MemoryStaleCount))
	}
	if degraded || strings.HasPrefix(gain.ROIVerdict, "DEGRADED") {
		rep.Status = "DEGRADED"
	} else if warning || strings.Contains(gain.ROIVerdict, "WARNING") {
		rep.Status = "WARNING"
	}
	return rep
}

// FormatCLI renders a concise operational health dashboard for `loup stats --health`.
func (r HealthReport) FormatCLI() string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP HARNESS HEALTH [%s] (%s) ===\n", r.Status, r.WindowLabel)
	if r.LowSampleNote != "" {
		fmt.Fprintf(&b, "  Note:              %s\n", r.LowSampleNote)
	}
	fmt.Fprintf(&b, "  ROI Verdict:       %s (net %+d tok)\n", cmp.Or(r.ROIVerdict, "NEUTRAL"), r.NetTokenDelta)
	fmt.Fprintf(&b, "  Hook Budgets:      Pre p95=%dms (budget <=%dms) | Stop p95=%dms (budget <=%dms, timeouts=%d/%d)\n",
		r.PreP95Ms, r.PreBudgetMs, r.StopP95Ms, r.StopBudgetMs, r.StopTimeouts, r.StopCalls)
	if r.OSSpawnMs > 0 {
		suffix := ""
		if r.OSSpawnMs > 100 {
			suffix = " (>100ms — add Windows Defender exclusion for loup.exe dir)"
		}
		fmt.Fprintf(&b, "  OS Spawn Latency:  %dms%s\n", r.OSSpawnMs, suffix)
	}
	if len(r.TimeoutReasons) > 0 {
		fmt.Fprintf(&b, "  Timeout Reasons:   %s\n", formatTopCountMap(r.TimeoutReasons, 5))
	}
	if len(r.SlowReasons) > 0 {
		fmt.Fprintf(&b, "  Slow Hook Reasons: %s\n", formatTopCountMap(r.SlowReasons, 5))
	}
	if r.CacheSamples > 0 || r.CacheHitPct > 0 || len(r.CacheHitByKind) > 0 {
		var parts []string
		for _, k := range []string{"facts", "graph", "docs"} {
			if v, ok := r.CacheHitByKind[k]; ok {
				parts = append(parts, fmt.Sprintf("%s=%.0f%%", k, v))
			}
		}
		suffix := ""
		if len(parts) > 0 {
			suffix = " (" + strings.Join(parts, " ") + ")"
		}
		fmt.Fprintf(&b, "  Cache Hit Rate:    %.1f%%%s\n", r.CacheHitPct, suffix)
	}
	if r.LocalCheckRuns > 0 || r.CICheckRuns > 0 {
		var parts []string
		if r.LocalCheckRuns > 0 {
			parts = append(parts, fmt.Sprintf("local %d/%d (%.0f%%)", r.LocalCheckPassed, r.LocalCheckRuns, float64(r.LocalCheckPassed)*100/float64(r.LocalCheckRuns)))
		}
		if r.CICheckRuns > 0 {
			parts = append(parts, fmt.Sprintf("CI %d/%d (%.0f%%)", r.CICheckPassed, r.CICheckRuns, float64(r.CICheckPassed)*100/float64(r.CICheckRuns)))
		}
		fmt.Fprintf(&b, "  Check Pass Rate:   %s\n", strings.Join(parts, " | "))
	}
	if len(r.CommandLatencies) > 0 {
		parts := make([]string, 0, len(r.CommandLatencies))
		for _, cl := range r.CommandLatencies {
			parts = append(parts, fmt.Sprintf("%s p50=%dms/p95=%dms(n=%d)", cl.Source, cl.P50Ms, cl.P95Ms, cl.Runs))
		}
		fmt.Fprintf(&b, "  CLI Latency:       %s\n", strings.Join(parts, " | "))
	}
	if len(r.PhaseLatencies) > 0 {
		topN := min(len(r.PhaseLatencies), 5)
		parts := make([]string, 0, topN)
		for _, pl := range r.PhaseLatencies[:topN] {
			parts = append(parts, fmt.Sprintf("%s p50=%dms/p95=%dms(n=%d)", pl.Phase, pl.P50Ms, pl.P95Ms, pl.Runs))
		}
		fmt.Fprintf(&b, "  Phase Breakdown:   %s\n", strings.Join(parts, " | "))
	}
	if len(r.AgentCounts) > 0 {
		fmt.Fprintf(&b, "  Agents Seen:       %s\n", formatTopCountMap(r.AgentCounts, 6))
	}
	for _, note := range r.AgentNotes {
		fmt.Fprintf(&b, "  Agent Note:        %s\n", note)
	}
	if r.CtxTruncatedCount > 0 {
		fmt.Fprintf(&b, "  Ctx Truncations:   %d run(s) hit --budget ceiling\n", r.CtxTruncatedCount)
	}
	if r.Trend7d != nil && r.Trend7d.PrevRuns > 0 {
		fmt.Fprintf(&b, "  7d vs Prev 7d:     saved %+d tok | catches %+d | runs %d vs %d\n",
			r.Trend7d.TokensDelta, r.Trend7d.CatchesDelta, r.Trend7d.CurrRuns, r.Trend7d.PrevRuns)
	}
	if len(r.ActiveDemotedRules) > 0 {
		fmt.Fprintf(&b, "  Demoted Advisory:  %s\n", strings.Join(r.ActiveDemotedRules, ", "))
	}
	if len(r.AutoDemoteRules) > 0 {
		b.WriteString("  Noisy Rules (AUTO_DEMOTE candidates):\n")
		for _, rh := range r.AutoDemoteRules {
			fmt.Fprintf(&b, "    • %-30s fired30d=%d fix=%d(%.0f%%) ovr=%d(%.0f%%)\n",
				rh.RuleID, rh.AdvisoryFired30d, rh.AdvisoryFixed30d, ruleAdvFixPct(rh), rh.AdvisoryOverridden30d, ruleAdvOvrPct(rh))
		}
	}
	if len(r.DeadRules90d) > 0 {
		fmt.Fprintf(&b, "  Dead Rules (>90d): %s\n", strings.Join(r.DeadRules90d[:min(len(r.DeadRules90d), 6)], ", "))
	}
	if r.MemoryStaleCount > 0 {
		fmt.Fprintf(&b, "  Stale Memory:      %d anchor(s) drifted\n", r.MemoryStaleCount)
	}
	if len(r.Issues) > 0 {
		b.WriteString("  Attention:\n")
		for _, iss := range r.Issues {
			fmt.Fprintf(&b, "    - %s\n", iss)
		}
	} else {
		b.WriteString("  Attention:         none (all budgets and guardrails nominal)\n")
	}
	return b.String()
}
