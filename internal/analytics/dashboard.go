package analytics

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// FullReport bundles all ungameable analytics pillars for CLI, Markdown, and unified Studio (map.html#metrics) rendering.
type FullReport struct {
	RepoName  string                 `json:"repo_name"`
	Survival  *SurvivalReport        `json:"survival"`
	Entropy   *EntropyReport         `json:"entropy"`
	Hotspots  *HotspotReport         `json:"hotspots,omitzero"`
	Knowledge *KnowledgeReport       `json:"knowledge,omitzero"`
	Runs      *RunMetrics            `json:"runs"`
	Proposals []model.TuningProposal `json:"proposals,omitzero"`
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

	if r.Runs != nil && (r.Runs.TotalRuns > 0 || r.Runs.TotalTokensSaved > 0 || r.Runs.PreCICatches > 0 || r.Runs.DigestRuns > 0 || r.Runs.TotalIntegrityBlocks > 0 || r.Runs.LoopBreaks > 0) {
		fmt.Fprintf(&b, "\n[3. CI Failure-to-Green & Self-Audit] Runs=%d | First-Green=%.1f%% | Avg Fail Cycles=%.2f | Infra-Flaky=%.1f%%\n",
			r.Runs.TotalRuns, r.Runs.FirstGreenRate*100, r.Runs.AvgFailToGreenCycles, r.Runs.InfraFlakyRatio*100)
		fmt.Fprintf(&b, "  Integrity Blocks Caught: %d | Pre-CI Catches: %d | Loop-Breaks: %d | Tokens Saved (wrap/digest): ~%d | Digest 1-Shot Fix Rate: %.1f%% (%d/%d)\n",
			r.Runs.TotalIntegrityBlocks, r.Runs.PreCICatches, r.Runs.LoopBreaks, r.Runs.TotalTokensSaved, r.Runs.Digest1ShotFixRate*100, r.Runs.Digest1ShotFixed, r.Runs.DigestRuns)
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
	} else {
		b.WriteString("\n[3. CI Runs & Self-Audit] No recorded runs yet (run `loup check` / `loup stats --record`).\n")
	}

	if r.Hotspots != nil {
		fmt.Fprintf(&b, "\n[4. Code Health & Maintenance Hotspots] Repo Health: %.1f/10 (%s)\n", r.Hotspots.RepoCodeHealth, r.Hotspots.RepoHealthTier)
		for _, h := range r.Hotspots.TopHotspots[:min(5, len(r.Hotspots.TopHotspots))] {
			fmt.Fprintf(&b, "  • %-36s health=%4.1f  churn90d=%-3d  hotspot=%.1f\n", h.Path, h.CodeHealth, h.Churn90d, h.HotspotScore)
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

// GainSummary is the transparent Net-Token Balance Sheet for `loup stats --gain`.
type GainSummary struct {
	TotalRuns        int            `json:"total_runs"`
	TokensSaved      int            `json:"tokens_saved"`
	TokensInjected   int            `json:"tokens_injected"`
	NetTokenDelta    int            `json:"net_token_delta"`
	PreCICatches     int            `json:"pre_ci_catches"`
	LoopBreaks       int            `json:"loop_breaks"`
	AutofixesApplied int            `json:"autofixes_applied"`
	HookSamples      int            `json:"hook_samples"`
	HookP50Ms        int            `json:"hook_p50_ms"`
	HookP95Ms        int            `json:"hook_p95_ms"`
	ByClass          []GainClassRow `json:"by_class,omitzero"`
}

// BuildGainSummary computes the honest Net-Token Balance Sheet (`TokensSaved - TokensInjected`)
// plus pre-CI catches and hook latency percentiles from recorded CommitRunEvents.
func BuildGainSummary(events []model.CommitRunEvent) GainSummary {
	byCls := make(map[string]*GainClassRow)
	var sum GainSummary
	var hookLat []int

	for _, ev := range events {
		sum.TokensInjected += ev.TokensInjectedEst
		sum.LoopBreaks += ev.LoopBreaks
		sum.AutofixesApplied += ev.AutofixesApplied
		if ev.HookBlocked > 0 {
			sum.PreCICatches += ev.HookBlocked
		} else if ev.Source == "check" && !ev.Passed {
			sum.PreCICatches++
		}
		if ev.Source == "hook" && ev.HookDurationMs > 0 {
			hookLat = append(hookLat, ev.HookDurationMs)
		}
		if ev.Source == "wrap" || ev.Source == "digest" || ev.Source == "ctx" || ev.Source == "mcp" {
			cls := cmp.Or(ev.CmdClass, ev.Source)
			a := byCls[cls]
			if a == nil {
				a = &GainClassRow{Class: cls}
				byCls[cls] = a
			}
			saved := ev.TokensSavedEst
			if saved == 0 && ev.DigestRawLines > ev.DigestOutLines && ev.DigestOutLines > 0 {
				saved = (ev.DigestRawLines - ev.DigestOutLines) * 12
			}
			a.Runs++
			a.RawLines += ev.DigestRawLines
			a.OutLines += ev.DigestOutLines
			a.TokensSaved += saved
			sum.TokensSaved += saved
			sum.TotalRuns++
		} else if ev.TokensSavedEst > 0 {
			sum.TokensSaved += ev.TokensSavedEst
		}
	}

	sum.NetTokenDelta = sum.TokensSaved - sum.TokensInjected
	if len(hookLat) > 0 {
		slices.Sort(hookLat)
		sum.HookSamples = len(hookLat)
		sum.HookP50Ms = hookLat[(len(hookLat)-1)*50/100]
		sum.HookP95Ms = hookLat[(len(hookLat)-1)*95/100]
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

// FormatGainCLI renders `loup stats --gain` as a transparent Net-Token Balance Sheet.
func FormatGainCLI(events []model.CommitRunEvent) string {
	s := BuildGainSummary(events)
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP TOKEN GAIN SUMMARY (%d wrapped/digested runs, ~%d tokens saved) ===\n", s.TotalRuns, s.TokensSaved)
	sign := "+"
	if s.NetTokenDelta < 0 {
		sign = ""
	}
	hookLatStr := "p50=n/a p95=n/a"
	if s.HookSamples > 0 {
		hookLatStr = fmt.Sprintf("p50=%dms p95=%dms (n=%d)", s.HookP50Ms, s.HookP95Ms, s.HookSamples)
	}
	fmt.Fprintf(&b, "  Net Token Balance: %s%d tok  (saved ~%d | injected ~%d)\n", sign, s.NetTokenDelta, s.TokensSaved, s.TokensInjected)
	fmt.Fprintf(&b, "  Pre-CI Catches:    %d  (loop breaks=%d | autofixes=%d) | Hook latency: %s\n",
		s.PreCICatches, s.LoopBreaks, s.AutofixesApplied, hookLatStr)
	if len(s.ByClass) == 0 {
		b.WriteString("  (no wrap/digest telemetry recorded yet — run `loup wrap -- <cmd>`)\n")
		return b.String()
	}
	for _, a := range s.ByClass {
		pct := 0.0
		if a.RawLines > 0 {
			pct = float64(max(0, a.RawLines-a.OutLines)) / float64(a.RawLines) * 100
		}
		fmt.Fprintf(&b, "  %-20s runs=%-4d lines=%d->%d (%.0f%%)  saved~%d tok\n",
			a.Class, a.Runs, a.RawLines, a.OutLines, pct, a.TokensSaved)
	}
	return b.String()
}

// FormatGainMarkdown renders the Net-Token Balance Sheet as a Markdown table.
func FormatGainMarkdown(events []model.CommitRunEvent) string {
	s := BuildGainSummary(events)
	var b strings.Builder
	b.WriteString("## Loup Net-Token Balance Sheet\n\n")
	b.WriteString("| Metric | Value |\n| :--- | ---: |\n")
	fmt.Fprintf(&b, "| Tokens Saved (`wrap` / `digest` / `ctx`) | ~%d |\n", s.TokensSaved)
	fmt.Fprintf(&b, "| Tokens Injected (JIT / Design Capsule) | ~%d |\n", s.TokensInjected)
	sign := "+"
	if s.NetTokenDelta < 0 {
		sign = ""
	}
	fmt.Fprintf(&b, "| **Net Token Delta** | **%s%d** |\n", sign, s.NetTokenDelta)
	fmt.Fprintf(&b, "| Pre-CI Catches | %d |\n", s.PreCICatches)
	fmt.Fprintf(&b, "| Loop Breaks / Autofixes | %d / %d |\n", s.LoopBreaks, s.AutofixesApplied)
	if s.HookSamples > 0 {
		fmt.Fprintf(&b, "| Hook Latency (p50 / p95) | %dms / %dms (n=%d) |\n", s.HookP50Ms, s.HookP95Ms, s.HookSamples)
	} else {
		b.WriteString("| Hook Latency (p50 / p95) | n/a |\n")
	}
	return b.String()
}

// RenderMarkdown produces docs/loup/METRICS.md (reliable Markdown tables + Unicode sparklines).
func (r *FullReport) RenderMarkdown() string {
	var b strings.Builder
	b.WriteString("<!-- Code generated by loup stats / loup docs update. DO NOT EDIT. -->\n")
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
			fmt.Fprintf(&b, "| Estimated Tokens Saved | **~%d** | — | Compressed via `loup wrap` / `loup digest` |\n",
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
		fmt.Fprintf(&b, "\n## Code Health & Maintenance Hotspots (Repo Health: %.1f/10)\n\n| File | Code Health | 90d Churn | Hotspot Score |\n| :--- | :---: | :---: | :---: |\n", r.Hotspots.RepoCodeHealth)
		for _, h := range r.Hotspots.TopHotspots[:min(8, len(r.Hotspots.TopHotspots))] {
			fmt.Fprintf(&b, "| `%s` | **%.1f** | %d | %.1f |\n", h.Path, h.CodeHealth, h.Churn90d, h.HotspotScore)
		}
	}
	if r.Knowledge != nil && r.Knowledge.BusFactor > 0 {
		fmt.Fprintf(&b, "\n## Knowledge Distribution\n\n- **Repo Bus Factor:** %d\n- **Knowledge Islands (>=85%% single owner on hotspot):** %d\n- **Coordination Bottlenecks (>=4 authors / 30d):** %d\n",
			r.Knowledge.BusFactor, len(r.Knowledge.KnowledgeIslands), len(r.Knowledge.Bottlenecks))
	}

	return b.String()
}
