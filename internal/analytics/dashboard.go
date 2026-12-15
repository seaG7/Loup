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

// FormatGainCLI renders `loup stats --gain` showing per-command-class token savings from `loup wrap` / `loup digest`.
func FormatGainCLI(events []model.CommitRunEvent) string {
	type agg struct {
		cls         string
		runs        int
		rawLines    int
		outLines    int
		tokensSaved int
	}
	byCls := make(map[string]*agg)
	totalSaved := 0
	totalRuns := 0
	for _, ev := range events {
		if ev.Source != "wrap" && ev.Source != "digest" {
			continue
		}
		cls := cmp.Or(ev.CmdClass, ev.Source)
		a := byCls[cls]
		if a == nil {
			a = &agg{cls: cls}
			byCls[cls] = a
		}
		a.runs++
		a.rawLines += ev.DigestRawLines
		a.outLines += ev.DigestOutLines
		a.tokensSaved += ev.TokensSavedEst
		totalSaved += ev.TokensSavedEst
		totalRuns++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP TOKEN GAIN SUMMARY (%d wrapped/digested runs, ~%d tokens saved) ===\n", totalRuns, totalSaved)
	if len(byCls) == 0 {
		b.WriteString("  (no wrap/digest telemetry recorded yet — run `loup wrap -- <cmd>`)\n")
		return b.String()
	}
	list := make([]*agg, 0, len(byCls))
	for _, a := range byCls {
		list = append(list, a)
	}
	slices.SortFunc(list, func(a, b *agg) int {
		if c := cmp.Compare(b.tokensSaved, a.tokensSaved); c != 0 {
			return c
		}
		return cmp.Compare(a.cls, b.cls)
	})
	for _, a := range list {
		pct := 0.0
		if a.rawLines > 0 {
			pct = float64(max(0, a.rawLines-a.outLines)) / float64(a.rawLines) * 100
		}
		fmt.Fprintf(&b, "  %-20s runs=%-4d lines=%d->%d (%.0f%%)  saved~%d tok\n",
			a.cls, a.runs, a.rawLines, a.outLines, pct, a.tokensSaved)
	}
	return b.String()
}

// RenderMarkdown produces docs/loup/METRICS.md (reliable Markdown tables + Unicode sparklines).
func (r *FullReport) RenderMarkdown() string {
	var b strings.Builder
	b.WriteString("<!-- Code generated by loup stats / loup docs update. DO NOT EDIT. -->\n")
	fmt.Fprintf(&b, "# Engineering & AI Efficiency Metrics (%s)\n\n", r.RepoName)

	// Build rework sparkline across top domains (sorted) & run pass sparkline when available.
	var reworkVals []float64
	if r.Survival != nil {
		for _, m := range r.Survival.Modules {
			reworkVals = append(reworkVals, m.ReworkRate*100)
		}
	}
	reworkSpark := "—"
	if len(reworkVals) >= 2 {
		reworkSpark = "`" + Sparkline(reworkVals) + "`"
	}

	b.WriteString("| Metric | Value | Trend / Sparkline | Notes |\n| :--- | :---: | :---: | :--- |\n")
	if r.Survival != nil && !r.Survival.InsufficientHistory {
		fmt.Fprintf(&b, "| 14-Day Rework Rate | **%.1f%%** | %s | %d commits scanned (bulk/bot filtered) |\n",
			r.Survival.OverallReworkRate*100, reworkSpark, r.Survival.CommitsScanned)
	}
	if r.Entropy != nil {
		fmt.Fprintf(&b, "| AST Clone Ratio (Type-2/3) | **%.1f%%** | — | %d/%d functions >=10 LOC |\n",
			r.Entropy.ASTCloneRatio*100, r.Entropy.ClonedFunctions, r.Entropy.TotalFunctions)
		fmt.Fprintf(&b, "| Hidden Co-Change Pairs | **%d** | — | Non-import CodeScene pairs (lift > 2.0) |\n",
			len(r.Entropy.HiddenCoChanges))
	}
	if r.Runs != nil {
		runSpark := "—"
		if len(r.Runs.RecentPassSeries) >= 2 {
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
