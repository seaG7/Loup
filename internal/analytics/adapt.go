package analytics

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// AdaptRecommendation describes one telemetry-backed self-tuning action.
// SECURITY INVARIANT: AdvisoryOnly is ALWAYS true; `--adapt` NEVER weakens any Blocker rule
// and NEVER rewrites committed `loup.toml` (only prints copy-paste snippets for `loup.toml` edits!).
type AdaptRecommendation struct {
	ID              string  `json:"id"`
	Kind            string  `json:"kind"` // demote_noisy_advisory | enable_fsmonitor | diagnose_slow_stop | pre_hook_latency | wrap_inflation | high_recall_class | stale_memory | noisy_rule | co_change_guard | dead_custom_rule
	Target          string  `json:"target"`
	AdvisoryOnly    bool    `json:"advisory_only"`
	SafeAutoApply   bool    `json:"safe_auto_apply"`
	Applied         bool    `json:"applied,omitzero"`
	SkippedReason   string  `json:"skipped_reason,omitzero"`
	Summary         string  `json:"summary"`
	Snippet         string  `json:"snippet,omitzero"`
	BacktestHits    int     `json:"backtest_hits,omitzero"`
	BacktestCommits int     `json:"backtest_commits,omitzero"`
	NoiseRatePct    float64 `json:"noise_rate_pct,omitzero"`
}

// AdaptReport is the deterministic output of `loup stats --adapt [--apply]`.
type AdaptReport struct {
	Mode            string                `json:"mode"` // dry-run | applied
	Recommendations []AdaptRecommendation `json:"recommendations"`
	AppliedCount    int                   `json:"applied_count,omitzero"`
	SkippedCount    int                   `json:"skipped_count,omitzero"`
}

// CoChangeAdaptCandidate is one backtest-verified co-change pair passed from Layer 8 CLI.
type CoChangeAdaptCandidate struct {
	Spec            model.RuleSpec
	Pair            CoChangePair
	BacktestHits    int
	BacktestCommits int
	NoiseRatePct    float64
	Snippet         string
}

// AdaptInput carries all pre-collected telemetry and environment signals into BuildAdaptRecommendations
// while keeping Layer-6 `internal/analytics` strictly decoupled from Layer 7 CLI and sibling Layer-6 packages.
type AdaptInput struct {
	RunsDir                 string
	CacheDir                string
	GOOS                    string
	TrackedFiles            int
	LargeRepo               bool
	HasFsmonitorGap         bool
	StopBudgetMs            int
	RunMetrics              *RunMetrics
	Gain                    GainSummary
	Trace                   HookTraceSummary
	AlreadyDemoted          map[string]bool
	AlreadyAutoWrapExcluded map[string]bool
	VerifyPhaseP95Ms        map[string]int
	CoChangeCandidates      []CoChangeAdaptCandidate
}

// BuildAdaptRecommendations synthesizes high-signal, root-cause self-tuning actions without
// masking slow hooks via inflated timeouts or weakening Blocker policies.
func BuildAdaptRecommendations(in AdaptInput) AdaptReport {
	rep := AdaptReport{Mode: "dry-run"}
	stopBudgetMs := cmp.Or(in.StopBudgetMs, 150)

	// 1. Advisory-only noisy rule demotion (strictly North Star §7: 30d advisory fires >= 20, fix < 10% or ovr > 25%)
	if in.RunMetrics != nil {
		for _, rh := range in.RunMetrics.RuleHealth {
			if rh.AutoDemote && !in.AlreadyDemoted[rh.RuleID] {
				rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
					ID:            "demote:" + rh.RuleID,
					Kind:          "demote_noisy_advisory",
					Target:        filepath.ToSlash(filepath.Join(in.RunsDir, model.DemotedAdvisoriesFileName)),
					AdvisoryOnly:  true,
					SafeAutoApply: true,
					Summary:       fmt.Sprintf("Demote noisy advisory `%s` (30d fires=%d, fixed=%d, overridden=%d; Blocker findings unaffected)", rh.RuleID, rh.AdvisoryFired30d, rh.AdvisoryFixed30d, rh.AdvisoryOverridden30d),
				})
			}
		}
	}

	// 2. Large-repo Git fsmonitor recommendation (safe local git config on Windows/macOS >= 5000 tracked files)
	if in.HasFsmonitorGap && in.LargeRepo && (in.GOOS == "windows" || in.GOOS == "darwin") {
		rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
			ID:            "git:core.fsmonitor",
			Kind:          "enable_fsmonitor",
			Target:        ".git/config",
			AdvisoryOnly:  true,
			SafeAutoApply: true,
			Summary:       fmt.Sprintf("Enable `git config core.fsmonitor true` for %d-file repository to cut status & Stop hook latency", in.TrackedFiles),
			Snippet:       "git config core.fsmonitor true",
		})
	}

	// 3. Root-cause Stop hook diagnostics (NEVER mask slow Stop hooks by raising stop_timeout_ms to 3000ms!)
	stopTimeoutRateHigh := in.Trace.StopCalls > 0 && in.Trace.StopTimeouts > 0 && in.Trace.StopTimeouts*100 >= in.Trace.StopCalls
	if stopTimeoutRateHigh || (in.Trace.StopCalls >= 5 && in.Trace.StopP95Ms > stopBudgetMs) {
		var causes []string
		if len(in.Trace.TimeoutReasons) > 0 {
			causes = append(causes, "timeouts: "+formatTopCountMap(in.Trace.TimeoutReasons, 3))
		}
		if len(in.Trace.SlowReasons) > 0 {
			causes = append(causes, "slow: "+formatTopCountMap(in.Trace.SlowReasons, 3))
		}
		var steps []string
		if in.GOOS == "windows" {
			steps = append(steps, "# Exclude repo + .git/loup from Windows Defender real-time scan")
		}
		steps = append(steps,
			"git config core.fsmonitor true",
			"# Ensure build/cache folders (dist/, build/, .next/, Library/) are listed in .gitignore",
		)
		causeSuffix := ""
		if len(causes) > 0 {
			causeSuffix = " [" + strings.Join(causes, "; ") + "]"
		}
		rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
			ID:            "hooks:diagnose_slow_stop",
			Kind:          "diagnose_slow_stop",
			Target:        "git / OS environment",
			AdvisoryOnly:  true,
			SafeAutoApply: false,
			Summary:       fmt.Sprintf("Diagnose slow Stop hook (p95=%dms > %dms budget, timeouts=%d/%d)%s — fix root cause instead of raising timeouts", in.Trace.StopP95Ms, stopBudgetMs, in.Trace.StopTimeouts, in.Trace.StopCalls, causeSuffix),
			Snippet:       strings.Join(steps, "\n"),
		})
	}

	// 4. PreToolUse p95 > 25ms North Star budget violation
	if in.Trace.PreCalls >= 5 && in.Trace.PreP95Ms > 25 {
		reasonHint := ""
		if len(in.Trace.SlowReasons) > 0 {
			reasonHint = " [" + formatTopCountMap(in.Trace.SlowReasons, 3) + "]"
		}
		rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
			ID:            "hooks:pre_p95",
			Kind:          "pre_hook_latency",
			Target:        "hooks / OS environment",
			AdvisoryOnly:  true,
			SafeAutoApply: false,
			Summary:       fmt.Sprintf("PreToolUse p95=%dms exceeds 25ms North Star budget (%d calls)%s — check Defender/AV scans or heavy shell wrappers", in.Trace.PreP95Ms, in.Trace.PreCalls, reasonHint),
		})
	}

	// 5. Wrap Zero-Inflation Contract violations
	if in.Gain.WrapInflations > 0 {
		rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
			ID:            "wrap:inflations",
			Kind:          "wrap_inflation",
			Target:        "loup stats --gain",
			AdvisoryOnly:  true,
			SafeAutoApply: false,
			Summary:       fmt.Sprintf("%d wrap run(s) inflated output (+%d tok) — inspect `loup stats --gain` and narrow wrapped commands", in.Gain.WrapInflations, in.Gain.WrapInflationTokens),
		})
	}

	// 6. Top wrap recall offenders (commands whose digest lost key lines and forced recall)
	if len(in.Gain.RecallByClass) > 0 {
		type rc struct {
			cls string
			tok int
		}
		var rows []rc
		for k, v := range in.Gain.RecallByClass {
			normK := strings.ToLower(strings.TrimSpace(k))
			if v >= 400 && normK != "" && !in.AlreadyAutoWrapExcluded[normK] {
				rows = append(rows, rc{cls: k, tok: v})
			}
		}
		slices.SortFunc(rows, func(a, b rc) int {
			if c := cmp.Compare(b.tok, a.tok); c != 0 {
				return c
			}
			return cmp.Compare(a.cls, b.cls)
		})
		targetLocal := filepath.ToSlash(filepath.Join(cmp.Or(in.CacheDir, in.RunsDir), "local.toml")) + " [hooks].auto_wrap_exclude"
		for _, r := range rows[:min(len(rows), 2)] {
			rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
				ID:            "wrap:recall:" + r.cls,
				Kind:          "high_recall_class",
				Target:        targetLocal,
				AdvisoryOnly:  true,
				SafeAutoApply: true,
				Summary:       fmt.Sprintf("Command class `%s` triggered ~%d recalled tokens — exclude from local auto_wrap", r.cls, r.tok),
				Snippet:       fmt.Sprintf("[hooks]\nauto_wrap_exclude = [%q]", r.cls),
			})
		}
	}

	// 6b. Slow verify sub-phase diagnostic (phase_ms.verify_cst / verify_ast / verify_callgraph / verify_rules)
	if len(in.VerifyPhaseP95Ms) > 0 {
		phaseOrder := []string{"verify_cst", "verify_ast", "verify_callgraph", "verify_rules"}
		for _, ph := range phaseOrder {
			p95 := in.VerifyPhaseP95Ms[ph]
			if p95 > 150 {
				rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
					ID:            "verify:slow_phase:" + ph,
					Kind:          "slow_verify_phase",
					Target:        "loup check / .loup/rules/",
					AdvisoryOnly:  true,
					SafeAutoApply: false,
					Summary:       fmt.Sprintf("Verify sub-phase `%s` p95=%dms exceeds 150ms budget — narrow custom rule globs or check large generated files in exclude_paths", ph, p95),
				})
			}
		}
	}

	// 7. Stale KB/memory anchors
	if in.RunMetrics != nil && in.RunMetrics.MemoryStaleCount > 0 {
		rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
			ID:            "kb:stale_memory",
			Kind:          "stale_memory",
			Target:        ".loup/memory.jsonl",
			AdvisoryOnly:  true,
			SafeAutoApply: false,
			Summary:       fmt.Sprintf("%d memory/KB anchor(s) drifted out of sync with code — reverify stale anchors", in.RunMetrics.MemoryStaleCount),
			Snippet:       "loup kb reverify --stale",
		})
	}

	// 8. Backtested hidden co-change guards (<5% backtest noise)
	for _, c := range in.CoChangeCandidates {
		rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
			ID:              c.Spec.ID,
			Kind:            "co_change_guard",
			Target:          ".loup/rules/cochange-auto.toml",
			AdvisoryOnly:    true,
			SafeAutoApply:   true,
			Summary:         fmt.Sprintf("Add advisory co_change_guard `%s` (%s <-> %s | P=%.0f%% lift=%.1fx | backtest %.1f%% noise over %d commits)", c.Spec.ID, c.Pair.FileA, c.Pair.FileB, c.Pair.ConditionalP*100, c.Pair.Lift, c.NoiseRatePct, c.BacktestCommits),
			Snippet:         c.Snippet,
			BacktestHits:    c.BacktestHits,
			BacktestCommits: c.BacktestCommits,
			NoiseRatePct:    c.NoiseRatePct,
		})
	}

	// 9. Noisy rules (>=50% override, not yet AUTO_DEMOTE) & Dead >90d custom rules
	if in.RunMetrics != nil {
		for _, rh := range in.RunMetrics.RuleHealth {
			if rh.Status == "Noisy" && !rh.AutoDemote && !in.AlreadyDemoted[rh.RuleID] {
				rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
					ID:            "noisy:" + rh.RuleID,
					Kind:          "noisy_rule",
					Target:        "loup.toml / .loup/rules/",
					AdvisoryOnly:  true,
					SafeAutoApply: false,
					Summary:       fmt.Sprintf("Rule `%s` has high override rate (fired=%d, overridden=%d) — tighten scope or exclusions", rh.RuleID, rh.FiredCount, rh.OverriddenCount),
				})
			}
			if rh.DeadFor90Days && strings.HasPrefix(rh.RuleID, "CUSTOM:") {
				rep.Recommendations = append(rep.Recommendations, AdaptRecommendation{
					ID:            "dead:" + rh.RuleID,
					Kind:          "dead_custom_rule",
					Target:        "loup.toml (manual snippet)",
					AdvisoryOnly:  true,
					SafeAutoApply: false,
					Summary:       fmt.Sprintf("Custom rule `%s` has not fired in >90 days — review or prune manually", rh.RuleID),
					Snippet:       fmt.Sprintf("# In loup.toml [verify] (review before adding):\n# disabled_rules = [%q]", rh.RuleID),
				})
			}
		}
	}

	return rep
}

// FormatCLI renders an AdaptReport concisely for terminal output.
func (r AdaptReport) FormatCLI() string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP SELF-ADAPT [%s] (%d recommendation(s), applied=%d, skipped=%d) ===\n",
		r.Mode, len(r.Recommendations), r.AppliedCount, r.SkippedCount)
	if len(r.Recommendations) == 0 {
		b.WriteString("  No tuning actions needed (all advisory rules, hook budgets, and co-change guards are nominal).\n")
		return b.String()
	}
	for _, rec := range r.Recommendations {
		tag := "PREVIEW"
		if rec.Applied {
			tag = "APPLIED"
		} else if rec.SkippedReason != "" {
			tag = "SKIPPED"
		} else if !rec.SafeAutoApply {
			tag = "SNIPPET"
		}
		fmt.Fprintf(&b, "  [%-7s] (%s) %s\n", tag, rec.Kind, rec.Summary)
		fmt.Fprintf(&b, "            target: %s\n", rec.Target)
		if rec.SkippedReason != "" {
			fmt.Fprintf(&b, "            reason: %s\n", rec.SkippedReason)
		}
		if rec.Snippet != "" && !rec.Applied {
			for ln := range strings.SplitSeq(strings.TrimSpace(rec.Snippet), "\n") {
				fmt.Fprintf(&b, "            | %s\n", ln)
			}
		}
	}
	if r.Mode == "dry-run" {
		hasApplyable := false
		for _, rec := range r.Recommendations {
			if rec.SafeAutoApply {
				hasApplyable = true
				break
			}
		}
		if hasApplyable {
			b.WriteString("\nRun `loup stats --adapt --apply` to apply safe local/advisory recommendations.\n")
		}
	}
	return b.String()
}
