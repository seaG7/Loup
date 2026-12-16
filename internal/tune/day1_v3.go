package tune

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func loadTunedRuleIDs(repoRoot string) map[string]bool {
	out := make(map[string]bool)
	if repoRoot == "" {
		return out
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".loup", "rules", "tuned.toml"))
	if err != nil || len(raw) == 0 {
		return out
	}
	var doc struct {
		Rules []model.RuleSpec `toml:"rules"`
	}
	if toml.Unmarshal(raw, &doc) == nil {
		for _, r := range doc.Rules {
			if r.ID != "" {
				out[r.ID] = true
			}
		}
	}
	return out
}

// appendDay1AndTelemetryProposals enriches GenerateProposalsWithGraph with actionable Day-1 structural
// proposals (`refactor_hotspot`, `break_domain_cycle`) and wired telemetry proposals (`enable_auto_wrap`,
// `loop_breaker_hotspot`, `suppression_spike`, `digest_low_1shot`) without bloating tune.go!
func appendDay1AndTelemetryProposals(repoRoot string, rep *analytics.FullReport, g *graph.Graph, add func(model.TuningProposal)) {
	// 1. Day-1 Code Health Hotspot refactoring proposal
	if rep != nil && rep.Hotspots != nil {
		for _, h := range rep.Hotspots.TopHotspots {
			if h.CodeHealth < 5.5 && (h.HotspotScore >= 6.0 || h.LOC > 700) {
				add(model.TuningProposal{
					ID:          "refactor-hotspot-" + slug(h.Path),
					Kind:        "refactor_hotspot",
					Title:       fmt.Sprintf("Refactor high-churn hotspot %s (Code Health %.1f/10)", h.Path, h.CodeHealth),
					TargetFiles: []string{h.Path},
					Evidence: model.Evidence{
						SampleSize:      max(1, h.Churn90d),
						RecurrenceCount: h.Churn90d,
						WindowDays:      90,
						MetricsSummary:  fmt.Sprintf("CodeHealth=%.1f (%s), LOC=%d, churn90d=%d, hotspot=%.1f", h.CodeHealth, h.HealthTier, h.LOC, h.Churn90d, h.HotspotScore),
					},
					HumanAction: fmt.Sprintf("Split %s (%s) into focused units to cut AI edit rework and blast radius.", h.Path, strings.Join(h.Findings, ", ")),
				})
				break
			}
		}
	}

	// 2. Day-1 Domain Cycle Breaker proposal (detects circular domain dependencies immediately!)
	if g != nil {
		if cycle := findFirstDomainCycle(g); len(cycle) >= 2 {
			add(model.TuningProposal{
				ID:    "break-cycle-" + slug(strings.Join(cycle, "-")),
				Kind:  "break_domain_cycle",
				Title: fmt.Sprintf("Break circular dependency between %s", strings.Join(cycle, " <-> ")),
				Evidence: model.Evidence{
					SampleSize:      len(cycle),
					RecurrenceCount: 1,
					MetricsSummary:  fmt.Sprintf("Domain SCC of size %d: %s", len(cycle), strings.Join(cycle, " -> ")),
				},
				HumanAction: fmt.Sprintf("Extract shared types out of %s into a leaf package and lock with a `boundary_deny` rule.", strings.Join(cycle, ", ")),
			})
		}
	}

	// 2b. High-Rework File -> Anchor Institutional Memory proposal (`anchor_memory`)
	if rep != nil && rep.Survival != nil && !rep.Survival.InsufficientHistory {
		for _, fr := range rep.Survival.TopReworkFiles {
			if fr.ReworkRate >= 0.25 && fr.RewrittenIn14d >= 15 {
				add(model.TuningProposal{
					ID:          "anchor-memory-" + slug(fr.Path),
					Kind:        "anchor_memory",
					Title:       fmt.Sprintf("High 14d rework on %s (%.0f%%) — anchor an invariant in memory", fr.Path, fr.ReworkRate*100),
					TargetFiles: []string{fr.Path},
					Evidence: model.Evidence{
						SampleSize:      fr.AddedLines,
						RecurrenceCount: fr.RewrittenIn14d,
						WindowDays:      14,
						MetricsSummary:  fmt.Sprintf("%d/%d lines rewritten within 14d (%.1f%% rework)", fr.RewrittenIn14d, fr.AddedLines, fr.ReworkRate*100),
					},
					HumanAction: fmt.Sprintf("Run `loup remember \"<invariant>\" --for %s --anchor %s#<Symbol>` so AI sessions stop repeating rework here.", fr.Path, fr.Path),
				})
				break
			}
		}
	}

	// 2c. Unwired Repo Linter -> Control Plane Adapter suggestion (`suggest_adapter`)
	if repoRoot != "" {
		loupTomlRaw, _ := os.ReadFile(filepath.Join(repoRoot, "loup.toml"))
		hasAdapters := strings.Contains(string(loupTomlRaw), "[[adapters]]")
		if !hasAdapters {
			for _, cand := range []struct {
				name string
				file string
			}{
				{"golangci-lint", ".golangci.yml"},
				{"ruff", "ruff.toml"},
				{"biome", "biome.json"},
				{"gitleaks", ".gitleaks.toml"},
			} {
				if _, err := os.Stat(filepath.Join(repoRoot, cand.file)); err == nil {
					add(model.TuningProposal{
						ID:    "suggest-adapter-" + slug(cand.name),
						Kind:  "suggest_adapter",
						Title: fmt.Sprintf("Wire detected %s (%s) into Loup Control Plane via [[adapters]]", cand.name, cand.file),
						Evidence: model.Evidence{
							SampleSize:      1,
							RecurrenceCount: 1,
							MetricsSummary:  fmt.Sprintf("found %s with 0 [[adapters]] configured in loup.toml", cand.file),
						},
						HumanAction: fmt.Sprintf("Add a `[[adapters]]` block for %s in `loup.toml` or pass `--ingest` in CI.", cand.name),
					})
					break
				}
			}
		}

		// 2d. Large Brownfield Baseline -> Tighten proposal (`tighten_baseline`)
		if rawBL, err := os.ReadFile(filepath.Join(repoRoot, ".loup", "baseline.json")); err == nil && len(rawBL) > 0 {
			var bl struct {
				Fingerprints map[string]int `json:"fingerprints"`
			}
			if json.Unmarshal(rawBL, &bl) == nil && len(bl.Fingerprints) >= 10 {
				add(model.TuningProposal{
					ID:    "tighten-baseline",
					Kind:  "tighten_baseline",
					Title: fmt.Sprintf("Prune stale brownfield baseline entries (%d fingerprints tracked)", len(bl.Fingerprints)),
					Evidence: model.Evidence{
						SampleSize:      len(bl.Fingerprints),
						RecurrenceCount: len(bl.Fingerprints),
						MetricsSummary:  fmt.Sprintf("%d unique baseline fingerprints in .loup/baseline.json", len(bl.Fingerprints)),
					},
					HumanAction: "Run `loup baseline tighten` to retire fixed or deleted baseline entries.",
				})
			}
		}
	}

	if rep == nil || rep.Runs == nil {
		return
	}
	runs := rep.Runs

	// 3. Hook Retry Loop-Breaker Hotspot (signals repeated friction where agent hit 3-strike loop!)
	if runs.LoopBreaks >= 2 {
		add(model.TuningProposal{
			ID:    "resolve-hook-loop-breaks",
			Kind:  "loop_breaker_hotspot",
			Title: fmt.Sprintf("Hook retry loop-breaker fired %d time(s) — add clearer fix hints or KB note", runs.LoopBreaks),
			Evidence: model.Evidence{
				SampleSize:      max(1, runs.TotalRuns),
				RecurrenceCount: runs.LoopBreaks,
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("loop_breaks=%d across %d runs", runs.LoopBreaks, runs.TotalRuns),
			},
			HumanAction: "Inspect top failing rules in `loup stats` and add a concise `loup remember` invariant for the recurring block.",
		})
	}

	// 4. Suppression Pressure Spike (agents repeatedly adding nolint/ts-ignore/noqa!)
	totalSup := 0
	var topSup string
	topSupCnt := 0
	for k, v := range runs.SuppressionPressure {
		totalSup += v
		if v > topSupCnt || (v == topSupCnt && k < topSup) {
			topSup = k
			topSupCnt = v
		}
	}
	if totalSup >= 5 {
		add(model.TuningProposal{
			ID:    "audit-suppression-pressure",
			Kind:  "suppression_spike",
			Title: fmt.Sprintf("High linter suppression pressure (%d suppressions; top: %s=%d)", totalSup, topSup, topSupCnt),
			Evidence: model.Evidence{
				SampleSize:      max(1, runs.TotalRuns),
				RecurrenceCount: totalSup,
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("total_suppressions=%d, dominant=%s(%d)", totalSup, topSup, topSupCnt),
			},
			HumanAction: "Review noisy linter rules causing agents to insert inline suppressions instead of fixing root causes.",
		})
	}

	// 5. Digest 1-Shot Fix Rate & Auto-Wrap ROI proposal
	if runs.DigestRuns >= 5 && runs.Digest1ShotFixRate < 0.50 {
		add(model.TuningProposal{
			ID:    "tune-wrap-filters",
			Kind:  "add_wrap_filter",
			Title: fmt.Sprintf("Low digest 1-shot fix rate (%.0f%% across %d runs) — refine `.loup/filters.toml`", runs.Digest1ShotFixRate*100, runs.DigestRuns),
			Evidence: model.Evidence{
				SampleSize:      runs.DigestRuns,
				RecurrenceCount: runs.DigestRuns - runs.Digest1ShotFixed,
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("digest_1shot=%d/%d (%.1f%%)", runs.Digest1ShotFixed, runs.DigestRuns, runs.Digest1ShotFixRate*100),
			},
			HumanAction: "Run `loup wrap discover` and add custom keep/strip patterns to `.loup/filters.toml` for noisy runners.",
		})
	} else if runs.TotalRuns >= 5 && runs.WrapRuns == 0 && config.DetectArchetype(repoRoot).HasCLITestRunner {
		add(model.TuningProposal{
			ID:    "enable-auto-wrap",
			Kind:  "enable_auto_wrap",
			Title: "Enable `hooks.auto_wrap = true` to compress noisy test/build output automatically",
			Evidence: model.Evidence{
				SampleSize:      runs.TotalRuns,
				RecurrenceCount: runs.TotalRuns,
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("%d recorded check runs with 0 wrapped/test command runs", runs.TotalRuns),
			},
			HumanAction: "Set `auto_wrap = true` under `[hooks]` in `loup.toml` or run tests via `loup test` / `loup wrap -- <cmd>`.",
		})
	}

	// 6. Brutal Loup Self-Audit: Negative Net-Token Balance or Slow PreToolUse Hook Latency!
	if rep.Gain != nil && rep.Gain.NetTokenDelta < 0 && rep.Gain.HookSamples >= 10 {
		add(model.TuningProposal{
			ID:    "negative-net-token-balance",
			Kind:  "token_roi_audit",
			Title: fmt.Sprintf("Negative Net Token Balance (%d tok across %d hook samples) — trim noisy JIT notes or enable auto-wrap", rep.Gain.NetTokenDelta, rep.Gain.HookSamples),
			Evidence: model.Evidence{
				SampleSize:      rep.Gain.HookSamples,
				RecurrenceCount: rep.Gain.TokensInjected,
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("saved=%d injected=%d net=%d", rep.Gain.TokensSaved, rep.Gain.TokensInjected, rep.Gain.NetTokenDelta),
			},
			HumanAction: "Inspect `loup stats --gain`: disable noisy KB/memory scopes or use `loup test` / `loup wrap` to recover token savings.",
		})
	}
	if rep.HookTrace != nil && rep.HookTrace.PreP95Ms > 25 && rep.HookTrace.TotalCalls >= 10 {
		add(model.TuningProposal{
			ID:    "slow-pre-hook-latency",
			Kind:  "hook_latency_audit",
			Title: fmt.Sprintf("PreToolUse hook p95 latency is %dms (>25ms target) — check AV exclusions or disable jit_heuristics", rep.HookTrace.PreP95Ms),
			Evidence: model.Evidence{
				SampleSize:      rep.HookTrace.TotalCalls,
				RecurrenceCount: rep.HookTrace.PreP95Ms,
				WindowDays:      90,
				MetricsSummary:  fmt.Sprintf("pre_p95=%dms across %d total hook calls", rep.HookTrace.PreP95Ms, rep.HookTrace.TotalCalls),
			},
			HumanAction: "Keep `hooks.jit_heuristics = false` and install `loup` in a stable directory outside Temp.",
		})
	}
}

// PreviewApplyProposal returns a deterministic dry-run diff/TOML preview for `loup tune --apply <id> --dry-run`.
func PreviewApplyProposal(prop model.TuningProposal) (string, error) {
	if prop.RulePatch != nil {
		raw, err := toml.Marshal(struct {
			Rules []model.RuleSpec `toml:"rules"`
		}{Rules: []model.RuleSpec{*prop.RulePatch}})
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("--- dry-run preview: append to .loup/rules/tuned.toml ---\n%s", string(raw)), nil
	}
	if prop.DiffPatch != "" {
		return fmt.Sprintf("--- dry-run preview: %s ---\n%s\n", prop.ID, prop.DiffPatch), nil
	}
	return fmt.Sprintf("--- dry-run preview: %s (%s) ---\nAction: %s\n", prop.ID, prop.Kind, cmp.Or(prop.HumanAction, prop.Title)), nil
}

// findFirstDomainCycle runs deterministic Tarjan SCC over g.DomainEdges() and returns the first cycle >= 2 domains.
func findFirstDomainCycle(g *graph.Graph) []string {
	domains, edges := g.DomainEdges()
	if len(domains) < 2 || len(edges) == 0 {
		return nil
	}
	slices.Sort(domains)
	adj := make(map[string][]string, len(domains))
	for pair := range edges {
		if pair[0] != pair[1] {
			adj[pair[0]] = append(adj[pair[0]], pair[1])
		}
	}
	for d := range adj {
		slices.Sort(adj[d])
	}

	index := 0
	idxOf := make(map[string]int, len(domains))
	low := make(map[string]int, len(domains))
	onStack := make(map[string]bool, len(domains))
	var stack []string
	var cycles [][]string

	var strongConnect func(v string)
	strongConnect = func(v string) {
		index++
		idxOf[v] = index
		low[v] = index
		stack = append(stack, v)
		onStack[v] = true
		for _, w := range adj[v] {
			if idxOf[w] == 0 {
				strongConnect(w)
				if low[w] < low[v] {
					low[v] = low[w]
				}
			} else if onStack[w] && idxOf[w] < low[v] {
				low[v] = idxOf[w]
			}
		}
		if low[v] == idxOf[v] {
			var comp []string
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			if len(comp) >= 2 {
				slices.Sort(comp)
				cycles = append(cycles, comp)
			}
		}
	}
	for _, d := range domains {
		if idxOf[d] == 0 {
			strongConnect(d)
		}
	}
	if len(cycles) == 0 {
		return nil
	}
	slices.SortFunc(cycles, func(a, b []string) int { return cmp.Compare(a[0], b[0]) })
	return cycles[0]
}
