package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/setup"
	"github.com/seaG7/Loup/internal/verify"
)

// AdaptRecommendation describes one telemetry-backed self-tuning action.
// SECURITY INVARIANT: AdvisoryOnly is ALWAYS true; `--adapt` NEVER weakens any Blocker rule
// and NEVER rewrites committed `loup.toml` (only prints copy-paste snippets for `loup.toml` edits!).
type AdaptRecommendation struct {
	ID              string  `json:"id"`
	Kind            string  `json:"kind"` // demote_noisy_advisory | enable_fsmonitor | raise_stop_timeout | co_change_guard | dead_custom_rule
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

func runStatsAdapt(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, apply bool, format string, traceCutoff time.Time) int {
	now := time.Now().UTC()
	runsDir := sharedRunsDir(repo)
	events, err := loadRepoRunEvents(repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup stats --adapt: %v\n", err)
		return model.ExitRuntimeError
	}
	if !traceCutoff.IsZero() {
		events = analytics.FilterEventsSince(events, traceCutoff)
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	customIDs := make([]string, 0, len(activeRules))
	existingRuleIDs := make(map[string]bool, len(activeRules))
	existingCoChange := make(map[string]bool)
	for _, r := range activeRules {
		customIDs = append(customIDs, r.ID)
		existingRuleIDs[r.ID] = true
		if r.Kind == model.RuleCoChangeGuard {
			for _, w := range r.Scope {
				for _, req := range r.Target {
					existingCoChange[filepath.ToSlash(w)+"->"+filepath.ToSlash(req)] = true
					existingCoChange[filepath.ToSlash(req)+"->"+filepath.ToSlash(w)] = true
				}
			}
		}
	}
	runM := analytics.AggregateRuns(events, customIDs, now)
	trace := analytics.LoadHookTraceRolling(runsDir, 14, 200)
	if !traceCutoff.IsZero() {
		trace = analytics.LoadHookTrace(runsDir, traceCutoff)
	}

	rep := AdaptReport{Mode: "dry-run"}
	if apply {
		rep.Mode = "applied"
	}

	// 1. Advisory-only noisy rule demotion (strictly North Star §7: 30d advisory fires >= 20, fix < 10% or ovr > 25%; NEVER weakens Blockers!)
	alreadyDemoted := make(map[string]bool)
	for _, id := range analytics.LoadDemotedAdvisoryRules(runsDir) {
		alreadyDemoted[id] = true
	}
	var demoteCandidates []analytics.RuleHealth
	for _, rh := range runM.RuleHealth {
		if rh.AutoDemote && !alreadyDemoted[rh.RuleID] {
			demoteCandidates = append(demoteCandidates, rh)
		}
	}
	var demoteSyncErr error
	if apply && len(demoteCandidates) > 0 {
		_, demoteSyncErr = analytics.SyncDemotedAdvisories(runsDir, runM.RuleHealth, now)
	}
	for _, rh := range demoteCandidates {
		rec := AdaptRecommendation{
			ID:            "demote:" + rh.RuleID,
			Kind:          "demote_noisy_advisory",
			Target:        filepath.ToSlash(filepath.Join(runsDir, model.DemotedAdvisoriesFileName)),
			AdvisoryOnly:  true,
			SafeAutoApply: true,
			Summary:       fmt.Sprintf("Demote noisy advisory `%s` (30d fires=%d, fixed=%d, overridden=%d; Blocker findings unaffected)", rh.RuleID, rh.AdvisoryFired30d, rh.AdvisoryFixed30d, rh.AdvisoryOverridden30d),
		}
		if apply {
			if demoteSyncErr != nil {
				rec.SkippedReason = demoteSyncErr.Error()
				rep.SkippedCount++
			} else {
				rec.Applied = true
				rep.AppliedCount++
			}
		}
		rep.Recommendations = append(rep.Recommendations, rec)
	}

	// 2. Large-repo Git fsmonitor recommendation (safe local git config on Windows/macOS >= 5000 tracked files)
	trackedFiles, _ := repo.ListIndexFiles(ctx)
	largeRepo := len(trackedFiles) >= 5000 || isLargeGitIndex(repo)
	if largeRepo && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") {
		docItems := setup.RunDoctorWithTrackedCount(repo.TopLevel, cfg, nil, len(trackedFiles))
		for _, it := range docItems {
			if it.Check == "git_fsmonitor" && it.Status == "GAP" {
				rec := AdaptRecommendation{
					ID:            "git:core.fsmonitor",
					Kind:          "enable_fsmonitor",
					Target:        ".git/config",
					AdvisoryOnly:  true,
					SafeAutoApply: true,
					Summary:       fmt.Sprintf("Enable `git config core.fsmonitor true` for %d-file repository to cut status & Stop hook latency", len(trackedFiles)),
					Snippet:       "git config core.fsmonitor true",
				}
				if apply {
					if err := gitrepo.NewCommand(ctx, repo.TopLevel, "config", "core.fsmonitor", "true").Run(); err != nil {
						rec.SkippedReason = err.Error()
						rep.SkippedCount++
					} else {
						rec.Applied = true
						rep.AppliedCount++
					}
				}
				rep.Recommendations = append(rep.Recommendations, rec)
			}
		}
	}

	// 3. Stop hook timeout tuning (safe local.toml write; NEVER rewrites committed loup.toml!)
	stopBudgetMs := analytics.DefaultStopP95BudgetMs(runtime.GOOS, largeRepo)
	stopTimeoutRateHigh := trace.StopCalls > 0 && trace.StopTimeouts > 0 && trace.StopTimeouts*100 >= trace.StopCalls
	if stopTimeoutRateHigh || (trace.StopCalls >= 5 && trace.StopP95Ms > stopBudgetMs) {
		targetMs := max(stopBudgetMs*2, trace.StopP95Ms*2)
		if runtime.GOOS == "windows" {
			targetMs = min(3000, max(1200, targetMs))
		} else {
			targetMs = min(2000, max(600, targetMs))
		}
		if cfg.Hooks.StopTimeoutMs < targetMs {
			rec := AdaptRecommendation{
				ID:            "hooks:stop_timeout_ms",
				Kind:          "raise_stop_timeout",
				Target:        filepath.ToSlash(filepath.Join(repo.CacheDir(), "local.toml")),
				AdvisoryOnly:  true,
				SafeAutoApply: true,
				Summary:       fmt.Sprintf("Raise local `hooks.stop_timeout_ms = %d` (Stop p95=%dms, timeouts=%d/%d)", targetMs, trace.StopP95Ms, trace.StopTimeouts, trace.StopCalls),
				Snippet:       fmt.Sprintf("[hooks]\nstop_timeout_ms = %d", targetMs),
			}
			if apply {
				if wErr := setLocalStopTimeoutMs(repo.CacheDir(), targetMs); wErr != nil {
					rec.SkippedReason = wErr.Error()
					rep.SkippedCount++
				} else {
					rec.Applied = true
					rep.AppliedCount++
				}
			}
			rep.Recommendations = append(rep.Recommendations, rec)
		}
	}

	// 4. Backtested hidden co-change guard candidates (strict <5% noise gate via verify.BacktestRules;
	//    --apply writes `.loup/rules/cochange-auto.toml` ONLY when working tree has 0 uncommitted code/test edits!)
	parser := astcore.NewParserWithRepo(repo.TopLevel)
	files, g, _ := indexRepoWithOpts(ctx, repo, parser, indexOpts{SkipJITWarm: true, SkipSave: true})
	headSHA, _ := repo.HeadSHA(ctx)
	if ent, eErr := analytics.ComputeStructuralEntropyCached(ctx, repo.TopLevel, repo.CacheDir(), headSHA, files, g, analytics.DefaultCoChangeOptions()); eErr == nil && ent != nil && len(ent.HiddenCoChanges) > 0 {
		var candSpecs []model.RuleSpec
		var candPairs []analytics.CoChangePair
		batchIDs := make(map[string]bool)
		for _, cc := range ent.HiddenCoChanges {
			if cc.ConditionalP < 0.70 || cc.Lift < 2.0 || cc.SharedCommits < 4 {
				continue
			}
			fa := filepath.ToSlash(cc.FileA)
			fb := filepath.ToSlash(cc.FileB)
			if existingCoChange[fa+"->"+fb] || !isEligibleAutoCoChangeFile(fa) || !isEligibleAutoCoChangeFile(fb) {
				continue
			}
			id := makeUniqueCoChangeRuleID(fa, fb)
			if existingRuleIDs[id] || batchIDs[id] {
				continue
			}
			batchIDs[id] = true
			candSpecs = append(candSpecs, model.RuleSpec{
				ID:           id,
				Description:  fmt.Sprintf("Auto-discovered co-change guard for %s and %s", fa, fb),
				Kind:         model.RuleCoChangeGuard,
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				Trigger:      "exported_signature",
				Message:      fmt.Sprintf("Historically %s and %s change together (P=%.0f%%, lift=%.1fx, n=%d); verify both stay in sync.", fa, fb, cc.ConditionalP*100, cc.Lift, cc.SharedCommits),
				Scope:        []string{fa},
				Target:       []string{fb},
			})
			candPairs = append(candPairs, cc)
			if len(candSpecs) >= 5 {
				break
			}
		}
		if len(candSpecs) > 0 {
			if btRes, bErr := verify.BacktestRules(ctx, repo, g, candSpecs, 50); bErr == nil {
				var approvedSpecs []model.RuleSpec
				var approvedRecIdx []int
				for i, bt := range btRes {
					if bt == nil || bt.CommitsChecked < 10 {
						continue
					}
					noisePct := float64(bt.Hits) * 100 / float64(bt.CommitsChecked)
					if bt.Hits*20 >= bt.CommitsChecked { // Strict <5% noise gate
						continue
					}
					sp := candSpecs[i]
					cc := candPairs[i]
					rec := AdaptRecommendation{
						ID:              sp.ID,
						Kind:            "co_change_guard",
						Target:          ".loup/rules/cochange-auto.toml",
						AdvisoryOnly:    true,
						SafeAutoApply:   true,
						Summary:         fmt.Sprintf("Add advisory co_change_guard `%s` (%s <-> %s | P=%.0f%% lift=%.1fx | backtest %.1f%% noise over %d commits)", sp.ID, cc.FileA, cc.FileB, cc.ConditionalP*100, cc.Lift, noisePct, bt.CommitsChecked),
						Snippet:         renderCoChangeRuleTOML(sp),
						BacktestHits:    bt.Hits,
						BacktestCommits: bt.CommitsChecked,
						NoiseRatePct:    noisePct,
					}
					approvedSpecs = append(approvedSpecs, sp)
					approvedRecIdx = append(approvedRecIdx, len(rep.Recommendations))
					rep.Recommendations = append(rep.Recommendations, rec)
				}
				if apply && len(approvedSpecs) > 0 {
					if dirtyReason := checkWorkingTreeCleanForRuleWrite(ctx, repo); dirtyReason != "" {
						for _, idx := range approvedRecIdx {
							rep.Recommendations[idx].SkippedReason = dirtyReason
							rep.SkippedCount++
						}
					} else if writtenIDs, wErr := appendAutoCoChangeRules(repo.TopLevel, approvedSpecs); wErr != nil {
						for _, idx := range approvedRecIdx {
							rep.Recommendations[idx].SkippedReason = wErr.Error()
							rep.SkippedCount++
						}
					} else {
						for _, idx := range approvedRecIdx {
							if writtenIDs[rep.Recommendations[idx].ID] {
								rep.Recommendations[idx].Applied = true
								rep.AppliedCount++
							} else {
								rep.Recommendations[idx].SkippedReason = "rule ID already present in .loup/rules/cochange-auto.toml"
								rep.SkippedCount++
							}
						}
					}
				}
			}
		}
	}

	// 5. Dead >90d custom rules: copy-paste `loup.toml` snippet ONLY (NEVER rewrites loup.toml!)
	for _, rh := range runM.RuleHealth {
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

	if format == "json" {
		if err := writeJSON(rep); err != nil {
			return model.ExitRuntimeError
		}
		return model.ExitOK
	}
	fmt.Print(rep.FormatCLI())
	return model.ExitOK
}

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

func isEligibleAutoCoChangeFile(rel string) bool {
	if rel == "" || astcore.IsTestFile(rel) || isNonCodeDocOrConfigPath(rel) {
		return false
	}
	// Reject glob metacharacters (`app/[id]/page.tsx`, `{a,b}`, `*`, `?`, `!`) that MatchAnyGlob would misinterpret as patterns!
	if strings.ContainsAny(rel, "*?[]{}") || strings.HasPrefix(rel, "!") {
		return false
	}
	if config.ClassifyFileRole(rel) != config.RoleFirstParty || config.IsVendoredPath(rel) {
		return false
	}
	return true
}

func makeUniqueCoChangeRuleID(fa, fb string) string {
	sum := sha256.Sum256([]byte(fa + "\x00" + fb))
	return "auto-cochange-" + sanitizeRuleSlug(filepath.Base(fa)+"-"+filepath.Base(fb)) + "-" + hex.EncodeToString(sum[:3])
}

func sanitizeRuleSlug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "pair"
	}
	return out
}

func renderCoChangeRuleTOML(sp model.RuleSpec) string {
	return fmt.Sprintf(`[[rules]]
id = %q
description = %q
kind = "co_change_guard"
severity = "advisory"
advisory_only = true
trigger = %q
scope = [%q]
target = [%q]
message = %q
`, sp.ID, sp.Description, sp.Trigger, sp.Scope[0], sp.Target[0], sp.Message)
}

func checkWorkingTreeCleanForRuleWrite(ctx context.Context, repo *gitrepo.Repo) string {
	changes, err := repo.DiffWorkingTree(ctx, "HEAD")
	if err != nil {
		return fmt.Sprintf("unable to verify clean working tree (%v) — refusing `.loup/rules/` write", err)
	}
	for _, ch := range changes {
		if !verify.IsPolicyFile(ch.Path) {
			return fmt.Sprintf("working tree has uncommitted code/test edit (%s) — commit or stash first to avoid RULE_TAMPERING_IN_CODE_COMMIT", ch.Path)
		}
	}
	// Also check staged-only Git index changes (catches changes staged and then reverted in working tree!).
	if staged, sErr := repo.DiffStaged(ctx, "HEAD"); sErr == nil {
		for _, ch := range staged {
			if !verify.IsPolicyFile(ch.Path) {
				return fmt.Sprintf("git index has staged code/test edit (%s) — commit or unstage first to avoid RULE_TAMPERING_IN_CODE_COMMIT", ch.Path)
			}
		}
	}
	return ""
}

func appendAutoCoChangeRules(repoRoot string, specs []model.RuleSpec) (map[string]bool, error) {
	dst := filepath.Join(repoRoot, ".loup", "rules", "cochange-auto.toml")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, err
	}
	existing := ""
	if raw, err := os.ReadFile(dst); err == nil {
		existing = string(raw)
	}
	var b strings.Builder
	if strings.TrimSpace(existing) == "" {
		b.WriteString("# Auto-generated advisory co-change guards verified by `loup stats --adapt --apply` (<5% backtest noise).\n")
	} else {
		b.WriteString(strings.TrimRight(existing, "\n") + "\n")
	}
	written := make(map[string]bool, len(specs))
	for _, sp := range specs {
		if written[sp.ID] || strings.Contains(existing, fmt.Sprintf("id = %q", sp.ID)) {
			continue
		}
		b.WriteByte('\n')
		b.WriteString(renderCoChangeRuleTOML(sp))
		written[sp.ID] = true
	}
	if len(written) == 0 {
		return written, nil
	}
	return written, model.AtomicWriteFile(dst, []byte(b.String()), 0o644)
}

func stripTOMLHeaderComment(s string) string {
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote == 0 {
			if c == '"' || c == '\'' {
				inQuote = c
			} else if c == '#' {
				return strings.TrimSpace(s[:i])
			}
		} else if c == inQuote && (i == 0 || s[i-1] != '\\') {
			inQuote = 0
		}
	}
	return strings.TrimSpace(s)
}

// setLocalStopTimeoutMs surgically updates `stop_timeout_ms` under `[hooks]` in `<cacheDir>/local.toml`
// without clobbering sibling keys or touching committed `loup.toml`.
func setLocalStopTimeoutMs(cacheDir string, ms int) error {
	if cacheDir == "" || ms <= 0 {
		return nil
	}
	localPath := filepath.Join(cacheDir, "local.toml")
	raw, err := os.ReadFile(localPath)
	if err != nil {
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return err
		}
		return model.AtomicWriteFile(localPath, []byte(fmt.Sprintf("[hooks]\nstop_timeout_ms = %d\n", ms)), 0o644)
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	inHooks := false
	replaced := false
	hooksIdx := -1
	for i, ln := range lines {
		t := stripTOMLHeaderComment(strings.TrimSpace(ln))
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			inHooks = strings.EqualFold(t, "[hooks]")
			if inHooks {
				hooksIdx = i
			}
			continue
		}
		if inHooks && strings.HasPrefix(t, "stop_timeout_ms") {
			if eq := strings.IndexByte(t, '='); eq > 0 && strings.TrimSpace(t[:eq]) == "stop_timeout_ms" {
				lines[i] = fmt.Sprintf("stop_timeout_ms = %d", ms)
				replaced = true
				break
			}
		}
	}
	if !replaced {
		if hooksIdx >= 0 {
			lines = append(lines[:hooksIdx+1], append([]string{fmt.Sprintf("stop_timeout_ms = %d", ms)}, lines[hooksIdx+1:]...)...)
		} else {
			lines = append(lines, "", "[hooks]", fmt.Sprintf("stop_timeout_ms = %d", ms))
		}
	}
	out := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"
	return model.AtomicWriteFile(localPath, []byte(out), 0o644)
}
