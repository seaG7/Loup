package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/mapgen"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/verify"
)

type ciArtifactSinks struct {
	summaryOut      string
	sarifOut        string
	reviewOut       string
	fixPacketOut    string
	receiptOut      string
	changedTestsOut string
	mapOut          string
}

const (
	maxGitHubStepSummaryBytes = 900 * 1024 // Hard cap below GitHub's 1 MiB Step Summary limit!
	defaultReviewBudgetTokens = 2500       // 30-second scannable review packet (~40-60 visible lines on a 20-file PR)
)

func emitCISinks(rep *verify.Report, pkt *review.Packet, sinks ciArtifactSinks, baseSHA, headSHA, policySHA string, adaptersRun []string) {
	var mdSummary string
	if (sinks.summaryOut != "" || sinks.reviewOut != "") && pkt != nil {
		mdSummary = pkt.FormatMarkdownWithBudget(defaultReviewBudgetTokens)
	}
	if sinks.summaryOut != "" && mdSummary != "" {
		writeBoundedStepSummary(sinks.summaryOut, mdSummary)
	}
	if sinks.reviewOut != "" && mdSummary != "" {
		_ = writeFileAtomicCI(sinks.reviewOut, []byte(mdSummary+"\n"))
	}
	if sinks.sarifOut != "" && rep != nil {
		if raw, err := json.MarshalIndent(review.BuildSARIF210(rep.Findings, version), "", "  "); err == nil {
			_ = writeFileAtomicCI(sinks.sarifOut, append(raw, '\n'))
		}
	}
	if sinks.fixPacketOut != "" && rep != nil {
		fixPkt := verify.BuildAgentFixPacket(rep, "loup check --format agent")
		if raw, err := json.MarshalIndent(fixPkt, "", "  "); err == nil {
			_ = writeFileAtomicCI(sinks.fixPacketOut, append(raw, '\n'))
		}
	}
	if sinks.receiptOut != "" && rep != nil {
		rec := verify.BuildVerificationReceipt(rep, version, baseSHA, headSHA, policySHA, adaptersRun)
		if raw, err := json.MarshalIndent(rec, "", "  "); err == nil {
			_ = writeFileAtomicCI(sinks.receiptOut, append(raw, '\n'))
		}
	}
}

// emitCISinglePassExtras emits `--changed-tests-out` (GitHub Actions outputs format) and `--map-out`
// (self-contained offline HTML map) from the SINGLE `loup ci` indexRepo pass (zero redundant indexing!).
func emitCISinglePassExtras(
	sinks ciArtifactSinks,
	repoRoot string,
	cfg config.Config,
	changes []gitrepo.FileChange,
	g *graph.Graph,
	files []*astcore.FileFacts,
	workingFiles []string,
	kbNotes []model.KBNote,
	activeRules []model.RuleSpec,
) {
	changedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		changedPaths = append(changedPaths, ch.Path)
	}
	if sinks.changedTestsOut != "" {
		var testFiles, testCmds []string
		if g != nil && len(changedPaths) > 0 {
			impacted := append([]string{}, changedPaths...)
			impacted = append(impacted, g.BlastRadius(changedPaths, 2)...)
			testFiles = graph.FindPairedTests(g, files, workingFiles, impacted)
			testCmds = graph.InferTestCommands(repoRoot, testFiles)
		}
		var workflows, sqlFiles, openapi, codeChanged bool
		for _, ch := range changes {
			l := strings.ToLower(ch.Path)
			switch {
			case strings.HasPrefix(l, ".github/workflows/"):
				workflows = true
			case strings.HasSuffix(l, ".sql") || strings.Contains(l, "migration"):
				sqlFiles = true
			case strings.Contains(l, "openapi") || strings.Contains(l, "swagger"):
				openapi = true
			default:
				if !strings.HasSuffix(l, ".md") && !strings.HasSuffix(l, ".txt") {
					codeChanged = true
				}
			}
		}
		safeTests := sanitizeGitHubOutputValue(strings.Join(testFiles, " "))
		safeCmds := sanitizeGitHubOutputValue(strings.Join(testCmds, " ; "))
		out := fmt.Sprintf("workflows=%t\nsql=%t\nopenapi=%t\ncode=%t\naffected_tests=%s\ntest_commands=%s\n",
			workflows, sqlFiles, openapi, codeChanged, safeTests, safeCmds)
		_ = writeFileAtomicCI(sinks.changedTestsOut, []byte(out))
	}
	if sinks.mapOut != "" && g != nil {
		var impactedTests []string
		if len(changedPaths) > 0 {
			impacted := append([]string{}, changedPaths...)
			impacted = append(impacted, g.BlastRadius(changedPaths, 2)...)
			impactedTests = graph.FindPairedTests(g, files, workingFiles, impacted)
		}
		ir := mapgen.BuildIR(mapgen.Input{
			RepoName:      filepath.Base(repoRoot),
			RepoRoot:      repoRoot,
			NoAbsPaths:    true,
			MaxDomains:    40,
			Graph:         g,
			Files:         files,
			Notes:         kbNotes,
			Rules:         activeRules,
			Config:        cfg,
			Codeowners:    gitrepo.LoadCodeowners(repoRoot),
			ChangedFiles:  changedPaths,
			ImpactedTests: impactedTests,
		})
		_ = mapgen.WriteFile(sinks.mapOut, ir)
	}
}

func writeBoundedStepSummary(path, md string) {
	const truncNotice = "\n\n> _Truncated to stay within GitHub Step Summary 1 MiB limit; inspect JSON/SARIF/Fix-Packet artifact for full findings._\n"
	content := md + "\n"
	if len(content) > maxGitHubStepSummaryBytes {
		cut := max(0, maxGitHubStepSummaryBytes-len(truncNotice))
		content = content[:cut] + truncNotice
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		_, _ = f.WriteString(content)
		_ = f.Close()
	}
}

func writeFileAtomicCI(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".loup-ci-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return os.WriteFile(dst, data, 0o644)
	}
	return nil
}

func renderCIReport(rep *verify.Report, format string) error {
	if format == "agent" {
		return writeJSON(verify.BuildAgentFixPacket(rep, "loup check --format agent"))
	}
	return renderReport(rep, format)
}

func loadHotspotScoresForReview(ctx context.Context, repo *gitrepo.Repo, headSHA string, files []*astcore.FileFacts, g *graph.Graph) map[string]float64 {
	if repo == nil {
		return nil
	}
	if scores := analytics.LoadCachedHotspotScores(repo.CacheDir(), headSHA); len(scores) > 0 {
		return scores
	}
	if hs := analytics.ComputeHotspotsWithGraph(ctx, repo.TopLevel, files, g); hs != nil && len(hs.HotspotScoreByFile) > 0 {
		analytics.SaveCachedHotspotScores(repo.CacheDir(), headSHA, hs.HotspotScoreByFile)
		return hs.HotspotScoreByFile
	}
	return nil
}

func emitGitHubAnnotations(findings []model.Finding, limit int) {
	escProp := func(s string) string {
		r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ",", "%2C", ":", "%3A")
		return r.Replace(s)
	}
	escMsg := func(s string) string {
		r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
		return r.Replace(s)
	}
	totalBlockers := 0
	for _, f := range findings {
		if f.OverriddenBy == "" && f.Severity == model.SevBlocker {
			totalBlockers++
		}
	}
	count := 0
	for _, f := range findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker {
			continue
		}
		fmt.Printf("::error file=%s,line=%d,title=Loup %s::%s\n",
			escProp(f.File), max(1, f.Line), escProp(f.RuleID), escMsg(f.Message))
		count++
		if count >= limit {
			break
		}
	}
	if totalBlockers > limit {
		fmt.Printf("::warning title=Loup Annotations Truncated::Showing %d of %d blockers; inspect Step Summary or SARIF/Fix-Packet artifact for all findings.\n",
			limit, totalBlockers)
	}
}

// checkConfigParseTamperFallback checks whether a strict loup.toml parse error is accompanied by
// mixed code+loup.toml tampering against BaseRef, so an untrusted PR cannot mask RULE_TAMPERING_IN_CODE_COMMIT
// with a broken/unknown-key loup.toml! Returns (exitCode, handled).
func checkConfigParseTamperFallback(ctx context.Context, baseFlag string, ciFlag bool, rangeArg, format string) (int, bool) {
	return checkConfigParseTamperFallbackWithSinks(ctx, baseFlag, ciFlag, rangeArg, format, ciArtifactSinks{}, false)
}

func checkConfigParseTamperFallbackWithSinks(ctx context.Context, baseFlag string, ciFlag bool, rangeArg, format string, sinks ciArtifactSinks, emitAnnotations bool) (int, bool) {
	cwd, err := os.Getwd()
	if err != nil {
		return 0, false
	}
	repo, err := gitrepo.Open(ctx, cwd)
	if err != nil {
		return 0, false
	}
	defCfg := config.Default()
	var changes []gitrepo.FileChange
	var diffBase, headRef, headSHA string
	var code int
	if rangeArg != "" {
		changes, diffBase, headRef, headSHA, code = resolveExplicitRange(ctx, repo, rangeArg)
	} else {
		changes, diffBase, headRef, headSHA, code = resolveDiffChanges(ctx, repo, defCfg, baseFlag, ciFlag)
	}
	if code != -1 || len(changes) == 0 {
		return 0, false
	}
	trustedCfg := verify.LoadTrustedPolicyConfig(ctx, repo, diffBase, defCfg)
	rawPaths := make([]string, 0, len(changes)*2)
	var baseTOML, headTOML []byte
	touchedConfig := false
	for _, ch := range changes {
		rawPaths = append(rawPaths, ch.Path)
		if ch.OldPath != "" {
			rawPaths = append(rawPaths, ch.OldPath)
		}
		if strings.EqualFold(filepath.ToSlash(ch.Path), "loup.toml") || strings.EqualFold(filepath.ToSlash(ch.OldPath), "loup.toml") {
			touchedConfig = true
			if diffBase != "" {
				baseTOML, _ = repo.ShowFile(ctx, diffBase, "loup.toml")
			}
			if headRef != "" {
				headTOML, _ = repo.ShowFile(ctx, headRef, "loup.toml")
			} else {
				headTOML, _ = repo.ReadWorkingFile("loup.toml")
			}
		}
	}
	if !touchedConfig {
		return 0, false
	}
	tamperFindings := verify.CheckRuleTamperingWithTOML(rawPaths, baseTOML, headTOML, trustedCfg.Verify.BaselinePath)
	if len(tamperFindings) == 0 {
		return 0, false
	}
	baseSHA := diffBase
	if resolvedBase, rErr := repo.ResolveCommitSHA(ctx, diffBase); rErr == nil && resolvedBase != "" {
		baseSHA = resolvedBase
	}
	policySHA := ""
	if sinks.receiptOut != "" {
		policySHA = verify.ComputePolicyTreeSHA256(ctx, repo, diffBase, trustedCfg)
	}
	rep := &verify.Report{
		BaseRef:      diffBase,
		HeadRef:      headRef,
		FilesChecked: len(changes),
		ExitCode:     model.ExitBlocker,
		Stage:        verify.StagePR,
		Findings:     tamperFindings,
		BlockerCount: len(tamperFindings),
	}
	pkt := review.BuildWithOptions(changes, nil, nil, tamperFindings, nil, review.BuildOptions{RepoRoot: repo.TopLevel})
	emitCISinks(rep, pkt, sinks, baseSHA, headSHA, policySHA, nil)
	if emitAnnotations {
		emitGitHubAnnotations(tamperFindings, 10)
	}
	_ = renderCIReport(rep, format)
	return model.ExitBlocker, true
}
