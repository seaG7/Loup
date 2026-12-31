package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

func validateFormat(got string, allowed ...string) error {
	for _, a := range allowed {
		if got == a {
			return nil
		}
	}
	return fmt.Errorf("unknown --format %q (expected: %s)", got, strings.Join(allowed, " | "))
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func openBrowser(path string) {
	openBrowserWithHash(path, "")
}

func openBrowserWithHash(path, hash string) {
	target := toFileURL(path, hash)
	if target == "" {
		return
	}
	launchBrowserTarget(target)
}

// toFileURL converts a local filesystem path into an absolute file:// URL (with optional #fragment)
// so leading '-' paths or shell metacharacters (&, |, ^, %) can never be misinterpreted.
func toFileURL(path, hash string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	slashed := filepath.ToSlash(abs)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	u := url.URL{Scheme: "file", Path: slashed, Fragment: strings.TrimPrefix(hash, "#")}
	return u.String()
}

func renderReport(rep *verify.Report, format string) error {
	return renderReportWithOpts(rep, format, false)
}

func renderReportWithOpts(rep *verify.Report, format string, expandAdvisories bool) error {
	switch format {
	case "json":
		return writeJSON(rep)
	case "sarif":
		return renderSARIF210Report(rep)
	case "github-review":
		return renderGitHubReviewReport(rep)
	case "gitlab-codequality":
		return renderGitLabCQ(rep)
	case "agent":
		return renderAgentReport(rep)
	default:
		meta := ""
		if rep.Stage != "" || rep.Profile != "" || rep.Risk.Tier != "" {
			var parts []string
			if rep.Stage != "" {
				parts = append(parts, "stage="+string(rep.Stage))
			}
			if rep.Profile != "" {
				parts = append(parts, "profile="+string(rep.Profile))
			}
			if rep.Risk.Tier != "" {
				parts = append(parts, fmt.Sprintf("risk=%s(%d/100)", strings.ToUpper(rep.Risk.Tier), rep.Risk.Score))
			}
			if rep.BaselineMatched > 0 {
				parts = append(parts, fmt.Sprintf("baseline=%d", rep.BaselineMatched))
			}
			meta = " [" + strings.Join(parts, " ") + "]"
		}
		if rep.BlockerCount == 0 && rep.AdvisoryCount == 0 {
			fmt.Printf("loup check: PASS (%d file(s) verified, 0 findings)%s\n", rep.FilesChecked, meta)
			if rep.Stage == verify.StageRelease {
				printReleaseWaiverAudit(rep.Findings)
			}
			return nil
		}
		var blockers, advisories []model.Finding
		for _, f := range rep.Findings {
			if f.OverriddenBy != "" {
				continue
			}
			if f.Severity == model.SevBlocker {
				blockers = append(blockers, f)
			} else {
				advisories = append(advisories, f)
			}
		}
		fmt.Printf("loup check: %d blocker(s), %d advisory (%d file(s) checked)%s\n", rep.BlockerCount, rep.AdvisoryCount, rep.FilesChecked, meta)
		const maxBlockers = 25
		hasNoBypass := false
		for _, f := range blockers[:min(len(blockers), maxBlockers)] {
			if f.HardBlocker || f.NoInlineWaiver {
				hasNoBypass = true
			}
			fmt.Printf("  [BLOCKER] %s  %s:%d\n    %s\n", f.RuleID, f.File, f.Line, f.Message)
			action := verify.FormatBlockerAction(f.RuleID, f.FixHint, false)
			fmt.Printf("    hint: %s\n", action)
		}
		if len(blockers) > maxBlockers {
			fmt.Printf("  ... and %d more blocker(s) (use --format json for full report)\n", len(blockers)-maxBlockers)
		}
		if hasNoBypass {
			fmt.Printf("  note: %s\n", verify.DefaultNoBypassNote)
		}
		if len(advisories) > 0 {
			if expandAdvisories || (len(blockers) == 0 && len(advisories) <= 5) {
				limit := min(len(advisories), 25)
				for _, f := range advisories[:limit] {
					fmt.Printf("  [ADVISORY] %s  %s:%d\n    %s\n", f.RuleID, f.File, f.Line, f.Message)
				}
				if len(advisories) > limit {
					fmt.Printf("  ... and %d more advisory finding(s) (use --format json for full report)\n", len(advisories)-limit)
				}
			} else if len(blockers) == 0 {
				for _, f := range advisories[:min(len(advisories), 3)] {
					fmt.Printf("  [ADVISORY] %s  %s:%d — %s\n", f.RuleID, f.File, f.Line, f.Message)
				}
				if len(advisories) > 3 {
					fmt.Printf("  + %s (pass --advisories to expand)\n", formatAdvisoryRollup(advisories[3:]))
				}
			} else {
				fmt.Printf("  + %s (pass --advisories to expand)\n", formatAdvisoryRollup(advisories))
			}
		}
		if rep.Stage == verify.StageRelease {
			printReleaseWaiverAudit(rep.Findings)
		}
		return nil
	}
}

func renderAgentReport(rep *verify.Report) error {
	if rep.BlockerCount == 0 {
		if rep.AdvisoryCount == 0 {
			fmt.Printf("PASS (%d files, 0 blockers)\n", rep.FilesChecked)
			return nil
		}
		var adv []model.Finding
		for _, f := range rep.Findings {
			if f.OverriddenBy == "" && f.Severity != model.SevBlocker {
				adv = append(adv, f)
			}
		}
		fmt.Printf("PASS (%d files, 0 blockers; %s)\n", rep.FilesChecked, formatAdvisoryRollup(adv))
		return nil
	}
	fmt.Printf("FAIL (%d blockers, %d advisories, %d files)\n", rep.BlockerCount, rep.AdvisoryCount, rep.FilesChecked)
	shown := 0
	hasNoBypass := false
	autofixCount := 0
	autofixNeedsTests := false
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker {
			continue
		}
		if f.Fix != nil && !f.External {
			autofixCount++
			if astcore.IsTestFile(f.File) || astcore.IsTestHelperFile(f.File) {
				autofixNeedsTests = true
			}
		}
	}
	if autofixCount > 0 {
		fixCmd := "loup check --fix"
		if autofixNeedsTests {
			fixCmd = "loup check --fix --fix-tests"
		}
		fmt.Printf("AUTOFIX: %d blocker(s) auto-fixable -> run '%s'\n", autofixCount, fixCmd)
	}
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker {
			continue
		}
		if f.HardBlocker || f.NoInlineWaiver {
			hasNoBypass = true
		}
		if shown >= 15 {
			fmt.Printf("... +%d more blockers\n", rep.BlockerCount-shown)
			break
		}
		shown++
		action := verify.FormatBlockerAction(f.RuleID, f.FixHint, false)
		fixTag := ""
		if f.Fix != nil && !f.External {
			fixTag = " [autofixable]"
		}
		fmt.Printf("BLOCKER %s %s:%d | %s | FIX: %s%s\n", f.RuleID, f.File, f.Line, f.Message, action, fixTag)
		if snip := extractAgentBlockerSnippet(rep.HeadRawByPath[filepath.ToSlash(f.File)], f.Line); snip != "" {
			fmt.Print(snip)
		}
	}
	if hasNoBypass {
		fmt.Printf("NOTE: %s\n", verify.DefaultNoBypassNote)
	}
	return nil
}

func extractAgentBlockerSnippet(raw []byte, lineNum int) string {
	if len(raw) == 0 || lineNum <= 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if lineNum > len(lines) {
		return ""
	}
	lo := max(0, lineNum-2)
	hi := min(len(lines), lineNum+1)
	var b strings.Builder
	for i := lo; i < hi; i++ {
		ln := strings.TrimRight(lines[i], " \t")
		if rs := []rune(ln); len(rs) > 120 {
			ln = string(rs[:117]) + "..."
		}
		mark := " "
		if i+1 == lineNum {
			mark = ">"
		}
		fmt.Fprintf(&b, "  %s %d: %s\n", mark, i+1, ln)
	}
	return b.String()
}

func formatAdvisoryRollup(advisories []model.Finding) string {
	counts := make(map[string]int)
	for _, f := range advisories {
		counts[f.RuleID]++
	}
	type kv struct {
		k string
		v int
	}
	pairs := make([]kv, 0, len(counts))
	for k, v := range counts {
		pairs = append(pairs, kv{k, v})
	}
	slices.SortFunc(pairs, func(a, b kv) int {
		if a.v != b.v {
			return b.v - a.v
		}
		return strings.Compare(a.k, b.k)
	})
	parts := make([]string, 0, min(len(pairs), 5))
	for _, p := range pairs[:min(len(pairs), 5)] {
		parts = append(parts, fmt.Sprintf("%s(%d)", p.k, p.v))
	}
	suffix := ""
	if len(pairs) > 5 {
		suffix = fmt.Sprintf(", +%d more rules", len(pairs)-5)
	}
	return fmt.Sprintf("%d advisories: %s%s", len(advisories), strings.Join(parts, ", "), suffix)
}

func printReleaseWaiverAudit(findings []model.Finding) {
	var waivers []model.Finding
	for _, f := range findings {
		if f.OverriddenBy != "" {
			waivers = append(waivers, f)
		}
	}
	if len(waivers) == 0 {
		return
	}
	fmt.Printf("\n[Waiver & Baseline Audit (%d)]\n", len(waivers))
	for _, w := range waivers {
		fmt.Printf("  [%s] %s  %s:%d — %s\n", w.OverriddenBy, w.RuleID, w.File, w.Line, w.Message)
	}
}

func renderGitLabCQ(rep *verify.Report) error {
	type cqItem struct {
		Type        string `json:"type"`
		Description string `json:"description"`
		CheckName   string `json:"check_name"`
		Fingerprint string `json:"fingerprint"`
		Severity    string `json:"severity"`
		Location    struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}
	items := make([]cqItem, 0, len(rep.Findings))
	occByKey := make(map[string]int, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			continue
		}
		normPath := filepath.ToSlash(f.File)
		line := max(1, f.Line)
		baseFP := verify.FindingFingerprint(f, "")
		occKey := fmt.Sprintf("%s:%s:%d", baseFP, normPath, line)
		occByKey[occKey]++
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s#%d", occKey, occByKey[occKey])))

		var it cqItem
		it.Type = "issue"
		it.Description = f.Message
		it.CheckName = f.RuleID
		it.Fingerprint = hex.EncodeToString(sum[:16])
		it.Severity = cmp.Or(map[model.Severity]string{model.SevBlocker: "blocker", model.SevAdvisory: "minor"}[f.Severity], "minor")
		it.Location.Path = normPath
		it.Location.Lines.Begin = line
		items = append(items, it)
	}
	return writeJSON(items)
}
