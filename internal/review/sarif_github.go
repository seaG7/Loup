package review

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// BuildSARIF210 constructs a standards-compliant SARIF 2.1.0 payload including:
//   - deduplicated rule descriptors
//   - stable line-independent `partialFingerprints` (`primaryLocationLineHash`)
//   - structured `fixes[]` (`artifactChanges`) whenever a finding carries a deterministic `model.TextEdit`!
func BuildSARIF210(findings []model.Finding, toolVersion string) map[string]any {
	if toolVersion == "" {
		toolVersion = "0.3.0-dev"
	}
	ruleSeen := make(map[string]bool)
	sarifRules := make([]map[string]any, 0)
	results := make([]map[string]any, 0)

	for _, f := range findings {
		if f.OverriddenBy != "" {
			continue
		}
		if !ruleSeen[f.RuleID] {
			ruleSeen[f.RuleID] = true
			sarifRules = append(sarifRules, map[string]any{
				"id":               f.RuleID,
				"shortDescription": map[string]any{"text": f.RuleID},
				"properties":       map[string]any{"category": f.Category},
			})
		}
		level := "warning"
		if f.Severity == model.SevBlocker {
			level = "error"
		}
		line := max(1, f.Line)
		region := map[string]any{"startLine": line}
		if f.EndLine >= line {
			region["endLine"] = f.EndLine
		}
		fpSum := sha256.Sum256([]byte(f.RuleID + "\x00" + filepath.ToSlash(f.File) + "\x00" + strings.TrimSpace(f.Message)))
		res := map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]any{"text": f.Message},
			"partialFingerprints": map[string]string{
				"primaryLocationLineHash": hex.EncodeToString(fpSum[:12]),
			},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": filepath.ToSlash(f.File)},
					"region":           region,
				},
			}},
		}
		if f.Fix != nil && f.Fix.StartByte >= 0 && f.Fix.EndByte >= f.Fix.StartByte && (f.Fix.EndByte > f.Fix.StartByte || f.Fix.Replacement != "") {
			res["fixes"] = []map[string]any{{
				"description": map[string]any{"text": fmt.Sprintf("Apply deterministic autofix for %s", f.RuleID)},
				"artifactChanges": []map[string]any{{
					"artifactLocation": map[string]any{"uri": filepath.ToSlash(f.Fix.File)},
					"replacements": []map[string]any{{
						"deletedRegion": map[string]any{
							"byteOffset": f.Fix.StartByte,
							"byteLength": f.Fix.EndByte - f.Fix.StartByte,
						},
						"insertedContent": map[string]any{
							"text": f.Fix.Replacement,
						},
					}},
				}},
			}}
		}
		results = append(results, res)
	}

	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "loup",
					"version":        toolVersion,
					"informationUri": "https://github.com/seaG7/Loup",
					"rules":          sarifRules,
				},
			},
			"results": results,
		}},
	}
}

// GitHubReviewComment is one inline PR review comment compatible with
// `gh api repos/{owner}/{repo}/pulls/{pr}/reviews --input -`.
type GitHubReviewComment struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Side string `json:"side"`
	Body string `json:"body"`
}

// GitHubReviewPayload is a ready-to-post GitHub Pull Request Review JSON document.
type GitHubReviewPayload struct {
	Event    string                `json:"event"` // REQUEST_CHANGES | COMMENT
	Body     string                `json:"body"`
	Comments []GitHubReviewComment `json:"comments"`
}

// BuildGitHubInlineReview formats active findings into a GitHub Pull Request Review payload.
func BuildGitHubInlineReview(findings []model.Finding, risk model.RiskSummary, filesChecked int, headRawByPath ...map[string][]byte) GitHubReviewPayload {
	var rawMap map[string][]byte
	if len(headRawByPath) > 0 {
		rawMap = headRawByPath[0]
	}
	return BuildGitHubInlineReviewScoped(findings, risk, filesChecked, rawMap, nil)
}

// BuildGitHubInlineReviewScoped formats active findings into a GitHub Pull Request Review payload,
// strictly checking right-side diff hunk membership (`addedLinesByPath` with ±3 context lines) so
// GitHub's PR Review API NEVER rejects out-of-hunk lines with HTTP 422!
func BuildGitHubInlineReviewScoped(findings []model.Finding, risk model.RiskSummary, filesChecked int, rawMap map[string][]byte, addedLinesByPath map[string]map[int]bool) GitHubReviewPayload {
	lineInDiffHunk := func(normPath string, line int) bool {
		if addedLinesByPath == nil {
			return true
		}
		lines, ok := addedLinesByPath[normPath]
		if !ok || len(lines) == 0 {
			return false
		}
		for d := -3; d <= 3; d++ {
			if lines[line+d] {
				return true
			}
		}
		return false
	}
	blockers := 0
	advisories := 0
	comments := make([]GitHubReviewComment, 0)
	var outOfDiffNotes []string

	for _, f := range findings {
		if f.OverriddenBy != "" {
			continue
		}
		if f.Severity == model.SevBlocker {
			blockers++
		} else {
			advisories++
		}
		normPath := filepath.ToSlash(f.File)
		tag := "ADVISORY"
		if f.Severity == model.SevBlocker {
			tag = "BLOCKER"
		}
		// Only attach inline comments to files AND lines actually present in the right-side diff hunk!
		_, inRightDiff := rawMap[normPath]
		if normPath == "" || f.Line <= 0 || (rawMap != nil && !inRightDiff) || !lineInDiffHunk(normPath, f.Line) || len(comments) >= 30 {
			if len(outOfDiffNotes) < 15 {
				outOfDiffNotes = append(outOfDiffNotes, fmt.Sprintf("- **[%s] `%s`** `%s:%d` — %s", tag, f.RuleID, normPath, max(1, f.Line), f.Message))
			}
			continue
		}
		var cb strings.Builder
		fmt.Fprintf(&cb, "**[%s] `%s`** — %s", tag, f.RuleID, f.Message)
		if f.FixHint != "" {
			fmt.Fprintf(&cb, "\n\n**Fix:** %s", f.FixHint)
		}
		if f.Fix != nil && f.Fix.Replacement != "" && !strings.Contains(f.Fix.Replacement, "```") {
			if sugLine, ok := spliceFixIntoFullLine(rawMap[normPath], f.Fix); ok {
				fmt.Fprintf(&cb, "\n\n```suggestion\n%s\n```", sugLine)
			} else if rawMap == nil && !strings.Contains(f.Fix.Replacement, "\n") {
				fmt.Fprintf(&cb, "\n\n```suggestion\n%s\n```", f.Fix.Replacement)
			}
		}
		comments = append(comments, GitHubReviewComment{
			Path: normPath,
			Line: f.Line,
			Side: "RIGHT",
			Body: cb.String(),
		})
	}

	event := "COMMENT"
	if blockers > 0 {
		event = "REQUEST_CHANGES"
	}
	var body strings.Builder
	fmt.Fprintf(&body, "Loup Verification Gate: **%d blocker(s)**, **%d advisory** across %d file(s) (Risk: %s %d/100).",
		blockers, advisories, filesChecked, strings.ToUpper(risk.Tier), risk.Score)
	if len(outOfDiffNotes) > 0 {
		body.WriteString("\n\n### Cross-File / Impacted Findings\n")
		body.WriteString(strings.Join(outOfDiffNotes, "\n"))
	}
	return GitHubReviewPayload{
		Event:    event,
		Body:     body.String(),
		Comments: comments,
	}
}

// spliceFixIntoFullLine splices a single-line byte-span TextEdit into its enclosing source line
// so GitHub's full-line suggestion block preserves indentation and surrounding tokens!
func spliceFixIntoFullLine(raw []byte, fix *model.TextEdit) (string, bool) {
	if len(raw) == 0 || fix == nil || fix.StartByte < 0 || fix.EndByte > len(raw) || fix.StartByte > fix.EndByte || (fix.StartByte == fix.EndByte && fix.Replacement == "") {
		return "", false
	}
	// Reject multi-line span replacements for single-line suggestion blocks
	if strings.Contains(string(raw[fix.StartByte:fix.EndByte]), "\n") || strings.Contains(fix.Replacement, "\n") {
		return "", false
	}
	lineStart := fix.StartByte
	for lineStart > 0 && raw[lineStart-1] != '\n' {
		lineStart--
	}
	lineEnd := fix.EndByte
	for lineEnd < len(raw) && raw[lineEnd] != '\n' && raw[lineEnd] != '\r' {
		lineEnd++
	}
	return string(raw[lineStart:fix.StartByte]) + fix.Replacement + string(raw[fix.EndByte:lineEnd]), true
}
