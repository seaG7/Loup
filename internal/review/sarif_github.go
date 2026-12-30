package review

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// BuildSARIF210 constructs a standards-compliant SARIF 2.1.0 payload including:
//   - deduplicated rule descriptors
//   - stable line-independent `partialFingerprints` (`primaryLocationLineHash`)
//   - structured `fixes[]` (`artifactChanges`) whenever a finding carries a deterministic `model.TextEdit`!
func BuildSARIF210(findings []model.Finding, toolVersion string) map[string]any {
	return BuildSARIF210WithRaw(findings, toolVersion, nil)
}

// BuildSARIF210WithRaw builds SARIF 2.1.0 with CRLF byte-offset remapping for `fixes[]` when raw disk bytes are supplied.
func BuildSARIF210WithRaw(findings []model.Finding, toolVersion string, headRawByPath map[string][]byte) map[string]any {
	if toolVersion == "" {
		toolVersion = "0.3.0-dev"
	}
	ruleSeen := make(map[string]bool)
	sarifRules := make([]map[string]any, 0)
	results := make([]map[string]any, 0)
	fpOccCount := make(map[string]int)

	sorted := slices.Clone(findings)
	slices.SortFunc(sorted, func(a, b model.Finding) int {
		if c := cmp.Compare(filepath.ToSlash(a.File), filepath.ToSlash(b.File)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		if c := cmp.Compare(a.EndLine, b.EndLine); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		return cmp.Compare(a.Message, b.Message)
	})

	for _, f := range sorted {
		if f.OverriddenBy != "" {
			continue
		}
		level := "warning"
		if f.Severity == model.SevBlocker {
			level = "error"
		}
		if !ruleSeen[f.RuleID] {
			ruleSeen[f.RuleID] = true
			helpText := cmp.Or(strings.TrimSpace(f.FixHint), strings.TrimSpace(f.Message), f.RuleID)
			shortText := cmp.Or(strings.TrimSpace(f.Message), f.RuleID)
			if r := []rune(shortText); len(r) > 160 {
				shortText = string(r[:157]) + "..."
			}
			sarifRules = append(sarifRules, map[string]any{
				"id":                   f.RuleID,
				"shortDescription":     map[string]any{"text": shortText},
				"help":                 map[string]any{"text": helpText},
				"defaultConfiguration": map[string]any{"level": level},
				"properties":           map[string]any{"category": f.Category},
			})
		}
		line := max(1, f.Line)
		region := map[string]any{"startLine": line}
		if f.EndLine >= line {
			region["endLine"] = f.EndLine
		}
		fpBase := f.RuleID + "\x00" + filepath.ToSlash(f.File) + "\x00" + strings.TrimSpace(f.Message)
		fpOccCount[fpBase]++
		fpInput := fpBase
		if fpOccCount[fpBase] > 1 {
			fpInput = fmt.Sprintf("%s\x00#%d", fpBase, fpOccCount[fpBase])
		}
		fpSum := sha256.Sum256([]byte(fpInput))
		res := map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]any{"text": f.Message},
			"partialFingerprints": map[string]string{
				"primaryLocationLineHash": hex.EncodeToString(fpSum[:12]),
			},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": encodeSARIFURI(f.File)},
					"region":           region,
				},
			}},
		}
		if f.Fix != nil && f.Fix.StartByte >= 0 && f.Fix.EndByte >= f.Fix.StartByte && (f.Fix.EndByte > f.Fix.StartByte || f.Fix.Replacement != "") {
			fixStart := f.Fix.StartByte
			fixEnd := f.Fix.EndByte
			fixRep := f.Fix.Replacement
			fixFile := filepath.ToSlash(cmp.Or(f.Fix.File, f.File))
			if raw := headRawByPath[fixFile]; len(raw) > 0 && bytes.Contains(raw, []byte("\r\n")) {
				if rs, re, ok := remapLFSpanToRaw(raw, fixStart, fixEnd); ok {
					fixStart, fixEnd = rs, re
					if strings.Contains(fixRep, "\n") && !strings.Contains(fixRep, "\r\n") {
						fixRep = strings.ReplaceAll(fixRep, "\n", "\r\n")
					}
				}
			}
			res["fixes"] = []map[string]any{{
				"description": map[string]any{"text": fmt.Sprintf("Apply deterministic autofix for %s", f.RuleID)},
				"artifactChanges": []map[string]any{{
					"artifactLocation": map[string]any{"uri": encodeSARIFURI(fixFile)},
					"replacements": []map[string]any{{
						"deletedRegion": map[string]any{
							"byteOffset": fixStart,
							"byteLength": fixEnd - fixStart,
						},
						"insertedContent": map[string]any{
							"text": fixRep,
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

func encodeSARIFURI(p string) string {
	sl := filepath.ToSlash(p)
	parts := strings.Split(sl, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func remapLFSpanToRaw(raw []byte, lfStart, lfEnd int) (int, int, bool) {
	m := make([]int, 0, len(raw)+1)
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
			m = append(m, i)
			i++
			continue
		}
		m = append(m, i)
	}
	m = append(m, len(raw))
	if lfStart < 0 || lfEnd < lfStart || lfEnd >= len(m) {
		return 0, 0, false
	}
	return m[lfStart], m[lfEnd], true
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

// GitHubReviewOptions controls optional enrichment and event override for GitHub inline PR reviews.
type GitHubReviewOptions struct {
	EventOverride string  // Optional: "COMMENT" to never emit REQUEST_CHANGES
	Packet        *Packet // Optional: surfaces HumanReviewTier + SurfaceDelta summary in review body
}

// BuildGitHubInlineReviewScoped formats active findings into a GitHub Pull Request Review payload,
// strictly checking right-side diff hunk membership (`addedLinesByPath` with ±3 context lines) so
// GitHub's PR Review API NEVER rejects out-of-hunk lines with HTTP 422!
func BuildGitHubInlineReviewScoped(findings []model.Finding, risk model.RiskSummary, filesChecked int, rawMap map[string][]byte, addedLinesByPath map[string]map[int]bool) GitHubReviewPayload {
	return BuildGitHubInlineReviewWithOptions(findings, risk, filesChecked, rawMap, addedLinesByPath, GitHubReviewOptions{})
}

// BuildGitHubInlineReviewWithOptions builds a GitHub Pull Request Review payload with optional
// HumanReviewTier/SurfaceDelta body enrichment and explicit `--event COMMENT` override.
func BuildGitHubInlineReviewWithOptions(findings []model.Finding, risk model.RiskSummary, filesChecked int, rawMap map[string][]byte, addedLinesByPath map[string]map[int]bool, opts GitHubReviewOptions) GitHubReviewPayload {
	lineInDiffHunk := func(normPath string, line int) bool {
		if addedLinesByPath == nil {
			return true
		}
		lines, ok := addedLinesByPath[normPath]
		if !ok || len(lines) == 0 {
			return false
		}
		// Match exact added/modified line or immediate 3-line unified diff context around a real hunk line.
		for d := -3; d <= 3; d++ {
			if lines[line+d] {
				return true
			}
		}
		return false
	}
	const maxInlineBlockerComments = 10
	const maxOverflowNotes = 15
	blockers := 0
	advisories := 0
	overflowSuppressed := 0
	comments := make([]GitHubReviewComment, 0)
	var outOfDiffNotes []string

	for _, f := range findings {
		if f.OverriddenBy != "" {
			continue
		}
		if f.Severity != model.SevBlocker {
			advisories++
			continue // Wave 5: 0 advisory inline PR comments (advisories stay in summary / SARIF only!)
		}
		blockers++
		normPath := filepath.ToSlash(f.File)
		// Only attach inline comments to Blocker findings whose file AND line are inside the right-side diff hunk (<= 10 per PR).
		_, inRightDiff := rawMap[normPath]
		if normPath == "" || f.Line <= 0 || (rawMap != nil && !inRightDiff) || !lineInDiffHunk(normPath, f.Line) || len(comments) >= maxInlineBlockerComments {
			if len(outOfDiffNotes) < maxOverflowNotes {
				outOfDiffNotes = append(outOfDiffNotes, fmt.Sprintf("- **[BLOCKER] `%s`** `%s:%d` — %s", f.RuleID, normPath, max(1, f.Line), f.Message))
			} else {
				overflowSuppressed++
			}
			continue
		}
		var cb strings.Builder
		fmt.Fprintf(&cb, "**[BLOCKER] `%s`** — %s", f.RuleID, f.Message)
		if f.FixHint != "" {
			fmt.Fprintf(&cb, "\n\n**Fix:** %s", f.FixHint)
		}
		if f.Fix != nil && (f.Fix.File == "" || filepath.ToSlash(f.Fix.File) == normPath) &&
			(f.Fix.Replacement != "" || f.Fix.EndByte > f.Fix.StartByte) && !strings.Contains(f.Fix.Replacement, "```") {
			if sugLine, ok := spliceFixIntoFullLine(rawMap[normPath], f.Fix); ok && !strings.Contains(sugLine, "```") {
				fmt.Fprintf(&cb, "\n\n```suggestion\n%s\n```", sugLine)
			} else if rawMap == nil && f.Fix.Replacement != "" && !strings.Contains(f.Fix.Replacement, "\n") {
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
	switch strings.ToUpper(strings.TrimSpace(opts.EventOverride)) {
	case "COMMENT":
		event = "COMMENT"
	case "REQUEST_CHANGES":
		event = "REQUEST_CHANGES"
	case "APPROVE":
		event = "APPROVE"
	}
	var body strings.Builder
	fmt.Fprintf(&body, "Loup Verification Gate: **%d blocker(s)**, **%d advisory** across %d file(s) (Risk: %s %d/100).",
		blockers, advisories, filesChecked, strings.ToUpper(risk.Tier), risk.Score)
	if opts.Packet != nil {
		if opts.Packet.HumanReviewTier != "" {
			fmt.Fprintf(&body, "\n\n**Human Review Tier:** `%s`", opts.Packet.HumanReviewTier)
			if len(opts.Packet.HumanReviewReasons) > 0 {
				fmt.Fprintf(&body, " (%s)", strings.Join(opts.Packet.HumanReviewReasons, "; "))
			}
		}
		if len(opts.Packet.SurfaceDelta) > 0 {
			limit := min(8, len(opts.Packet.SurfaceDelta))
			body.WriteString("\n\n### External Surface Delta\n")
			for _, d := range opts.Packet.SurfaceDelta[:limit] {
				fmt.Fprintf(&body, "- `%s` **%s** `%s` (`%s`)\n", actionMark(d.Action), d.Kind, d.Name, d.File)
			}
			if len(opts.Packet.SurfaceDelta) > limit {
				fmt.Fprintf(&body, "- _(+%d more surface delta(s))_\n", len(opts.Packet.SurfaceDelta)-limit)
			}
		}
	}
	if len(outOfDiffNotes) > 0 {
		body.WriteString("\n\n### Cross-File / Overflow Blockers\n")
		body.WriteString(strings.Join(outOfDiffNotes, "\n"))
		if overflowSuppressed > 0 {
			fmt.Fprintf(&body, "\n- _(+%d more blocker(s))_", overflowSuppressed)
		}
	}
	return GitHubReviewPayload{
		Event:    event,
		Body:     body.String(),
		Comments: comments,
	}
}

// spliceFixIntoFullLine splices a single-line byte-span TextEdit into its enclosing source line
// so GitHub's full-line suggestion block preserves indentation and surrounding tokens!
// Normalizes CRLF -> LF first to match verify's LF-normalized TextEdit byte offsets.
func spliceFixIntoFullLine(raw []byte, fix *model.TextEdit) (string, bool) {
	if len(raw) == 0 || fix == nil {
		return "", false
	}
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if fix.StartByte < 0 || fix.EndByte > len(norm) || fix.StartByte > fix.EndByte || (fix.StartByte == fix.EndByte && fix.Replacement == "") {
		return "", false
	}
	// Reject multi-line span replacements for single-line suggestion blocks
	if strings.Contains(norm[fix.StartByte:fix.EndByte], "\n") || strings.Contains(fix.Replacement, "\n") {
		return "", false
	}
	lineStart := fix.StartByte
	for lineStart > 0 && norm[lineStart-1] != '\n' {
		lineStart--
	}
	lineEnd := fix.EndByte
	for lineEnd < len(norm) && norm[lineEnd] != '\n' {
		lineEnd++
	}
	return norm[lineStart:fix.StartByte] + fix.Replacement + norm[fix.EndByte:lineEnd], true
}
