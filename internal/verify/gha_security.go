package verify

import (
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

var (
	ghaPRTargetTriggerRe = model.NewLazyRegexp(`(?i)(?:^\s*pull_request_target\s*:|\bon\s*:\s*(?:pull_request_target\b|\[[^\]]*\bpull_request_target\b))`)
	ghaCheckoutUsesRe    = model.NewLazyRegexp(`(?i)^\s*(?:-\s*)?uses\s*:\s*['"]?actions/checkout@`)
	ghaUntrustedPRRefRe  = model.NewLazyRegexp(`(?i)^\s*ref\s*:\s*.*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/)`)
	ghaPermWriteAllRe    = model.NewLazyRegexp(`(?i)^\s*permissions\s*:\s*['"]?write-all['"]?\s*(?:#.*)?$`)
	ghaRunKeyRe          = model.NewLazyRegexp(`^(\s*)(?:-\s*)?run\s*:\s*(.*)$`)
	ghaExprBlockRe       = model.NewLazyRegexp(`\$\{\{([^}]+)\}\}`)
	ghaUntrustedPropRe   = model.NewLazyRegexp(`\bgithub\.(?:head_ref|event\.(?:pull_request\.(?:title|body|head\.(?:ref|label))|issue\.(?:title|body)|comment\.body|review\.body|discussion\.(?:title|body)|commits\[[^\]]*\]\.message|head_commit\.message))\b`)
	ghaPureBoolExprRe    = model.NewLazyRegexp(`(?i)^\s*(?:!\s*)?(?:contains|startsWith|endsWith)\s*\(`)
)

func isGitHubWorkflowPath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	if !strings.HasPrefix(p, ".github/workflows/") {
		return false
	}
	return strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")
}

func ghaLineHasUntrustedExpr(line string) bool {
	for _, m := range ghaExprBlockRe.FindAllStringSubmatch(line, -1) {
		if len(m) < 2 {
			continue
		}
		expr := strings.TrimSpace(m[1])
		if ghaPureBoolExprRe.MatchString(expr) {
			continue
		}
		if ghaUntrustedPropRe.MatchString(expr) {
			return true
		}
	}
	return false
}

// CheckGitHubActionsSecurity runs 3 high-precision Blocker rules on `.github/workflows/*.yml|*.yaml`
// (EFPR < 1%, diff-scoped to newly added lines):
//  1. GHA_PR_TARGET_CHECKOUT: `pull_request_target` + `actions/checkout` with untrusted PR head ref
//  2. GHA_PERMISSIONS_WRITE_ALL: `permissions: write-all`
//  3. GHA_SCRIPT_INJECTION: untrusted `${{ github.event.pull_request.title/body/head.ref/... }}` inside `run:`
func CheckGitHubActionsSecurity(relPath string, baseBytes, headBytes []byte) []model.Finding {
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	return CheckGitHubActionsSecurityWithAdded(relPath, headNorm, diffAddedLines(baseNorm, headNorm))
}

func CheckGitHubActionsSecurityWithAdded(relPath, headNorm string, added map[int]string) []model.Finding {
	if !isGitHubWorkflowPath(relPath) || headNorm == "" || len(added) == 0 {
		return nil
	}
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	lines := strings.Split(headNorm, "\n")

	hasPRTarget := false
	prTargetAdded := false
	for i, raw := range lines {
		code := stripLineCommentsPreservingStrings(raw, true, false)
		if ghaPRTargetTriggerRe.MatchString(code) {
			hasPRTarget = true
			if _, ok := added[i+1]; ok {
				prTargetAdded = true
			}
		}
	}

	var findings []model.Finding
	inRunBlock := false
	runIndent := -1

	// Track per-step checkout state regardless of key order (`with:` before `uses:` or intervening `id:`/`if:`!)
	stepActive := false
	stepIndent := -1
	stepUsesCheckout := false
	stepUsesAdded := false
	stepUntrustedRefLine := 0
	stepRefAdded := false

	flushStep := func() {
		if hasPRTarget && stepActive && stepUsesCheckout && stepUntrustedRefLine > 0 && (stepRefAdded || stepUsesAdded || prTargetAdded) {
			findings = append(findings, model.Finding{
				RuleID:         "GHA_PR_TARGET_CHECKOUT",
				Category:       "agent-sec",
				Severity:       model.SevBlocker,
				HardBlocker:    true,
				NoInlineWaiver: true,
				File:           relPath,
				Line:           stepUntrustedRefLine,
				Message:        "Workflow uses `pull_request_target` and checks out untrusted PR head code (pwn-request RCE)",
				FixHint:        "Switch to `pull_request`, or avoid checking out/executing untrusted PR head refs with write secrets.",
			})
		}
		stepActive = false
		stepIndent = -1
		stepUsesCheckout = false
		stepUsesAdded = false
		stepUntrustedRefLine = 0
		stepRefAdded = false
	}

	for i, raw := range lines {
		ln := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		code := stripLineCommentsPreservingStrings(raw, true, false)

		// Track multiline `run: |`, `run: >`, or plain `run:\n  ...` block scope
		if inRunBlock && indent <= runIndent {
			inRunBlock = false
			runIndent = -1
		}

		// Track YAML step item boundaries (`- ...`) outside `run:` blocks!
		if !inRunBlock {
			isListItem := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
			if stepActive && (indent < stepIndent || (isListItem && indent <= stepIndent)) {
				flushStep()
			}
			if isListItem && !stepActive {
				stepActive = true
				stepIndent = indent
			}
		}

		// Rule 2: permissions: write-all (on added lines)
		if _, ok := added[ln]; ok && !inRunBlock && ghaPermWriteAllRe.MatchString(code) {
			findings = append(findings, model.Finding{
				RuleID:      "GHA_PERMISSIONS_WRITE_ALL",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        relPath,
				Line:        ln,
				Message:     "GitHub Actions workflow grants overly broad `permissions: write-all`",
				FixHint:     "Scope `permissions:` to the minimum required read/write scopes (e.g. `contents: read`).",
			})
		}

		// Rule 1: pull_request_target + actions/checkout checking out untrusted PR head
		if hasPRTarget && !inRunBlock {
			if ghaCheckoutUsesRe.MatchString(code) {
				if !stepActive {
					stepActive = true
					stepIndent = indent
				}
				stepUsesCheckout = true
				if _, ok := added[ln]; ok {
					stepUsesAdded = true
				}
			} else if stepActive && ghaUntrustedPRRefRe.MatchString(code) {
				stepUntrustedRefLine = ln
				if _, ok := added[ln]; ok {
					stepRefAdded = true
				}
			}
		}

		// Rule 3: Untrusted GitHub expression interpolated directly inside `run:` shell script
		if !inRunBlock {
			if m := ghaRunKeyRe.FindStringSubmatch(code); len(m) >= 3 {
				val := strings.TrimSpace(m[2])
				if val == "" || strings.HasPrefix(val, "|") || strings.HasPrefix(val, ">") {
					inRunBlock = true
					runIndent = indent
				} else if _, ok := added[ln]; ok && ghaLineHasUntrustedExpr(val) {
					findings = append(findings, model.Finding{
						RuleID:      "GHA_SCRIPT_INJECTION",
						Category:    "agent-sec",
						Severity:    model.SevBlocker,
						HardBlocker: true,
						File:        relPath,
						Line:        ln,
						Message:     "Untrusted GitHub event expression interpolated directly into `run:` shell command",
						FixHint:     "Pass the expression via an intermediate `env:` variable and reference `\"$VAR\"` inside `run:`.",
					})
				}
			}
		} else {
			if _, ok := added[ln]; ok && ghaLineHasUntrustedExpr(raw) {
				findings = append(findings, model.Finding{
					RuleID:      "GHA_SCRIPT_INJECTION",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        relPath,
					Line:        ln,
					Message:     "Untrusted GitHub event expression interpolated directly into `run:` shell block",
					FixHint:     "Pass the expression via an intermediate `env:` variable and reference `\"$VAR\"` inside `run:`.",
				})
			}
		}
	}
	flushStep()
	return findings
}
