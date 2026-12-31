package review

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// FormatAgentWithBudget renders an ultra-compact agent-ready review summary (verdict, blockers,
// top risky files, contract deltas, untouched callers, and scope scatter) capped to `budgetTokens`.
func (p *Packet) FormatAgentWithBudget(budgetTokens int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "REVIEW %s | files=%d blockers=%d advisories=%d risk=%s(%d)\n",
		p.verdictLabel(), len(p.Items), len(p.Blockers), p.AdvisoryCount, strings.ToUpper(p.Risk.Tier), p.Risk.Score)
	if len(p.Blockers) > 0 {
		for _, f := range p.Blockers[:min(len(p.Blockers), 10)] {
			fmt.Fprintf(&b, "BLOCKER %s %s:%d | %s\n", f.RuleID, f.File, f.Line, f.Message)
		}
		if len(p.Blockers) > 10 {
			fmt.Fprintf(&b, "... +%d more blockers\n", len(p.Blockers)-10)
		}
	}
	if len(p.SurfaceDelta) > 0 {
		var sd []string
		for _, d := range p.SurfaceDelta[:min(len(p.SurfaceDelta), 6)] {
			sd = append(sd, fmt.Sprintf("%s%s(%s)", actionMark(d.Action), d.Name, d.File))
		}
		fmt.Fprintf(&b, "SURFACE: %s\n", strings.Join(sd, ", "))
	}
	if len(p.UntouchedCallers) > 0 {
		shown := p.UntouchedCallers[:min(len(p.UntouchedCallers), 6)]
		fmt.Fprintf(&b, "UNTOUCHED_CALLERS: %s\n", strings.Join(shown, ", "))
	}
	if len(p.ScopeScatter) >= 2 {
		fmt.Fprintf(&b, "SCATTER: %d domains (%s)\n", len(p.ScopeScatter), strings.Join(p.ScopeScatter[:min(len(p.ScopeScatter), 6)], ", "))
	}
	if len(p.UntestedProdFiles) > 0 {
		fmt.Fprintf(&b, "UNTESTED: %s\n", strings.Join(p.UntestedProdFiles[:min(len(p.UntestedProdFiles), 5)], ", "))
	}
	if p.SuppressionPressure > 0 || p.SnapshotUpdates > 0 || len(p.Rework14dFiles) > 0 || len(p.WorktreeCollisions) > 0 {
		var sigs []string
		if p.SuppressionPressure > 0 {
			sigs = append(sigs, fmt.Sprintf("suppressions=%d", p.SuppressionPressure))
		}
		if p.SnapshotUpdates > 0 {
			sigs = append(sigs, fmt.Sprintf("snapshots=%d", p.SnapshotUpdates))
		}
		if len(p.Rework14dFiles) > 0 {
			sigs = append(sigs, fmt.Sprintf("rework14d=%d", len(p.Rework14dFiles)))
		}
		if len(p.WorktreeCollisions) > 0 {
			sigs = append(sigs, fmt.Sprintf("worktree_collisions=%d", len(p.WorktreeCollisions)))
		}
		fmt.Fprintf(&b, "SIGNALS: %s\n", strings.Join(sigs, " | "))
	}
	if len(p.Items) > 0 {
		fmt.Fprintf(&b, "ORDER:")
		for _, it := range p.Items[:min(len(p.Items), 8)] {
			fmt.Fprintf(&b, " [%s]%s", it.Bucket, it.Path)
		}
		if len(p.Items) > 8 {
			fmt.Fprintf(&b, " (+%d)", len(p.Items)-8)
		}
		b.WriteByte('\n')
	}
	out := b.String()
	if budgetTokens > 0 && len(out) > budgetTokens*4 {
		cut := budgetTokens * 4
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		if nl := strings.LastIndexByte(out[:cut], '\n'); nl > cut/2 {
			cut = nl
		}
		out = out[:cut] + "\n... (truncated)\n"
	}
	return out
}

// FormatText renders a self-contained, anti-noise review brief with blockers, delivery risk,
// signature diffs, behavioral deltas, PR split suggestions, owners, walkthrough, and blast radius.
func (p *Packet) FormatText() string {
	return p.FormatTextWithBudget(0)
}

func (p *Packet) formatReviewSignalsLine() string {
	var parts []string
	if len(p.ScopeScatter) >= 2 {
		parts = append(parts, fmt.Sprintf("Scope Scatter: %d domains (%s)", len(p.ScopeScatter), strings.Join(p.ScopeScatter[:min(len(p.ScopeScatter), 5)], ", ")))
	}
	if p.SuppressionPressure > 0 {
		parts = append(parts, fmt.Sprintf("SuppressionPressure=%d", p.SuppressionPressure))
	}
	if p.SnapshotUpdates > 0 {
		parts = append(parts, fmt.Sprintf("Snapshots=%d", p.SnapshotUpdates))
	}
	if len(p.UntestedProdFiles) > 0 {
		parts = append(parts, fmt.Sprintf("Untested prod=%d (%s)", len(p.UntestedProdFiles), strings.Join(p.UntestedProdFiles[:min(len(p.UntestedProdFiles), 3)], ", ")))
	}
	if len(p.Rework14dFiles) > 0 {
		parts = append(parts, fmt.Sprintf("14d rework=%d (%s)", len(p.Rework14dFiles), strings.Join(p.Rework14dFiles[:min(len(p.Rework14dFiles), 3)], ", ")))
	}
	if len(p.WorktreeCollisions) > 0 {
		parts = append(parts, fmt.Sprintf("Worktree collisions=%d", len(p.WorktreeCollisions)))
	}
	return strings.Join(parts, " | ")
}

// FormatTextWithBudget renders the review packet capped at `budgetTokens` (~4 chars/token; 0 = unlimited).
func (p *Packet) FormatTextWithBudget(budgetTokens int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP COMMIT REVIEW: %s (%d file(s), %d blocker(s), %d advisory) ===\n",
		p.verdictLabel(), len(p.Items), len(p.Blockers), p.AdvisoryCount)
	if meta := p.formatHeaderMeta(false); meta != "" {
		fmt.Fprintf(&b, "%s\n", meta)
	}
	if p.BatchWarning != "" {
		fmt.Fprintf(&b, "  [BATCH] %s\n", p.BatchWarning)
	}
	if sigLine := p.formatReviewSignalsLine(); sigLine != "" {
		fmt.Fprintf(&b, "  [SIGNALS] %s\n", sigLine)
	}
	if len(p.SplitSuggestions) > 0 {
		b.WriteString("\n[Suggested PR Splits]\n")
		for _, sp := range p.SplitSuggestions[:min(len(p.SplitSuggestions), 5)] {
			fmt.Fprintf(&b, "  - %s (%d file(s), ~%d LOC) — %s\n", sp.Name, len(sp.Files), sp.LOC, sp.Reason)
		}
	}

	if len(p.Blockers) > 0 {
		b.WriteString("\n[Verification Blockers — Fix Before Merge]\n")
		for _, f := range p.Blockers {
			fmt.Fprintf(&b, "  [BLOCKER] %s  %s:%d — %s\n", f.RuleID, f.File, f.Line, f.Message)
			if f.FixHint != "" {
				fmt.Fprintf(&b, "    fix: %s\n", f.FixHint)
			}
		}
	}

	if len(p.SurfaceDelta) > 0 {
		b.WriteString("\n[External Surface Delta]\n")
		limit := min(len(p.SurfaceDelta), 20)
		for _, d := range p.SurfaceDelta[:limit] {
			if d.Callers > 0 {
				fmt.Fprintf(&b, "  %s %-7s %s (%s, %d direct dependents)\n", actionMark(d.Action), d.Kind, d.Name, d.File, d.Callers)
			} else {
				fmt.Fprintf(&b, "  %s %-7s %s (%s)\n", actionMark(d.Action), d.Kind, d.Name, d.File)
			}
			if d.Action == "changed" && (d.BeforeSig != "" || d.AfterSig != "") {
				fmt.Fprintf(&b, "    BEFORE: %s\n    AFTER:  %s\n", d.BeforeSig, d.AfterSig)
			} else if d.Action == "added" && d.AfterSig != "" {
				fmt.Fprintf(&b, "    AFTER:  %s\n", d.AfterSig)
			} else if d.Action == "removed" && d.BeforeSig != "" {
				fmt.Fprintf(&b, "    BEFORE: %s\n", d.BeforeSig)
			}
		}
		if len(p.SurfaceDelta) > limit {
			fmt.Fprintf(&b, "  ... (+%d more surface delta(s))\n", len(p.SurfaceDelta)-limit)
		}
	}

	if len(p.BehavioralDeltas) > 0 {
		b.WriteString("\n[Behavioral Deltas]\n")
		limit := min(len(p.BehavioralDeltas), 10)
		for _, bd := range p.BehavioralDeltas[:limit] {
			fmt.Fprintf(&b, "  - %s:%d [%s] %s\n", bd.File, bd.Line, bd.Kind, bd.Detail)
		}
		if len(p.BehavioralDeltas) > limit {
			fmt.Fprintf(&b, "  ... (+%d more behavioral delta(s))\n", len(p.BehavioralDeltas)-limit)
		}
	}

	if len(p.UntouchedCallers) > 0 {
		limit := min(len(p.UntouchedCallers), 8)
		fmt.Fprintf(&b, "\n[Untouched Callers of Changed Contracts] %s", strings.Join(p.UntouchedCallers[:limit], ", "))
		if len(p.UntouchedCallers) > limit {
			fmt.Fprintf(&b, " (+%d more)", len(p.UntouchedCallers)-limit)
		}
		b.WriteByte('\n')
	}

	b.WriteString("\n[Suggested Review Order]\n")
	maxItems := len(p.Items)
	if budgetTokens > 0 && maxItems > 15 {
		maxItems = 15
	}
	for _, it := range p.Items[:maxItems] {
		ownerSuffix := ""
		if len(it.Owners) > 0 {
			ownerSuffix = " [owners: " + strings.Join(it.Owners, ", ") + "]"
		}
		fmt.Fprintf(&b, "  %-18s %-4s %s — %s%s\n", "["+string(it.Bucket)+"]", it.Kind, it.Path, it.Reason, ownerSuffix)
		if len(it.Walkthrough) > 0 {
			var syms []string
			for _, w := range it.Walkthrough[:min(len(it.Walkthrough), 3)] {
				syms = append(syms, fmt.Sprintf("%s %s", actionMark(w.Action), w.Name))
			}
			if len(it.Walkthrough) > 3 {
				syms = append(syms, fmt.Sprintf("+%d more", len(it.Walkthrough)-3))
			}
			fmt.Fprintf(&b, "    walkthrough: %s\n", strings.Join(syms, ", "))
		}
	}
	if len(p.Items) > maxItems {
		fmt.Fprintf(&b, "  ... (+%d more file(s); pass --budget 0 for full list)\n", len(p.Items)-maxItems)
	}

	if len(p.Advisories) > 0 {
		b.WriteString("\n[Algorithmic Review & Advisories]\n")
		limit := min(len(p.Advisories), 10)
		for _, f := range p.Advisories[:limit] {
			fmt.Fprintf(&b, "  [ADVISORY] %s  %s:%d — %s\n", f.RuleID, f.File, f.Line, f.Message)
		}
		if len(p.Advisories) > limit {
			fmt.Fprintf(&b, "  ... (+%d more advisory finding(s))\n", len(p.Advisories)-limit)
		}
	}

	if len(p.Waivers) > 0 {
		b.WriteString("\n[Waiver & Baseline Audit]\n")
		limit := min(len(p.Waivers), 15)
		for _, w := range p.Waivers[:limit] {
			fmt.Fprintf(&b, "  [%s] %s  %s:%d — %s\n", w.OverriddenBy, w.RuleID, w.File, w.Line, w.Message)
		}
		if len(p.Waivers) > limit {
			fmt.Fprintf(&b, "  ... (+%d more waived/baselined finding(s))\n", len(p.Waivers)-limit)
		}
	}

	if len(p.ApplicableKBNotes) > 0 {
		b.WriteString("\n[Applicable Knowledge Base Invariants]\n")
		limit := min(len(p.ApplicableKBNotes), 5)
		for _, n := range p.ApplicableKBNotes[:limit] {
			if n.Summary != "" {
				fmt.Fprintf(&b, "  - [%s] %s (%s): %s\n", n.ID, n.Title, n.File, n.Summary)
			} else {
				fmt.Fprintf(&b, "  - [%s] %s (%s)\n", n.ID, n.Title, n.File)
			}
		}
	}

	if len(p.ProjectMemory) > 0 {
		b.WriteString("\n[Project Memory]\n")
		limit := min(len(p.ProjectMemory), 8)
		for _, m := range p.ProjectMemory[:limit] {
			fmt.Fprintf(&b, "  - %s\n", m)
		}
	}
	if len(p.SuggestedReviewers) > 0 {
		fmt.Fprintf(&b, "\n[CODEOWNERS] %s\n", strings.Join(p.SuggestedReviewers, ", "))
	}
	if len(p.BlastRadius) > 0 {
		limit := min(len(p.BlastRadius), 5)
		fmt.Fprintf(&b, "\n[Blast Radius] %d module file(s) impacted (top %d by centrality): %s\n",
			len(p.BlastRadius), limit, strings.Join(p.BlastRadius[:limit], ", "))
	}
	if len(p.AffectedTests) > 0 {
		limit := min(len(p.AffectedTests), 6)
		fmt.Fprintf(&b, "\n[Affected Tests] %s", strings.Join(p.AffectedTests[:limit], ", "))
		if len(p.AffectedTests) > limit {
			fmt.Fprintf(&b, " (+%d more)", len(p.AffectedTests)-limit)
		}
		b.WriteByte('\n')
		for _, cmd := range p.TestCommands {
			fmt.Fprintf(&b, "  run: %s\n", cmd)
		}
	}
	return capReviewOutput(b.String(), budgetTokens)
}

// FormatMarkdown renders a GitHub-Flavored Markdown review packet suitable for PR descriptions or $GITHUB_STEP_SUMMARY.
func (p *Packet) FormatMarkdown() string {
	return p.FormatMarkdownWithBudget(0)
}

// FormatMarkdownWithBudget renders a 30-second-scannable GFM review packet capped at `budgetTokens` (0 = unlimited).
// Hierarchy: (1) 1-line Triage/Blockers/LOC/Blast, (2) Blockers + FixHint, (3) External Surface Delta (BEFORE -> AFTER),
// (4) High-Signal Behavioral Deltas, (5) Diff Mermaid, (6) bounded Reading Order + collapsed <details> for Advisories/Mechanical/Waivers.
func (p *Packet) FormatMarkdownWithBudget(budgetTokens int) string {
	var b strings.Builder
	// 1. 1-line Verdict Banner + Triage + Blockers + Behavioral/Mechanical LOC + Blast Radius
	fmt.Fprintf(&b, "## Loup Commit Review: %s (%d file(s), %d blocker(s), %d advisory)\n\n",
		p.verdictLabel(), len(p.Items), len(p.Blockers), p.AdvisoryCount)
	if meta := p.formatHeaderMeta(true); meta != "" {
		b.WriteString(meta + "\n\n")
	}
	if p.BatchWarning != "" {
		fmt.Fprintf(&b, "> **Batch Size Advisory:** %s\n\n", mdEscapeInline(p.BatchWarning))
	}
	if sigLine := p.formatReviewSignalsLine(); sigLine != "" {
		fmt.Fprintf(&b, "> **Review Signals:** %s\n\n", mdEscapeInline(sigLine))
	}

	// 2. Blockers + 1-step FixHint (always visible at top)
	if len(p.Blockers) > 0 {
		b.WriteString("### Verification Blockers\n\n")
		for _, f := range p.Blockers {
			fmt.Fprintf(&b, "- **[BLOCKER] %s** %s — %s\n", mdCodeSpan(f.RuleID), mdCodeSpan(fmt.Sprintf("%s:%d", f.File, f.Line)), mdEscapeInline(f.Message))
			if f.FixHint != "" {
				fmt.Fprintf(&b, "  - _Fix:_ %s\n", mdEscapeInline(f.FixHint))
			}
		}
		b.WriteByte('\n')
	}

	// 3. External Surface Delta with BEFORE -> AFTER signatures
	if len(p.SurfaceDelta) > 0 {
		b.WriteString("### External Surface Delta\n\n| Action | Kind | Symbol | Signature | Dependents |\n| :---: | :--- | :--- | :--- | :---: |\n")
		limit := min(len(p.SurfaceDelta), 20)
		for _, d := range p.SurfaceDelta[:limit] {
			sig := mdCodeSpan(mdEscapeCell(d.File))
			switch {
			case d.Action == "changed" && (d.BeforeSig != "" || d.AfterSig != ""):
				sig = mdCodeSpan(mdEscapeCell(d.BeforeSig)) + " -> " + mdCodeSpan(mdEscapeCell(d.AfterSig))
			case d.Action == "added" && d.AfterSig != "":
				sig = mdCodeSpan(mdEscapeCell(d.AfterSig))
			case d.Action == "removed" && d.BeforeSig != "":
				sig = mdCodeSpan(mdEscapeCell(d.BeforeSig))
			}
			fmt.Fprintf(&b, "| %s | %s | %s (%s) | %s | %d |\n",
				mdCodeSpan(actionMark(d.Action)), mdEscapeCell(d.Kind), mdCodeSpan(mdEscapeCell(d.Name)), mdCodeSpan(mdEscapeCell(d.File)), sig, d.Callers)
		}
		if len(p.SurfaceDelta) > limit {
			fmt.Fprintf(&b, "\n_(+%d more surface delta(s))_\n", len(p.SurfaceDelta)-limit)
		}
		b.WriteByte('\n')
	}

	// 4. High-Signal Behavioral Deltas (+ Untouched Callers if any)
	if len(p.BehavioralDeltas) > 0 {
		b.WriteString("### Behavioral Deltas\n\n")
		limit := min(len(p.BehavioralDeltas), 10)
		for _, bd := range p.BehavioralDeltas[:limit] {
			fmt.Fprintf(&b, "- %s (`%s`): %s\n", mdCodeSpan(fmt.Sprintf("%s:%d", bd.File, bd.Line)), mdEscapeInline(bd.Kind), mdEscapeInline(bd.Detail))
		}
		b.WriteByte('\n')
	}
	if len(p.UntouchedCallers) > 0 {
		limit := min(len(p.UntouchedCallers), 8)
		parts := make([]string, 0, limit)
		for _, c := range p.UntouchedCallers[:limit] {
			parts = append(parts, mdCodeSpan(c))
		}
		extra := ""
		if len(p.UntouchedCallers) > limit {
			extra = fmt.Sprintf(" (+%d more)", len(p.UntouchedCallers)-limit)
		}
		fmt.Fprintf(&b, "**Untouched Callers of Changed Contracts:** %s%s\n\n", strings.Join(parts, ", "), extra)
	}

	// 5. Diff Mermaid
	if p.DiffMermaid != "" {
		body := stripOuterCodeFence(strings.TrimSpace(p.DiffMermaid))
		if body != "" {
			fence := mdFenceFor(body)
			b.WriteString("### Diff & Blast Radius\n\n" + fence + "mermaid\n" + body + "\n" + fence + "\n\n")
		}
	}

	// 6. Bounded Reading Order + PR Splits + Applicable KB
	if len(p.SplitSuggestions) > 0 {
		b.WriteString("### Suggested PR Splits\n\n")
		for _, sp := range p.SplitSuggestions[:min(len(p.SplitSuggestions), 5)] {
			fmt.Fprintf(&b, "- **%s** (%d file(s), ~%d LOC) — %s\n", mdEscapeInline(sp.Name), len(sp.Files), sp.LOC, mdEscapeInline(sp.Reason))
		}
		b.WriteByte('\n')
	}
	var mechanical []Item
	if len(p.Items) > 0 {
		var behavioral []Item
		for _, it := range p.Items {
			if it.Bucket == BucketMechanical {
				mechanical = append(mechanical, it)
			} else {
				behavioral = append(behavioral, it)
			}
		}
		b.WriteString("### Suggested Reading Order\n\n")
		maxBeh := len(behavioral)
		if budgetTokens > 0 && maxBeh > 15 {
			maxBeh = 15
		}
		for _, it := range behavioral[:maxBeh] {
			wt := ""
			if len(it.Walkthrough) > 0 {
				var syms []string
				for _, w := range it.Walkthrough[:min(len(it.Walkthrough), 3)] {
					syms = append(syms, fmt.Sprintf("`%s %s`", actionMark(w.Action), mdEscapeInline(w.Name)))
				}
				wt = " (" + strings.Join(syms, ", ") + ")"
			}
			fmt.Fprintf(&b, "- **[%s]** %s — %s%s\n", mdEscapeInline(string(it.Bucket)), mdCodeSpan(it.Path), mdEscapeInline(it.Reason), wt)
		}
		if len(behavioral) > maxBeh {
			fmt.Fprintf(&b, "- _(+%d more behavioral file(s); pass `--budget 0` for full list)_\n", len(behavioral)-maxBeh)
		}
		b.WriteByte('\n')
	}
	if len(p.ApplicableKBNotes) > 0 {
		b.WriteString("### Applicable Knowledge Base\n\n")
		for _, n := range p.ApplicableKBNotes[:min(len(p.ApplicableKBNotes), 5)] {
			fmt.Fprintf(&b, "- **%s** (%s, %s): %s\n", mdEscapeInline(n.Title), mdCodeSpan(n.File), mdCodeSpan(n.ID), mdEscapeInline(n.Summary))
		}
		b.WriteByte('\n')
	}
	if len(p.ProjectMemory) > 0 {
		b.WriteString("### Project Memory\n\n")
		for _, m := range p.ProjectMemory[:min(len(p.ProjectMemory), 5)] {
			fmt.Fprintf(&b, "- %s\n", mdEscapeInline(m))
		}
		b.WriteByte('\n')
	}
	if len(p.TestCommands) > 0 {
		body := strings.Join(p.TestCommands, "\n")
		fence := mdFenceFor(body)
		b.WriteString("### Affected Test Commands\n\n" + fence + "bash\n" + body + "\n" + fence + "\n\n")
	}

	// Collapsed <details> sections for low-priority noise: Advisories, Mechanical Files, Waivers
	if len(p.Advisories) > 0 {
		fmt.Fprintf(&b, "<details><summary>Advisories (%d)</summary>\n\n", len(p.Advisories))
		limit := min(len(p.Advisories), 15)
		for _, f := range p.Advisories[:limit] {
			fmt.Fprintf(&b, "- **%s** %s — %s\n", mdCodeSpan(f.RuleID), mdCodeSpan(fmt.Sprintf("%s:%d", f.File, f.Line)), mdEscapeInline(f.Message))
			if f.FixHint != "" {
				fmt.Fprintf(&b, "  - _Hint:_ %s\n", mdEscapeInline(f.FixHint))
			}
		}
		if len(p.Advisories) > limit {
			fmt.Fprintf(&b, "- _(+%d more advisory finding(s))_\n", len(p.Advisories)-limit)
		}
		b.WriteString("\n</details>\n\n")
	}
	if len(mechanical) > 0 {
		fmt.Fprintf(&b, "<details><summary>Mechanical / Generated Files (%d)</summary>\n\n", len(mechanical))
		for _, it := range mechanical[:min(len(mechanical), 30)] {
			fmt.Fprintf(&b, "- %s — %s\n", mdCodeSpan(it.Path), mdEscapeInline(it.Reason))
		}
		b.WriteString("\n</details>\n\n")
	}
	if len(p.Waivers) > 0 {
		fmt.Fprintf(&b, "<details><summary>Waiver &amp; Baseline Audit (%d)</summary>\n\n| Override | Rule | Location | Message |\n| :--- | :--- | :--- | :--- |\n", len(p.Waivers))
		limit := min(len(p.Waivers), 20)
		for _, w := range p.Waivers[:limit] {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				mdCodeSpan(w.OverriddenBy), mdCodeSpan(w.RuleID), mdCodeSpan(fmt.Sprintf("%s:%d", w.File, w.Line)), mdEscapeCell(w.Message))
		}
		b.WriteString("\n</details>\n")
	}
	return capMarkdownOutput(b.String(), budgetTokens)
}

func capReviewOutput(s string, budgetTokens int) string {
	if budgetTokens <= 0 {
		return s
	}
	maxChars := max(120, budgetTokens*4)
	if len(s) <= maxChars {
		return s
	}
	cut := strings.LastIndexByte(s[:maxChars], '\n')
	if cut < maxChars/2 {
		cut = snapUTF8Boundary(s, maxChars)
	}
	return s[:cut] + fmt.Sprintf("\n... (review truncated to ~%d token budget; pass --budget 0 for full output)\n", budgetTokens)
}

// CapMarkdownBytes truncates Markdown to at most maxBytes on a UTF-8 + newline boundary
// while closing any open fenced code blocks and `<details>` blocks (safe for $GITHUB_STEP_SUMMARY!).
func CapMarkdownBytes(s string, maxBytes int, notice string) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	reserve := len(notice) + 64
	if maxBytes <= reserve {
		cut := snapUTF8Boundary(s, maxBytes)
		return s[:cut]
	}
	limit := maxBytes - reserve
	if limit >= len(s) {
		return s
	}
	cut := strings.LastIndexByte(s[:limit], '\n')
	if cut < limit/2 {
		cut = snapUTF8Boundary(s, limit)
	}
	head := s[:cut]
	var openFence string
	openDetails := 0
	for line := range strings.SplitSeq(head, "\n") {
		tr := strings.TrimSpace(line)
		if openFence != "" {
			if strings.HasPrefix(tr, openFence) && strings.Trim(tr, "`") == "" {
				openFence = ""
			}
			continue
		}
		if strings.HasPrefix(tr, "```") {
			n := 0
			for n < len(tr) && tr[n] == '`' {
				n++
			}
			openFence = strings.Repeat("`", n)
			continue
		}
		if strings.Contains(tr, "<details>") || strings.Contains(tr, "<details ") {
			openDetails++
		}
		if strings.Contains(tr, "</details>") && openDetails > 0 {
			openDetails--
		}
	}
	var tail strings.Builder
	if openFence != "" {
		tail.WriteString("\n" + openFence)
	}
	for range openDetails {
		tail.WriteString("\n\n</details>")
	}
	tail.WriteString(notice)
	out := head + tail.String()
	if len(out) > maxBytes {
		avail := max(0, maxBytes-tail.Len())
		head = s[:snapUTF8Boundary(s, min(len(head), avail))]
		out = head + tail.String()
		if len(out) > maxBytes {
			return out[:snapUTF8Boundary(out, maxBytes)]
		}
	}
	return out
}

// capMarkdownOutput truncates Markdown to `budgetTokens` while closing any open fenced code block
// and any open <details> block so appended $GITHUB_STEP_SUMMARY output never corrupts GFM rendering.
func capMarkdownOutput(s string, budgetTokens int) string {
	if budgetTokens <= 0 {
		return s
	}
	maxChars := max(120, budgetTokens*4)
	notice := fmt.Sprintf("\n\n_... (review truncated to ~%d token budget; pass `--budget 0` for full output)_\n", budgetTokens)
	return CapMarkdownBytes(s, maxChars, notice)
}

func snapUTF8Boundary(s string, idx int) int {
	if idx >= len(s) {
		return len(s)
	}
	for idx > 0 && !utf8.RuneStart(s[idx]) {
		idx--
	}
	return idx
}

func mdEscapeInline(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(strings.TrimSpace(s))
}

func mdEscapeCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\r\n", " ", "\n", " ", "\r", " ").Replace(strings.TrimSpace(s))
}

func mdCodeSpan(s string) string {
	s = mdEscapeInline(s)
	ticks := mdFenceFor(s)
	if len(ticks) > 3 {
		return ticks + " " + s + " " + ticks
	}
	if strings.ContainsRune(s, '`') {
		return "`` " + s + " ``"
	}
	return "`" + s + "`"
}

func stripOuterCodeFence(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(lines) >= 2 && strings.HasPrefix(strings.TrimSpace(lines[0]), "```") && strings.HasPrefix(strings.TrimSpace(lines[len(lines)-1]), "```") {
		return strings.TrimSpace(strings.Join(lines[1:len(lines)-1], "\n"))
	}
	return s
}

func mdFenceFor(body string) string {
	maxRun := 0
	cur := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	n := max(3, maxRun+1)
	return strings.Repeat("`", n)
}

func (p *Packet) verdictLabel() string {
	if len(p.Blockers) > 0 {
		return "BLOCKED"
	}
	switch p.HumanReviewTier {
	case "recommended":
		return "REVIEW RECOMMENDED"
	case "quick-scan":
		return "QUICK SCAN"
	default:
		return "PASS"
	}
}

func (p *Packet) formatHeaderMeta(markdown bool) string {
	var meta []string
	if p.Risk.Tier != "" {
		if markdown {
			meta = append(meta, fmt.Sprintf("**Risk:** `%s` (%d/100)", strings.ToUpper(p.Risk.Tier), p.Risk.Score))
		} else {
			meta = append(meta, fmt.Sprintf("Risk: %s (%d/100)", strings.ToUpper(p.Risk.Tier), p.Risk.Score))
		}
	}
	if p.DeliveryRisk > 0 {
		dr := fmt.Sprintf("Delivery Risk: %d/10", p.DeliveryRisk)
		if markdown {
			dr = fmt.Sprintf("**Delivery Risk:** `%d/10`", p.DeliveryRisk)
		}
		if len(p.DeliveryRiskReasons) > 0 {
			joined := strings.Join(p.DeliveryRiskReasons, ", ")
			if markdown {
				joined = mdEscapeInline(joined)
			}
			dr += " (" + joined + ")"
		}
		meta = append(meta, dr)
	}
	if p.HumanReviewTier != "" {
		triage := "Triage: " + p.HumanReviewTier
		if markdown {
			triage = fmt.Sprintf("**Triage:** `%s`", p.HumanReviewTier)
		}
		if len(p.HumanReviewReasons) > 0 {
			joined := strings.Join(p.HumanReviewReasons, ", ")
			if markdown {
				joined = mdEscapeInline(joined)
			}
			triage += " (" + joined + ")"
		}
		meta = append(meta, triage)
	}
	if p.BehavioralLOC > 0 || p.MechanicalLOC > 0 {
		if markdown {
			meta = append(meta, fmt.Sprintf("**Behavioral LOC:** %d | **Mechanical LOC:** %d", p.BehavioralLOC, p.MechanicalLOC))
		} else {
			meta = append(meta, fmt.Sprintf("Behavioral LOC: %d | Mechanical LOC: %d", p.BehavioralLOC, p.MechanicalLOC))
		}
	}
	if len(p.BlastRadius) > 0 {
		if markdown {
			meta = append(meta, fmt.Sprintf("**Blast Radius:** %d file(s)", len(p.BlastRadius)))
		} else {
			meta = append(meta, fmt.Sprintf("Blast Radius: %d file(s)", len(p.BlastRadius)))
		}
	}
	if markdown {
		return strings.Join(meta, " · ")
	}
	return strings.Join(meta, " | ")
}
