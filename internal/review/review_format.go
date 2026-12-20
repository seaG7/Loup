package review

import (
	"fmt"
	"strings"
)

// FormatText renders a self-contained, anti-noise review brief with blockers, delivery risk,
// signature diffs, behavioral deltas, PR split suggestions, owners, walkthrough, and blast radius.
func (p *Packet) FormatText() string {
	return p.FormatTextWithBudget(0)
}

// FormatTextWithBudget renders the review packet capped at `budgetTokens` (~4 chars/token; 0 = unlimited).
func (p *Packet) FormatTextWithBudget(budgetTokens int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP COMMIT REVIEW (%d file(s), %d blocker(s), %d advisory) ===\n",
		len(p.Items), len(p.Blockers), p.AdvisoryCount)
	if meta := p.formatHeaderMeta(false); meta != "" {
		fmt.Fprintf(&b, "%s\n", meta)
	}
	if p.BatchWarning != "" {
		fmt.Fprintf(&b, "  [BATCH] %s\n", p.BatchWarning)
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

	if len(p.SurfaceDelta) > 0 {
		b.WriteString("\n[External Surface Delta]\n")
		limit := min(len(p.SurfaceDelta), 25)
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
		limit := min(len(p.BehavioralDeltas), 15)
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
	if budgetTokens > 0 && maxItems > 30 {
		maxItems = 30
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

// FormatMarkdownWithBudget renders GFM review output capped at `budgetTokens` (0 = unlimited).
func (p *Packet) FormatMarkdownWithBudget(budgetTokens int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Loup Commit Review (%d file(s), %d blocker(s), %d advisory)\n\n",
		len(p.Items), len(p.Blockers), p.AdvisoryCount)
	if meta := p.formatHeaderMeta(true); meta != "" {
		b.WriteString(meta + "\n\n")
	}
	if p.BatchWarning != "" {
		fmt.Fprintf(&b, "> **Batch Size Advisory:** %s\n\n", mdEscapeInline(p.BatchWarning))
	}
	if len(p.SplitSuggestions) > 0 {
		b.WriteString("### Suggested PR Splits\n\n")
		for _, sp := range p.SplitSuggestions[:min(len(p.SplitSuggestions), 5)] {
			fmt.Fprintf(&b, "- **%s** (%d file(s), ~%d LOC) — %s\n", mdEscapeInline(sp.Name), len(sp.Files), sp.LOC, mdEscapeInline(sp.Reason))
		}
		b.WriteByte('\n')
	}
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
	if len(p.Advisories) > 0 {
		b.WriteString("### Algorithmic Review & Advisories\n\n")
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
		b.WriteByte('\n')
	}
	if len(p.Waivers) > 0 {
		b.WriteString("### Waiver & Baseline Audit\n\n| Override | Rule | Location | Message |\n| :--- | :--- | :--- | :--- |\n")
		limit := min(len(p.Waivers), 20)
		for _, w := range p.Waivers[:limit] {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				mdCodeSpan(w.OverriddenBy), mdCodeSpan(w.RuleID), mdCodeSpan(fmt.Sprintf("%s:%d", w.File, w.Line)), mdEscapeCell(w.Message))
		}
		b.WriteByte('\n')
	}
	if len(p.ApplicableKBNotes) > 0 {
		b.WriteString("### Applicable Knowledge Base\n\n")
		for _, n := range p.ApplicableKBNotes {
			fmt.Fprintf(&b, "- **%s** (%s, %s): %s\n", mdEscapeInline(n.Title), mdCodeSpan(n.File), mdCodeSpan(n.ID), mdEscapeInline(n.Summary))
		}
		b.WriteByte('\n')
	}
	if len(p.ProjectMemory) > 0 {
		b.WriteString("### Project Memory\n\n")
		limit := min(len(p.ProjectMemory), 8)
		for _, m := range p.ProjectMemory[:limit] {
			fmt.Fprintf(&b, "- %s\n", mdEscapeInline(m))
		}
		b.WriteByte('\n')
	}
	if len(p.SurfaceDelta) > 0 {
		b.WriteString("### External Surface Delta\n\n| Action | Kind | Symbol | File | Dependents |\n| :---: | :--- | :--- | :--- | :---: |\n")
		limit := min(len(p.SurfaceDelta), 30)
		for _, d := range p.SurfaceDelta[:limit] {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %d |\n",
				mdCodeSpan(actionMark(d.Action)), mdEscapeCell(d.Kind), mdCodeSpan(mdEscapeCell(d.Name)), mdCodeSpan(mdEscapeCell(d.File)), d.Callers)
		}
		b.WriteByte('\n')
	}
	if len(p.BehavioralDeltas) > 0 {
		b.WriteString("### Behavioral Deltas\n\n")
		limit := min(len(p.BehavioralDeltas), 15)
		for _, bd := range p.BehavioralDeltas[:limit] {
			fmt.Fprintf(&b, "- %s (`%s`): %s\n", mdCodeSpan(fmt.Sprintf("%s:%d", bd.File, bd.Line)), mdEscapeInline(bd.Kind), mdEscapeInline(bd.Detail))
		}
		b.WriteByte('\n')
	}
	if len(p.UntouchedCallers) > 0 {
		b.WriteString("### Untouched Callers of Changed Contracts\n\n")
		limit := min(len(p.UntouchedCallers), 10)
		for _, c := range p.UntouchedCallers[:limit] {
			fmt.Fprintf(&b, "- %s\n", mdCodeSpan(c))
		}
		if len(p.UntouchedCallers) > limit {
			fmt.Fprintf(&b, "- _(+%d more untouched callers)_\n", len(p.UntouchedCallers)-limit)
		}
		b.WriteByte('\n')
	}
	if len(p.Items) > 0 {
		var behavioral, mechanical []Item
		for _, it := range p.Items {
			if it.Bucket == BucketMechanical {
				mechanical = append(mechanical, it)
			} else {
				behavioral = append(behavioral, it)
			}
		}
		b.WriteString("### Suggested Reading Order\n\n")
		maxBeh := len(behavioral)
		if budgetTokens > 0 && maxBeh > 30 {
			maxBeh = 30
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
		if len(mechanical) > 0 {
			fmt.Fprintf(&b, "\n<details><summary>Mechanical / Generated Files (%d)</summary>\n\n", len(mechanical))
			for _, it := range mechanical[:min(len(mechanical), 30)] {
				fmt.Fprintf(&b, "- %s — %s\n", mdCodeSpan(it.Path), mdEscapeInline(it.Reason))
			}
			b.WriteString("\n</details>\n")
		}
		b.WriteByte('\n')
	}
	if p.DiffMermaid != "" {
		body := stripOuterCodeFence(strings.TrimSpace(p.DiffMermaid))
		if body != "" {
			fence := mdFenceFor(body)
			b.WriteString("### Diff & Blast Radius\n\n" + fence + "mermaid\n" + body + "\n" + fence + "\n\n")
		}
	}
	if len(p.TestCommands) > 0 {
		body := strings.Join(p.TestCommands, "\n")
		fence := mdFenceFor(body)
		b.WriteString("### Affected Test Commands\n\n" + fence + "bash\n" + body + "\n" + fence + "\n")
	}
	return capReviewOutput(b.String(), budgetTokens)
}

func capReviewOutput(s string, budgetTokens int) string {
	if budgetTokens <= 0 {
		return s
	}
	maxChars := max(1200, budgetTokens*4)
	if len(s) <= maxChars {
		return s
	}
	cut := strings.LastIndexByte(s[:maxChars], '\n')
	if cut < maxChars/2 {
		cut = maxChars
	}
	return s[:cut] + fmt.Sprintf("\n... (review truncated to ~%d token budget; pass --budget 0 for full output)\n", budgetTokens)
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
		if markdown {
			meta = append(meta, fmt.Sprintf("**Delivery Risk:** `%d/10`", p.DeliveryRisk))
		} else {
			meta = append(meta, fmt.Sprintf("Delivery Risk: %d/10", p.DeliveryRisk))
		}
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
	if markdown {
		return strings.Join(meta, " · ")
	}
	return strings.Join(meta, " | ")
}
