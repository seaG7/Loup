package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
)

const (
	maxPivotBriefChars  = 1200 // <=300 tokens hard ceiling!
	maxStrike1MiniChars = 480  // <=120 tokens hard ceiling!
)

// buildBlockerImpactNudge returns a compact 1-line (<=35 tok) reactive nudge when a verification
// blocker touches a file with >= 3 precomputed dependents in jit-index.json.
func buildBlockerImpactNudge(cacheDir string, findings []model.Finding) string {
	if cacheDir == "" {
		return ""
	}
	bestFile := ""
	bestDeps := 0
	for _, f := range findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker || f.File == "" {
			continue
		}
		if ent, ok := hooks.LookupJITIndex(cacheDir, f.File); ok && len(ent.Dependents) >= 3 && len(ent.Dependents) > bestDeps {
			bestDeps = len(ent.Dependents)
			bestFile = f.File
		}
	}
	if bestFile == "" {
		return ""
	}
	return fmt.Sprintf("  nudge: %d dependents -> loup ctx --impact %s", bestDeps, bestFile)
}

// buildWrapImpactNudge returns a compact 1-line (<=35 tok) reactive nudge for long failed `loup wrap`
// runs when a failing file has >= 3 precomputed dependents (strictly subject to zero-inflation guard).
func buildWrapImpactNudge(cacheDir string, brief *digest.Brief) string {
	if cacheDir == "" || brief == nil || len(brief.Failures) == 0 {
		return ""
	}
	bestFile := ""
	bestDeps := 0
	for _, ff := range extractFailureFiles(brief, 4) {
		if ent, ok := hooks.LookupJITIndex(cacheDir, ff); ok && len(ent.Dependents) >= 3 && len(ent.Dependents) > bestDeps {
			bestDeps = len(ent.Dependents)
			bestFile = ff
		}
	}
	if bestFile == "" {
		return ""
	}
	return fmt.Sprintf("nudge: %d dependents -> loup ctx --impact %s\n", bestDeps, bestFile)
}

// buildStrike1MiniBrief returns a compact (<=120 tok, <2ms) diagnostic hint on the FIRST failure
// ONLY for non-trivial runtime/assertion/contract failures (skipping syntax/lint typos!) or when
// a pinned project invariant directly matches the failing file.
func buildStrike1MiniBrief(repoRoot, cacheDir string, brief *digest.Brief) string {
	if brief == nil || len(brief.Failures) == 0 {
		return ""
	}
	deepFailure := false
	for _, f := range brief.Failures {
		switch f.FailureClass {
		case model.FailTestAssertion, model.FailContractBreak, model.FailIntegrityBlock:
			deepFailure = true
		}
	}
	failFiles := extractFailureFiles(brief, 4)
	if len(failFiles) == 0 {
		return ""
	}
	jitCallers, sutFiles := hooks.LookupJITCallersAndSUTs(cacheDir, failFiles)
	matchPaths := append(slices.Clone(failFiles), sutFiles...)
	var memHit string
	if repoRoot != "" {
		for _, r := range docindex.SortMemoriesBySpecificity(docindex.LoadMemoryRecords(repoRoot)) {
			if r.Status == "superseded" || r.Status == "decayed" {
				continue
			}
			if matchFailureFileToMemory(matchPaths, r) {
				txt := strings.TrimSpace(r.Text)
				if rs := []rune(txt); len(rs) > 120 {
					txt = string(rs[:117]) + "..."
				}
				memHit = fmt.Sprintf("[%s] %s", r.Kind, txt)
				break
			}
		}
	}
	if !deepFailure && memHit == "" {
		return ""
	}
	var callers []string
	if deepFailure && len(jitCallers) > 0 {
		callers = jitCallers
		if len(callers) > 2 {
			callers = callers[:2]
		}
	}
	if len(callers) == 0 && memHit == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("[HINT]")
	if len(callers) > 0 {
		fmt.Fprintf(&b, " callers: %s", strings.Join(callers, ", "))
	}
	if memHit != "" {
		if len(callers) > 0 {
			b.WriteString(" |")
		}
		fmt.Fprintf(&b, " invariant: %s", memHit)
	}
	b.WriteString("\n")
	out := b.String()
	if rs := []rune(out); len(rs) > maxStrike1MiniChars {
		out = string(rs[:maxStrike1MiniChars-4]) + "...\n"
	}
	return out
}

func extractFailureFiles(brief *digest.Brief, limit int) []string {
	var rawFiles []string
	seen := make(map[string]bool)
	for _, f := range brief.Failures {
		// Scan Snippet first so resolved repo-relative paths precede bare Go basenames in Details!
		blob := f.Snippet + "\n" + f.Title + "\n" + f.Details
		for _, rel := range digest.ExtractFailureFiles(blob, limit*2) {
			if !seen[rel] {
				seen[rel] = true
				rawFiles = append(rawFiles, rel)
			}
		}
	}
	// Drop any bare basename `b` when a full path ending in `/b` is already present!
	hasFullForBase := make(map[string]bool)
	for _, rel := range rawFiles {
		if idx := strings.LastIndexByte(rel, '/'); idx >= 0 {
			hasFullForBase[rel[idx+1:]] = true
		}
	}
	out := make([]string, 0, min(limit, len(rawFiles)))
	for _, rel := range rawFiles {
		if !strings.ContainsRune(rel, '/') && hasFullForBase[rel] {
			continue
		}
		out = append(out, rel)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func matchFailureFileToMemory(failFiles []string, r model.MemoryRecord) bool {
	if docindex.MemoryScopeSpecificity(r.Scope) == 0 && len(r.Anchors) == 0 {
		return false
	}
	for _, ff := range failFiles {
		if r.Scope != "" && docindex.MemoryScopeSpecificity(r.Scope) > 0 && docindex.MemoryScopeMatchesPath(ff, r.Scope) {
			return true
		}
		for _, anc := range r.Anchors {
			filePart, _, _ := strings.Cut(anc, "#")
			if filePart == ff || strings.HasSuffix(filePart, "/"+ff) || strings.HasSuffix(ff, "/"+filePart) {
				return true
			}
		}
	}
	return false
}

// buildStrike3PivotBrief produces a fast (<5ms, fail-open) Layer-8 diagnostic brief on strike >= 3
// combining 1-hop callers from precomputed `jit-index.json` (including test->SUT resolution)
// and matching institutional memory records so the agent can pivot immediately without blind retry edits!
func buildStrike3PivotBrief(repoRoot, cacheDir string, brief *digest.Brief) string {
	if brief == nil || len(brief.Failures) == 0 {
		return ""
	}
	failFiles := extractFailureFiles(brief, 8)
	if len(failFiles) == 0 {
		return ""
	}

	callers, sutFiles := hooks.LookupJITCallersAndSUTs(cacheDir, failFiles)
	if len(callers) > 6 {
		callers = callers[:6]
	}
	matchPaths := append(slices.Clone(failFiles), sutFiles...)

	var memHits []string
	if repoRoot != "" {
		recs := docindex.SortMemoriesBySpecificity(docindex.LoadMemoryRecords(repoRoot))
		for _, r := range recs {
			if r.Status == "superseded" || r.Status == "decayed" {
				continue
			}
			if matchFailureFileToMemory(matchPaths, r) {
				txt := strings.TrimSpace(r.Text)
				if rs := []rune(txt); len(rs) > 120 {
					txt = string(rs[:117]) + "..."
				}
				memHits = append(memHits, fmt.Sprintf("[%s] %s", r.Kind, txt))
				if len(memHits) >= 3 {
					break
				}
			}
		}
	}

	if len(callers) == 0 && len(memHits) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[PIVOT BRIEF]\n")
	if len(callers) > 0 {
		fmt.Fprintf(&b, "  1-hop callers of failing file(s): %s\n", strings.Join(callers, ", "))
	}
	if len(memHits) > 0 {
		b.WriteString("  Relevant project memory/invariants:\n")
		for _, m := range memHits {
			fmt.Fprintf(&b, "    - %s\n", m)
		}
	}
	out := b.String()
	if rs := []rune(out); len(rs) > maxPivotBriefChars {
		out = string(rs[:maxPivotBriefChars-4]) + "...\n"
	}
	return out
}
