package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/hooks"
)

const maxPivotBriefChars = 1200 // <=300 tokens hard ceiling!

var pivotFileLineRe = regexp.MustCompile(`(?:^|[\s("'])([A-Za-z0-9_./\\-]+\.(?:go|ts|tsx|js|jsx|mjs|cjs|py|rs|java|kt|cs|rb|php|vue|svelte)):\d+`)

// buildStrike3PivotBrief produces a fast (<5ms, fail-open) Layer-8 diagnostic brief on strike >= 3
// combining 1-hop callers from precomputed `jit-index.json` and matching institutional memory records
// so the agent can pivot immediately without blind retry edits or violating Layer 5 DAG isolation!
func buildStrike3PivotBrief(repoRoot, cacheDir string, brief *digest.Brief) string {
	if brief == nil || len(brief.Failures) == 0 {
		return ""
	}
	var failFiles []string
	seen := make(map[string]bool)
	for _, f := range brief.Failures {
		blob := f.Title + "\n" + f.Details
		for _, m := range pivotFileLineRe.FindAllStringSubmatch(blob, -1) {
			if len(m) < 2 {
				continue
			}
			rel := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(m[1])), `\`, "/"), "./")
			if rel != "" && !strings.HasPrefix(rel, "/") && !strings.Contains(rel, "..") && !seen[rel] {
				seen[rel] = true
				failFiles = append(failFiles, rel)
				if len(failFiles) >= 8 {
					break
				}
			}
		}
	}
	if len(failFiles) == 0 {
		return ""
	}

	var callers []string
	seenCaller := make(map[string]bool)
	if cacheDir != "" {
		for _, ff := range failFiles {
			if ent, ok := hooks.LookupJITIndex(cacheDir, ff); ok {
				for _, dep := range ent.Dependents {
					if !seenCaller[dep] {
						seenCaller[dep] = true
						callers = append(callers, dep)
					}
				}
			}
		}
	}
	slices.Sort(callers)
	if len(callers) > 6 {
		callers = callers[:6]
	}

	var memHits []string
	if repoRoot != "" {
		recs := docindex.LoadMemoryRecords(repoRoot)
		for _, r := range recs {
			if r.Status == "superseded" || r.Status == "decayed" {
				continue
			}
			matched := false
			for _, ff := range failFiles {
				if r.Scope != "" && (strings.HasPrefix(ff, strings.TrimSuffix(r.Scope, "/")) || strings.Contains(ff, r.Scope)) {
					matched = true
					break
				}
				for _, anc := range r.Anchors {
					if strings.HasPrefix(anc, ff) {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
			if matched {
				txt := strings.TrimSpace(r.Text)
				if len(txt) > 120 {
					txt = txt[:117] + "..."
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
