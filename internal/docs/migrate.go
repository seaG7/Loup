package docs

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/model"
)

// MigrateOptions controls `loup docs audit --migrate`.
type MigrateOptions struct {
	Apply         bool // false = dry-run preview (0 writes)
	DropRedundant bool // only delete redundant linter-duplicate sections when explicitly opted in
	Force         bool // allow overwriting existing docs/kb/<domain>.md
}

// MigrateAction describes one proposed or applied section migration/drop.
type MigrateAction struct {
	SourceFile      string `json:"source_file"`
	Heading         string `json:"heading"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	Kind            string `json:"kind"` // extract_kb | drop_redundant
	TargetFile      string `json:"target_file,omitempty"`
	Domain          string `json:"domain,omitempty"`
	RecoveredTokens int    `json:"recovered_tokens"`
	Applied         bool   `json:"applied"`
	SkipReason      string `json:"skip_reason,omitempty"`
}

// MigrateResult summarizes a dry-run or applied migration.
type MigrateResult struct {
	DryRun            bool            `json:"dry_run"`
	Actions           []MigrateAction `json:"actions"`
	RecoveredTokens   int             `json:"recovered_tokens"`
	FilesWritten      []string        `json:"files_written,omitempty"`
}

var (
	migrateBacktickPathRe = regexp.MustCompile("`([A-Za-z0-9_./-]+/[A-Za-z0-9_.-]+)`")
	migrateSanitizeDomRe  = regexp.MustCompile(`[^a-z0-9_-]+`)
)

type rawH2Section struct {
	heading   string
	startLine int // 1-indexed inclusive
	endLine   int // 1-indexed inclusive
	rawLines  []string
	hasAuto   bool
}

// MigrateContextFiles analyzes oversized AGENTS.md / CLAUDE.md files using a raw-line H2 parser
// (preserving preamble and `<!-- loup:auto -->` blocks untouched), proposing or applying safe extractions
// into path-scoped `docs/kb/<domain>.md` notes confined via os.OpenRoot.
func MigrateContextFiles(repoRoot string, activeRules []model.RuleSpec, opts MigrateOptions) (MigrateResult, error) {
	res := MigrateResult{DryRun: !opts.Apply}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return res, err
	}
	defer root.Close()

	redundantByFile := make(map[string]map[int]string)
	for _, hit := range docindex.FindRedundantProse(repoRoot, activeRules) {
		f := filepath.ToSlash(hit.DocFile)
		if redundantByFile[f] == nil {
			redundantByFile[f] = make(map[int]string)
		}
		redundantByFile[f][hit.StartLine] = hit.MatchedID
	}

	candidates := []string{"AGENTS.md", "CLAUDE.md"}
	for _, rel := range candidates {
		raw, rErr := root.ReadFile(rel)
		if rErr != nil || len(raw) == 0 {
			continue
		}
		toks := max(1, len(raw)/4)
		// Only migrate files that exceed the startup ceiling OR have redundant linter sections!
		if toks <= MaxRecommendedAgentTokens && len(redundantByFile[rel]) == 0 {
			continue
		}

		preamble, sections := splitRawH2Sections(string(raw))
		if len(sections) == 0 {
			continue
		}

		var keptBlocks []string
		if len(preamble) > 0 {
			keptBlocks = append(keptBlocks, strings.Join(preamble, "\n"))
		}
		var pointers []string
		fileModified := false
		pendingKB := make(map[string][]rawH2Section)

		for _, sec := range sections {
			body := strings.Join(sec.rawLines, "\n")
			secToks := max(1, len(body)/4)
			// Never touch sections containing `<!-- loup:auto -->` markers!
			if sec.hasAuto {
				keptBlocks = append(keptBlocks, body)
				continue
			}

			// 1. Redundant linter/rule prose (matches both H2 start line AND any nested H3 line inside [startLine..endLine]!)
			matchedID := ""
			for redLine, id := range redundantByFile[rel] {
				if redLine >= sec.startLine && redLine <= sec.endLine {
					matchedID = id
					break
				}
			}
			if matchedID != "" {
				act := MigrateAction{
					SourceFile:      rel,
					Heading:         sec.heading,
					StartLine:       sec.startLine,
					EndLine:         sec.endLine,
					Kind:            "drop_redundant",
					RecoveredTokens: secToks,
				}
				if opts.Apply && opts.DropRedundant {
					act.Applied = true
					fileModified = true
				} else if opts.Apply && !opts.DropRedundant {
					act.SkipReason = "pass --drop-redundant to delete linter-duplicate prose (" + matchedID + ")"
					keptBlocks = append(keptBlocks, body)
				} else {
					act.SkipReason = "requires --drop-redundant (duplicates " + matchedID + ")"
					keptBlocks = append(keptBlocks, body)
				}
				res.Actions = append(res.Actions, act)
				if act.Applied || !opts.Apply {
					res.RecoveredTokens += secToks
				}
				continue
			}

			// 2. Domain-specific section (>=120 tokens, references >=2 paths in one dominant domain)
			if secToks >= 120 {
				if dom, scopeGlob := inferSectionDomain(sec.heading, body); dom != "" {
					targetRel := "docs/kb/" + dom + ".md"
					act := MigrateAction{
						SourceFile:      rel,
						Heading:         sec.heading,
						StartLine:       sec.startLine,
						EndLine:         sec.endLine,
						Kind:            "extract_kb",
						TargetFile:      targetRel,
						Domain:          dom,
						RecoveredTokens: max(0, secToks-15),
					}
					if opts.Apply {
						if _, statErr := root.Stat(targetRel); statErr == nil && !opts.Force {
							act.SkipReason = "target exists (pass --force to overwrite)"
							keptBlocks = append(keptBlocks, body)
						} else {
							act.Applied = true
							fileModified = true
							pendingKB[targetRel] = append(pendingKB[targetRel], sec)
							pointers = append(pointers, fmt.Sprintf("- **%s**: see `%s` (`loup ctx %s`) <!-- scope: %s -->", sec.heading, targetRel, dom, scopeGlob))
						}
					} else {
						keptBlocks = append(keptBlocks, body)
					}
					res.Actions = append(res.Actions, act)
					if act.Applied || !opts.Apply {
						res.RecoveredTokens += act.RecoveredTokens
					}
					continue
				}
			}

			keptBlocks = append(keptBlocks, body)
		}

		if opts.Apply && fileModified {
			if err := root.MkdirAll("docs/kb", 0o755); err != nil {
				return res, err
			}
			var targets []string
			for t := range pendingKB {
				targets = append(targets, t)
			}
			slices.Sort(targets)
			for _, targetRel := range targets {
				secs := pendingKB[targetRel]
				dom := strings.TrimSuffix(filepath.Base(targetRel), ".md")
				// Merge ALL unique inferred scope globs across every section targeting this KB file!
				var scopes []string
				seenScope := make(map[string]bool)
				for _, s := range secs {
					_, sg := inferSectionDomain(s.heading, strings.Join(s.rawLines, "\n"))
					if sg != "" && !seenScope[sg] {
						seenScope[sg] = true
						scopes = append(scopes, sg)
					}
				}
				slices.Sort(scopes)
				title := secs[0].heading
				if title == "" {
					title = dom
				}
				var kb strings.Builder
				fmt.Fprintf(&kb, "---\nid: %s-notes\ntitle: %q\nstatus: active\napplies_to:\n  paths:\n", dom, title)
				for _, sg := range scopes {
					fmt.Fprintf(&kb, "    - %q\n", sg)
				}
				kb.WriteString("---\n\n")
				for i, s := range secs {
					if i > 0 {
						kb.WriteString("\n\n")
					}
					kb.WriteString(strings.Join(s.rawLines, "\n"))
				}
				kb.WriteByte('\n')
				if err := root.WriteFile(targetRel, []byte(kb.String()), 0o644); err != nil {
					return res, err
				}
				res.FilesWritten = append(res.FilesWritten, targetRel)
			}
			if len(pointers) > 0 {
				mergedPointers := false
				for i, blk := range keptBlocks {
					if strings.HasPrefix(strings.TrimSpace(blk), "## On-Demand Domain Notes") {
						keptBlocks[i] = strings.TrimRight(blk, "\n") + "\n" + strings.Join(pointers, "\n")
						mergedPointers = true
						break
					}
				}
				if !mergedPointers {
					keptBlocks = append(keptBlocks, "## On-Demand Domain Notes\n\n"+strings.Join(pointers, "\n"))
				}
			}
			updated := strings.TrimRight(strings.Join(keptBlocks, "\n\n"), "\n") + "\n"
			if err := root.WriteFile(rel, []byte(updated), 0o644); err != nil {
				return res, err
			}
			res.FilesWritten = append(res.FilesWritten, rel)
		}
	}
	return res, nil
}

// FormatText renders a clear summary of dry-run or applied migrations.
func (r MigrateResult) FormatText() string {
	var b strings.Builder
	mode := "DRY-RUN (pass --apply to write)"
	if !r.DryRun {
		mode = "APPLIED"
	}
	fmt.Fprintf(&b, "=== LOUP DOCS MIGRATE [%s] ===\n", mode)
	if len(r.Actions) == 0 {
		b.WriteString("  No oversized domain sections or redundant prose found to migrate.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "  Actions: %d | Recoverable startup tokens: ~%d\n\n", len(r.Actions), r.RecoveredTokens)
	for _, a := range r.Actions {
		status := "PLAN"
		if a.Applied {
			status = "DONE"
		} else if a.SkipReason != "" {
			status = "SKIP"
		}
		if a.TargetFile != "" {
			fmt.Fprintf(&b, "  [%s] %s#L%d-L%d (%q) -> %s (~%d tok)", status, a.SourceFile, a.StartLine, a.EndLine, a.Heading, a.TargetFile, a.RecoveredTokens)
		} else {
			fmt.Fprintf(&b, "  [%s] %s#L%d-L%d (%q) [drop redundant, ~%d tok]", status, a.SourceFile, a.StartLine, a.EndLine, a.Heading, a.RecoveredTokens)
		}
		if a.SkipReason != "" {
			fmt.Fprintf(&b, " — %s", a.SkipReason)
		}
		b.WriteByte('\n')
	}
	if len(r.FilesWritten) > 0 {
		fmt.Fprintf(&b, "\nFiles written (%d): %s\n", len(r.FilesWritten), strings.Join(r.FilesWritten, ", "))
	}
	return b.String()
}

func splitRawH2Sections(text string) (preamble []string, sections []rawH2Section) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	fenceChar := byte(0)
	fenceLen := 0
	curIdx := -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if len(t) >= 3 && (t[0] == '`' || t[0] == '~') {
			run := 0
			for run < len(t) && t[run] == t[0] {
				run++
			}
			if run >= 3 {
				if fenceChar == 0 {
					fenceChar = t[0]
					fenceLen = run
				} else if t[0] == fenceChar && run >= fenceLen && strings.TrimSpace(t[run:]) == "" {
					fenceChar = 0
					fenceLen = 0
				}
			}
		}
		if fenceChar == 0 && strings.HasPrefix(line, "## ") {
			heading := strings.TrimSpace(strings.TrimPrefix(line, "## "))
			sections = append(sections, rawH2Section{
				heading:   heading,
				startLine: i + 1,
				endLine:   i + 1,
				rawLines:  []string{line},
			})
			curIdx = len(sections) - 1
			continue
		}
		if curIdx < 0 {
			preamble = append(preamble, line)
		} else {
			sections[curIdx].rawLines = append(sections[curIdx].rawLines, line)
			sections[curIdx].endLine = i + 1
			if strings.Contains(line, "<!-- loup:auto") {
				sections[curIdx].hasAuto = true
			}
		}
	}
	return preamble, sections
}

func inferSectionDomain(heading, body string) (domain string, scopeGlob string) {
	prefixCounts := make(map[string]int)
	for _, m := range migrateBacktickPathRe.FindAllStringSubmatch(body, -1) {
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(m[1])), "./")
		parts := strings.Split(p, "/")
		if len(parts) < 2 {
			continue
		}
		pref := parts[0]
		if (pref == "internal" || pref == "src" || pref == "packages" || pref == "apps" || pref == "pkg" || pref == "cmd") && len(parts) >= 3 {
			pref = parts[0] + "/" + parts[1]
		}
		prefixCounts[pref]++
	}
	bestPref := ""
	bestCnt := 0
	total := 0
	for pref, cnt := range prefixCounts {
		total += cnt
		if cnt > bestCnt || (cnt == bestCnt && pref < bestPref) {
			bestPref = pref
			bestCnt = cnt
		}
	}
	if bestCnt >= 2 && bestCnt*2 >= total {
		rawDom := filepath.Base(bestPref)
		dom := sanitizeMigrateDomain(rawDom)
		if dom != "" {
			return dom, bestPref + "/**"
		}
	}
	// Fallback: if heading names a clean single domain word and body has >=1 matching path
	if bestCnt >= 1 {
		dom := sanitizeMigrateDomain(heading)
		if dom != "" {
			return dom, bestPref + "/**"
		}
	}
	return "", ""
}

func sanitizeMigrateDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = migrateSanitizeDomRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-_")
	if len(s) > 32 {
		s = strings.Trim(s[:32], "-_")
	}
	if s == "" || s == "." || s == ".." {
		return ""
	}
	if !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9')) {
		return ""
	}
	return s
}
