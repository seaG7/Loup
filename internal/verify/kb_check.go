package verify

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// CheckKBIntegrity validates active KB notes (status: active) against the working tree & diff.
func CheckKBIntegrity(notes []model.KBNote, files []*astcore.FileFacts, workingFiles []string, pairs []FilePair) []model.Finding {
	return checkKBIntegritySnapshot(context.Background(), nil, "", nil, notes, notes, files, workingFiles, pairs)
}

// filterDiffRelevantKBNotes scopes PR-time KB verification to notes modified in the diff
// OR anchored to files/symbols/routes/tables/env touched in the diff so 1 stale note never blocks unrelated PRs.
func filterDiffRelevantKBNotes(notes []model.KBNote, changedPaths []string, pairs []FilePair) []model.KBNote {
	if len(notes) == 0 || len(changedPaths) == 0 {
		return nil
	}
	changedSet := make(map[string]bool, len(changedPaths))
	for _, cp := range changedPaths {
		changedSet[strings.ReplaceAll(filepath.ToSlash(cp), `\`, "/")] = true
	}
	touchedRoutes := make(map[string]bool)
	touchedTables := make(map[string]bool)
	touchedEnv := make(map[string]bool)
	for _, p := range pairs {
		for _, ff := range []*astcore.FileFacts{p.Base, p.Head} {
			if ff == nil {
				continue
			}
			for _, rt := range ff.Routes {
				touchedRoutes[strings.ToLower(strings.TrimSpace(rt.Path))] = true
				touchedRoutes[strings.ToLower(strings.TrimSpace(rt.Method+" "+rt.Path))] = true
			}
			for _, tb := range ff.Tables {
				touchedTables[strings.ToLower(strings.TrimSpace(tb.Name))] = true
			}
			for _, ev := range ff.EnvKeys {
				touchedEnv[ev] = true
			}
		}
	}
	var out []model.KBNote
	for _, n := range notes {
		nf := strings.ReplaceAll(filepath.ToSlash(n.File), `\`, "/")
		if changedSet[nf] {
			out = append(out, n)
			continue
		}
		matched := false
		for _, bl := range n.Backlinks {
			blLow := strings.ToLower(strings.TrimSuffix(strings.ReplaceAll(bl, `\`, "/"), ".md"))
			for cp := range changedSet {
				cpLow := strings.ToLower(strings.TrimSuffix(cp, ".md"))
				if cpLow == blLow || path.Base(cpLow) == blLow {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		for _, ap := range n.AppliesPaths {
			pat := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(ap)), `\`, "/"), "./")
			for cp := range changedSet {
				if cp == pat || strings.HasPrefix(cp, strings.TrimSuffix(pat, "/")+"/") || (strings.ContainsAny(pat, "*?[") && graph.MatchGlobPath(pat, cp)) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			for _, sym := range n.AppliesSyms {
				if fp, _, ok := strings.Cut(sym, "#"); ok {
					cleanFP := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(fp), `\`, "/"), "./")
					if changedSet[cleanFP] {
						matched = true
						break
					}
				}
			}
		}
		if !matched {
			for _, rt := range n.AppliesRoutes {
				if touchedRoutes[strings.ToLower(strings.TrimSpace(rt))] {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, tb := range n.AppliesTables {
				if touchedTables[strings.ToLower(strings.TrimSpace(tb))] {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, ev := range n.AppliesEnv {
				if touchedEnv[strings.TrimSpace(ev)] {
					matched = true
					break
				}
			}
		}
		if matched {
			out = append(out, n)
		}
	}
	return out
}

func checkKBIntegritySnapshot(
	ctx context.Context,
	repo *gitrepo.Repo,
	headRef string,
	parser astcore.Parser,
	notes []model.KBNote,
	allNotes []model.KBNote,
	files []*astcore.FileFacts,
	snapshotFiles []string,
	pairs []FilePair,
) []model.Finding {
	if len(notes) == 0 {
		return nil
	}
	if len(allNotes) == 0 {
		allNotes = notes
	}

	// Build fast indexes of existing snapshot files & markdown targets.
	// When auditing a committed snapshot (headRef != ""), NEVER mix in working-tree `files`!
	fileSet := make(map[string]bool, len(snapshotFiles)+len(files))
	allFiles := make([]string, 0, len(snapshotFiles)+len(files))
	mdTargets := make(map[string]bool)
	addFile := func(p string) {
		p = strings.ReplaceAll(filepath.ToSlash(p), `\`, "/")
		if p == "" || fileSet[p] {
			return
		}
		fileSet[p] = true
		allFiles = append(allFiles, p)
		l := strings.ToLower(p)
		if strings.HasSuffix(l, ".md") {
			mdTargets[l] = true
			mdTargets[strings.TrimSuffix(l, ".md")] = true
			mdTargets[strings.TrimSuffix(path.Base(l), ".md")] = true
		}
	}
	for _, wf := range snapshotFiles {
		addFile(wf)
	}
	if headRef == "" {
		for _, f := range files {
			if f != nil {
				addFile(f.Path)
			}
		}
	}
	for _, n := range allNotes {
		if n.ID != "" {
			mdTargets[strings.ToLower(n.ID)] = true
		}
		addFile(n.File)
	}

	factsByFile := make(map[string]*astcore.FileFacts, len(files))
	if headRef == "" {
		for _, f := range files {
			if f != nil {
				factsByFile[f.Path] = f
			}
		}
	}
	pairByFile := make(map[string]FilePair, len(pairs))
	for _, p := range pairs {
		pairByFile[p.Path] = p
		if p.Head != nil {
			factsByFile[p.Path] = p.Head
		} else {
			delete(factsByFile, p.Path) // Deleted file MUST NOT fall back to stale cache!
		}
	}

	lookupFacts := func(filePart string) *astcore.FileFacts {
		if ff, ok := factsByFile[filePart]; ok {
			return ff
		}
		if headRef != "" && repo != nil && parser != nil && fileSet[filePart] {
			if raw, err := repo.ShowFile(ctx, headRef, filePart); err == nil && len(raw) > 0 {
				if parsed, pErr := parser.ParseFile(filePart, raw); pErr == nil {
					factsByFile[filePart] = parsed
					return parsed
				}
			}
		}
		return nil
	}

	// Build fast repo-wide anchor indexes (routes, SQL tables, env vars) + wikilink candidates for suggestions.
	// SECURITY/PRECISION: In --ci/A..B mode (`headRef != ""`), overlay snapshot files with `pairs` (filtered to `fileSet`)
	// so untouched routes/tables/env vars are preserved; if repo-wide `files` wasn't supplied, skip anchor checks
	// rather than firing false positives against a partial PR-only index!
	indexedRoutes := make(map[string]bool)
	indexedTables := make(map[string]bool)
	indexedEnv := make(map[string]bool)
	var routeList, tableList, envList, mdCandList []string
	haveCompleteRepoFacts := len(files) > 0 || headRef == ""
	if haveCompleteRepoFacts {
		anchorFiles, _ := overlaySnapshotFiles(pairs, files)
		if len(anchorFiles) == 0 && headRef == "" {
			for _, ff := range factsByFile {
				if ff != nil {
					anchorFiles = append(anchorFiles, ff)
				}
			}
		}
		for _, ff := range anchorFiles {
			if ff == nil || (len(fileSet) > 0 && !fileSet[ff.Path]) {
				continue
			}
			for _, rt := range ff.Routes {
				k := strings.ToLower(strings.TrimSpace(rt.Path))
				if k != "" && !indexedRoutes[k] {
					indexedRoutes[k] = true
					routeList = append(routeList, rt.Path)
				}
				full := strings.TrimSpace(rt.Method + " " + rt.Path)
				fullLower := strings.ToLower(full)
				if fullLower != "" && !indexedRoutes[fullLower] {
					indexedRoutes[fullLower] = true
					if rt.Method != "" {
						routeList = append(routeList, full)
					}
				}
			}
			for _, tb := range ff.Tables {
				k := strings.ToLower(strings.TrimSpace(tb.Name))
				if k != "" && !indexedTables[k] {
					indexedTables[k] = true
					tableList = append(tableList, tb.Name)
				}
			}
			for _, ev := range ff.EnvKeys {
				if ev != "" && !indexedEnv[ev] {
					indexedEnv[ev] = true
					envList = append(envList, ev)
				}
			}
		}
	}
	for _, n := range allNotes {
		if n.ID != "" {
			mdCandList = append(mdCandList, n.ID)
		}
	}
	slices.Sort(allFiles)
	slices.Sort(routeList)
	slices.Sort(tableList)
	slices.Sort(envList)
	slices.Sort(mdCandList)

	noteSource := func(n model.KBNote) string {
		if repo != nil && n.File != "" {
			if headRef != "" {
				if raw, err := repo.ShowFile(ctx, headRef, n.File); err == nil && len(raw) > 0 {
					return string(raw)
				}
			} else if raw, err := repo.ReadWorkingFile(n.File); err == nil && len(raw) > 0 {
				return string(raw)
			}
		}
		return n.Body
	}

	var findings []model.Finding
	seenActiveIDs := make(map[string]string)
	checkedFiles := make(map[string]bool, len(notes))
	for _, n := range notes {
		checkedFiles[n.File] = true
	}
	for _, n := range allNotes {
		if !checkedFiles[n.File] && n.Status == "active" && n.ID != "" && n.ParseError == "" {
			idKey := strings.ToLower(n.ID)
			if _, exists := seenActiveIDs[idKey]; !exists {
				seenActiveIDs[idKey] = n.File
			}
		}
	}

	for _, n := range notes {
		// Surface malformed YAML frontmatter in kbDirs immediately (never silently drop `status: deprecated`!).
		if n.ParseError != "" {
			findings = append(findings, model.Finding{
				RuleID:   "KB_YAML_PARSE_ERROR",
				Category: "doc-integrity",
				Severity: model.SevBlocker,
				File:     n.File,
				Line:     1,
				Message:  fmt.Sprintf("KB note %q has invalid YAML frontmatter: %s", n.File, n.ParseError),
				FixHint:  "Fix YAML frontmatter syntax (quote strings containing `#` or `:`).",
			})
			continue
		}
		if strings.ToLower(n.Status) != "active" {
			continue // Archival (docs/adr/), deprecated, superseded notes never fail CI!
		}
		rawNote := noteSource(n)

		// Duplicate ID check across active KB notes
		idKey := strings.ToLower(n.ID)
		if idKey != "" {
			if firstFile, dup := seenActiveIDs[idKey]; dup && firstFile != n.File {
				findings = append(findings, model.Finding{
					RuleID:       "KB_DUPLICATE_ID",
					Category:     "doc-integrity",
					Severity:     model.SevAdvisory,
					AdvisoryOnly: true,
					File:         n.File,
					Line:         findKBFrontmatterLine(rawNote, n.ID),
					Message:      fmt.Sprintf("Duplicate KB note id %q (also defined in %s)", n.ID, firstFile),
					FixHint:      "Assign a unique `id:` in YAML frontmatter or rename the note file.",
				})
			} else {
				seenActiveIDs[idKey] = n.File
			}
		}

		// 1. Check explicit applies_to.paths ONLY (zero-config backtick inference like `application/json` is NEVER a blocker!)
		if n.ExplicitApplies {
			for _, pat := range n.AppliesPaths {
				clean := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(pat)), `\`, "/"), "./")
				if clean == "" {
					continue
				}
				if !kbPathExists(clean, fileSet, allFiles) {
					hint := "Update `applies_to.paths` or mark note `status: deprecated`."
					if sug := closestKBSuggestion(clean, allFiles, true); sug != "" {
						hint = fmt.Sprintf("Did you mean %q? Update `applies_to.paths` or mark note `status: deprecated`.", sug)
					}
					findings = append(findings, model.Finding{
						RuleID:   "KB_BROKEN_PATH_LINK",
						Category: "doc-integrity",
						Severity: model.SevBlocker,
						File:     n.File,
						Line:     findKBFrontmatterLine(rawNote, pat),
						Message:  fmt.Sprintf("Active KB note %q references missing path/glob %q", n.ID, pat),
						FixHint:  hint,
					})
				}
			}
		}

		// 2. Check explicit applies_to.symbols (`file#Symbol`, supports `Type.Method` and unambiguous `Method` in file)
		for _, symRef := range n.AppliesSyms {
			filePart, symPart, hasHash := strings.Cut(strings.TrimSpace(symRef), "#")
			if !hasHash {
				continue // Bare inferred backtick symbol -> handled via diff-delta DOC_SYMBOL_OR_PATH_DRIFT!
			}
			filePart = strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(filePart), `\`, "/"), "./")
			symPart = strings.TrimSuffix(strings.TrimSpace(symPart), "()")
			if filePart == "" || symPart == "" {
				continue
			}
			ff := lookupFacts(filePart)
			if ff == nil || !symbolExistsInFacts(ff, symPart) {
				hint := "Update `applies_to.symbols` to the renamed symbol or mark note `status: deprecated`."
				if ff != nil {
					symNames := make([]string, 0, len(ff.Symbols))
					for _, s := range ff.Symbols {
						symNames = append(symNames, s.Name)
					}
					slices.Sort(symNames)
					if sug := closestKBSuggestion(symPart, symNames, false); sug != "" {
						hint = fmt.Sprintf("Did you mean `%s#%s`? Update `applies_to.symbols` or mark note `status: deprecated`.", filePart, sug)
					}
				} else if sug := closestKBSuggestion(filePart, allFiles, true); sug != "" {
					hint = fmt.Sprintf("File %q not found — did you mean %q?", filePart, sug)
				}
				findings = append(findings, model.Finding{
					RuleID:   "KB_BROKEN_SYMBOL_LINK",
					Category: "doc-integrity",
					Severity: model.SevBlocker,
					File:     n.File,
					Line:     findKBFrontmatterLine(rawNote, symRef),
					Message:  fmt.Sprintf("Active KB note %q references missing symbol %q", n.ID, symRef),
					FixHint:  hint,
				})
				continue
			}
			// 3. Check KB_SIGNATURE_CHANGED (strictly AdvisoryOnly — NEVER promoted to Blocker even under strict!)
			if p, ok := pairByFile[filePart]; ok && p.Base != nil && p.Head != nil {
				if kbSymbolSignatureChanged(p.Base, p.Head, symPart) {
					findings = append(findings, model.Finding{
						RuleID:       "KB_SIGNATURE_CHANGED",
						Category:     "doc-integrity",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         n.File,
						Line:         findKBFrontmatterLine(rawNote, symRef),
						Message:      fmt.Sprintf("Linked symbol %q changed signature — review KB note %q for accuracy", symRef, n.ID),
						FixHint:      "Verify the invariant in this KB note still matches the updated signature.",
					})
				}
			}
		}

		// 3b. Validate explicit applies_to.routes, applies_to.tables, and applies_to.env (advisory, zero false breaks!)
		if n.ExplicitApplies {
			if len(indexedRoutes) > 0 {
				for _, rt := range n.AppliesRoutes {
					clean := strings.ToLower(strings.TrimSpace(rt))
					if clean == "" {
						continue
					}
					_, pathOnly, hasSpace := strings.Cut(clean, " ")
					if !indexedRoutes[clean] && (!hasSpace || !indexedRoutes[strings.TrimSpace(pathOnly)]) {
						hint := "Update `applies_to.routes` or mark note `status: deprecated`."
						sugTarget := rt
						if hasSpace {
							if s := closestKBSuggestion(rt, routeList, false); s != "" {
								hint = fmt.Sprintf("Did you mean %q? %s", s, hint)
							} else if s := closestKBSuggestion(strings.TrimSpace(pathOnly), routeList, false); s != "" {
								hint = fmt.Sprintf("Did you mean %q? %s", s, hint)
							}
						} else if sug := closestKBSuggestion(sugTarget, routeList, false); sug != "" {
							hint = fmt.Sprintf("Did you mean %q? %s", sug, hint)
						}
						findings = append(findings, model.Finding{
							RuleID:       "KB_BROKEN_ROUTE_LINK",
							Category:     "doc-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         n.File,
							Line:         findKBFrontmatterLine(rawNote, rt),
							Message:      fmt.Sprintf("Active KB note %q references unindexed route %q", n.ID, rt),
							FixHint:      hint,
						})
					}
				}
			}
			if len(indexedTables) > 0 {
				for _, tb := range n.AppliesTables {
					clean := strings.ToLower(strings.TrimSpace(tb))
					if clean == "" || indexedTables[clean] {
						continue
					}
					hint := "Update `applies_to.tables` or mark note `status: deprecated`."
					if sug := closestKBSuggestion(tb, tableList, false); sug != "" {
						hint = fmt.Sprintf("Did you mean %q? %s", sug, hint)
					}
					findings = append(findings, model.Finding{
						RuleID:       "KB_BROKEN_TABLE_LINK",
						Category:     "doc-integrity",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         n.File,
						Line:         findKBFrontmatterLine(rawNote, tb),
						Message:      fmt.Sprintf("Active KB note %q references unindexed SQL table %q", n.ID, tb),
						FixHint:      hint,
					})
				}
			}
			if len(indexedEnv) > 0 {
				for _, ev := range n.AppliesEnv {
					clean := strings.TrimSpace(ev)
					if clean == "" || indexedEnv[clean] {
						continue
					}
					hint := "Update `applies_to.env` or mark note `status: deprecated`."
					if sug := closestKBSuggestion(clean, envList, false); sug != "" {
						hint = fmt.Sprintf("Did you mean %q? %s", sug, hint)
					}
					findings = append(findings, model.Finding{
						RuleID:       "KB_BROKEN_ENV_LINK",
						Category:     "doc-integrity",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         n.File,
						Line:         findKBFrontmatterLine(rawNote, ev),
						Message:      fmt.Sprintf("Active KB note %q references unindexed env var %q", n.ID, ev),
						FixHint:      hint,
					})
				}
			}
		}

		// 4. Check [[wikilinks]]
		for _, wl := range n.Links {
			lk := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(strings.ReplaceAll(strings.TrimSpace(wl), `\`, "/"), ".md"), "./"))
			if lk == "" {
				continue
			}
			if !mdTargets[lk] && !mdTargets[slugifyKB(lk)] {
				hint := "Fix the wikilink target or create the referenced note via `loup kb new`."
				if sug := closestKBSuggestion(wl, mdCandList, false); sug != "" {
					hint = fmt.Sprintf("Did you mean [[%s]]? %s", sug, hint)
				}
				findings = append(findings, model.Finding{
					RuleID:   "KB_BROKEN_WIKILINK",
					Category: "doc-integrity",
					Severity: model.SevBlocker,
					File:     n.File,
					Line:     findKBWikilinkLine(rawNote, wl),
					Message:  fmt.Sprintf("Active KB note %q contains broken wikilink [[%s]]", n.ID, wl),
					FixHint:  hint,
				})
			}
		}
	}

	slices.SortFunc(findings, func(a, b model.Finding) int {
		if a.File != b.File {
			return strings.Compare(a.File, b.File)
		}
		if a.RuleID != b.RuleID {
			return strings.Compare(a.RuleID, b.RuleID)
		}
		return strings.Compare(a.Message, b.Message)
	})
	return findings
}

func kbPathExists(pat string, fileSet map[string]bool, allFiles []string) bool {
	if fileSet[pat] {
		return true
	}
	trimmed := strings.TrimSuffix(pat, "/")
	hasGlob := strings.ContainsAny(pat, "*?[")
	for _, f := range allFiles {
		if !hasGlob && (f == trimmed || strings.HasPrefix(f, trimmed+"/")) {
			return true
		}
		if hasGlob && graph.MatchGlobPath(pat, f) {
			return true
		}
	}
	return false
}

// findKBFrontmatterLine locates a YAML frontmatter entry line with value-boundary matching
// so short tokens like `DB` or `id` never match unrelated keys like `id: db-pool`.
func findKBFrontmatterLine(raw, needle string) int {
	if raw == "" || needle == "" {
		return 1
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	start, end := 0, len(lines)
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "---" {
		start = 1
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "---" {
				end = i
				break
			}
		}
	}
	trimmedNeedle := strings.TrimSpace(needle)
	lowerNeedle := strings.ToLower(trimmedNeedle)
	// Pass 1: exact YAML list/scalar value match (e.g. `- DB`, `id: foo`, `["DB"]`).
	for i := start; i < end; i++ {
		if yamlLineContainsToken(lines[i], trimmedNeedle) {
			return i + 1
		}
	}
	// Pass 2: case-insensitive token boundary fallback inside frontmatter.
	for i := start; i < end; i++ {
		if yamlLineContainsToken(strings.ToLower(lines[i]), lowerNeedle) {
			return i + 1
		}
	}
	return 1
}

func yamlLineContainsToken(line, tok string) bool {
	if tok == "" {
		return false
	}
	// Strip YAML key prefix if present (e.g. `id: billing-inv` -> inspect `billing-inv`, `- DB` -> `DB`).
	val := strings.TrimSpace(line)
	if strings.HasPrefix(val, "-") {
		val = strings.TrimSpace(strings.TrimPrefix(val, "-"))
	} else if _, after, ok := strings.Cut(val, ":"); ok && !strings.HasPrefix(val, `"`) && !strings.HasPrefix(val, `'`) {
		val = strings.TrimSpace(after)
	}
	isWord := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
	}
	pos := 0
	for {
		idx := strings.Index(val[pos:], tok)
		if idx < 0 {
			return false
		}
		abs := pos + idx
		leftOK := abs == 0 || !isWord(val[abs-1])
		rightPos := abs + len(tok)
		rightOK := rightPos >= len(val) || !isWord(val[rightPos])
		if leftOK && rightOK {
			return true
		}
		pos = abs + 1
	}
}

// findKBWikilinkLine locates `[[wl]]` in the markdown body outside YAML frontmatter and fenced code blocks.
func findKBWikilinkLine(raw, wl string) int {
	if raw == "" || wl == "" {
		return 1
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	start := 0
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "---" {
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "---" {
				start = i + 1
				break
			}
		}
	}
	needle := strings.ToLower("[[" + strings.TrimSpace(wl))
	inFence := false
	for i := start; i < len(lines); i++ {
		tr := strings.TrimSpace(lines[i])
		if strings.HasPrefix(tr, "```") || strings.HasPrefix(tr, "~~~") {
			inFence = !inFence
			continue
		}
		if !inFence && strings.Contains(strings.ToLower(lines[i]), needle) {
			return i + 1
		}
	}
	return 1
}

// closestKBSuggestion returns the closest candidate deterministically by bounded Levenshtein distance
// (plus best-distance basename match for moved files when pathMode is true).
func closestKBSuggestion(target string, candidates []string, pathMode bool) string {
	if target == "" || len(candidates) == 0 {
		return ""
	}
	lt := strings.ToLower(strings.TrimSpace(target))
	tBase := strings.ToLower(path.Base(lt))
	maxDist := max(2, len(lt)/3)
	best := ""
	bestScore := maxDist + 1

	var bestBaseCand string
	bestBaseDist := 1 << 30
	checkBase := pathMode && strings.ContainsRune(lt, '/') && tBase != "" && tBase != "index.ts" && tBase != "index.js" && tBase != "main.go" && tBase != "__init__.py"

	for _, c := range candidates {
		lc := strings.ToLower(strings.TrimSpace(c))
		if lc == "" || lc == lt {
			continue
		}
		if checkBase && strings.ToLower(path.Base(lc)) == tBase {
			d := boundedLevenshtein(lt, lc, bestBaseDist-1)
			if d < 0 {
				d = absInt(len(lc)-len(lt)) + len(lt)
			}
			if bestBaseCand == "" || d < bestBaseDist || (d == bestBaseDist && c < bestBaseCand) {
				bestBaseDist = d
				bestBaseCand = c
			}
		}
		if absInt(len(lc)-len(lt)) > maxDist {
			continue
		}
		d := boundedLevenshtein(lt, lc, bestScore)
		if d >= 0 && (d < bestScore || (d == bestScore && (best == "" || c < best))) {
			bestScore = d
			best = c
		}
	}
	if best != "" {
		return best
	}
	return bestBaseCand
}

func boundedLevenshtein(a, b string, limit int) int {
	if limit < 0 || absInt(len(a)-len(b)) > limit {
		return -1
	}
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		rowMin := cur[0]
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, min(cur[j-1]+1, prev[j-1]+cost))
			if cur[j] < rowMin {
				rowMin = cur[j]
			}
		}
		if rowMin > limit {
			return -1
		}
		prev, cur = cur, prev
	}
	if prev[len(b)] > limit {
		return -1
	}
	return prev[len(b)]
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// symbolMatchesTarget implements strict symbol matching without substring false negatives:
// - Qualified `Type.Method`: matches exact `s.Name == "Type.Method"` (never bare `func Method()` or `OtherType.Method`!).
// - Unqualified `Method`: matches exact `s.Name == "Method"` OR `strings.HasSuffix(s.Name, ".Method")` (Go receiver methods!).
func symbolMatchesTarget(s astcore.SymbolDecl, target string) bool {
	if strings.ContainsRune(target, '.') {
		return s.Name == target
	}
	return s.Name == target || strings.HasSuffix(s.Name, "."+target)
}

func symbolExistsInFacts(ff *astcore.FileFacts, target string) bool {
	if ff == nil || target == "" {
		return false
	}
	for _, s := range ff.Symbols {
		if symbolMatchesTarget(s, target) {
			return true
		}
	}
	return false
}

func kbSymbolSignatureChanged(base, head *astcore.FileFacts, target string) bool {
	collect := func(ff *astcore.FileFacts) []string {
		var sigs []string
		for _, s := range ff.Symbols {
			if symbolMatchesTarget(s, target) {
				sigs = append(sigs, s.Kind+":"+s.Signature)
			}
		}
		slices.Sort(sigs)
		return sigs
	}
	bSigs := collect(base)
	hSigs := collect(head)
	if len(bSigs) == 0 || len(hSigs) == 0 {
		return false
	}
	return !slices.Equal(bSigs, hSigs)
}

func slugifyKB(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}
