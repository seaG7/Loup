package verify

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

var (
	// Explicit `--flag-name` inside quotes (Python argparse, JS commander/yargs, CLI switch cases, etc.)
	explicitDashFlagRe = regexp.MustCompile(`"(--[a-z][a-z0-9-]{2,32})"`)
	// Go stdlib flag registrations: flag.Bool("name", ...), fs.StringVar(&x, "name", ...)
	goFlagRegRe = regexp.MustCompile(`\b(?:flag|fs)\.(?:Bool|String|Int|Int64|Uint|Uint64|Float64|Duration|Var)(?:Var)?\(\s*(?:[^,"]+,\s*)?"([a-z][a-z0-9-]{2,32})"`)
	// Rust clap attribute: #[arg(long = "name")]
	rustClapLongRe = regexp.MustCompile(`\blong\s*=\s*"([a-z][a-z0-9-]{2,32})"`)
)

// CheckKBIntegrity validates active KB notes (status: active) against the working tree & diff.
func CheckKBIntegrity(notes []model.KBNote, files []*astcore.FileFacts, workingFiles []string, pairs []FilePair) []model.Finding {
	return checkKBIntegritySnapshot(context.Background(), nil, "", nil, notes, files, workingFiles, pairs)
}

func checkKBIntegritySnapshot(
	ctx context.Context,
	repo *gitrepo.Repo,
	headRef string,
	parser astcore.Parser,
	notes []model.KBNote,
	files []*astcore.FileFacts,
	snapshotFiles []string,
	pairs []FilePair,
) []model.Finding {
	if len(notes) == 0 {
		return nil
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
	for _, n := range notes {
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

	var findings []model.Finding
	seenActiveIDs := make(map[string]string)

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
					Line:         1,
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
					findings = append(findings, model.Finding{
						RuleID:   "KB_BROKEN_PATH_LINK",
						Category: "doc-integrity",
						Severity: model.SevBlocker,
						File:     n.File,
						Line:     1,
						Message:  fmt.Sprintf("Active KB note %q references missing path/glob %q", n.ID, pat),
						FixHint:  "Update `applies_to.paths` or mark note `status: deprecated`.",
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
				findings = append(findings, model.Finding{
					RuleID:   "KB_BROKEN_SYMBOL_LINK",
					Category: "doc-integrity",
					Severity: model.SevBlocker,
					File:     n.File,
					Line:     1,
					Message:  fmt.Sprintf("Active KB note %q references missing symbol %q", n.ID, symRef),
					FixHint:  "Update `applies_to.symbols` to the renamed symbol or mark note `status: deprecated`.",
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
						Line:         1,
						Message:      fmt.Sprintf("Linked symbol %q changed signature — review KB note %q for accuracy", symRef, n.ID),
						FixHint:      "Verify the invariant in this KB note still matches the updated signature.",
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
				findings = append(findings, model.Finding{
					RuleID:   "KB_BROKEN_WIKILINK",
					Category: "doc-integrity",
					Severity: model.SevBlocker,
					File:     n.File,
					Line:     1,
					Message:  fmt.Sprintf("Active KB note %q contains broken wikilink [[%s]]", n.ID, wl),
					FixHint:  "Fix the wikilink target or create the referenced note via `loup kb new`.",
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

// extractRemovedCLIFlags returns CLI flags (e.g. `--old-flag`) that appeared in baseBytes
// of a CLI/code file and were completely removed in headBytes (diff-delta -> 0 FP on external CLI flags!).
func extractRemovedCLIFlags(baseBytes, headBytes []byte) []string {
	if len(baseBytes) == 0 {
		return nil
	}
	baseFlags := collectCLIFlagsInCode(baseBytes)
	if len(baseFlags) == 0 {
		return nil
	}
	headFlags := collectCLIFlagsInCode(headBytes)
	var removed []string
	for fl := range baseFlags {
		if !headFlags[fl] {
			removed = append(removed, fl)
		}
	}
	slices.Sort(removed)
	return removed
}

func collectCLIFlagsInCode(raw []byte) map[string]bool {
	s := string(raw)
	out := make(map[string]bool)
	for _, m := range explicitDashFlagRe.FindAllStringSubmatch(s, -1) {
		if len(m) >= 2 {
			out[m[1]] = true
		}
	}
	for _, m := range goFlagRegRe.FindAllStringSubmatch(s, -1) {
		if len(m) >= 2 {
			out["--"+m[1]] = true
		}
	}
	for _, m := range rustClapLongRe.FindAllStringSubmatch(s, -1) {
		if len(m) >= 2 {
			out["--"+m[1]] = true
		}
	}
	return out
}

type docDriftDelta struct {
	deletedFiles  map[string]bool
	deletedSyms   map[string]bool
	deletedCLIs   map[string]bool
	deletedRoutes map[string]bool
	deletedTables map[string]bool
}

func checkDocDrift(ctx context.Context, repo *gitrepo.Repo, headRef string, docSources []string, g *graph.Graph, delta docDriftDelta) []model.Finding {
	survivingSyms := make(map[string]bool)
	survivingRoutes := make(map[string]bool)
	survivingTables := make(map[string]bool)
	// Only consult working-tree graph when checking working tree (headRef == ""); avoids historical contamination!
	if g != nil && headRef == "" {
		for _, n := range g.Nodes {
			switch n.Kind {
			case model.NodeExportedSymbol:
				survivingSyms[n.Name] = true
			case model.NodeRoute:
				survivingRoutes[strings.ToLower(n.Name)] = true
			case model.NodeTable:
				survivingTables[strings.ToLower(n.Name)] = true
			}
		}
	}

	inspectDoc := func(rel string, raw []byte) []model.Finding {
		var out []model.Finding
		raw = gitrepo.NormalizeLF(raw)
		for _, sec := range docindex.ParseMarkdown(rel, raw) {
			for _, refPath := range sec.ReferencedPath {
				if delta.deletedFiles[refPath] {
					out = append(out, model.Finding{
						RuleID:      "DOC_SYMBOL_OR_PATH_DRIFT",
						Category:    "doc-integrity",
						Severity:    model.SevBlocker,
						HardBlocker: true,
						File:        rel,
						Line:        sec.StartLine,
						Message:     fmt.Sprintf("Documentation references deleted/renamed file %q (section %q)", refPath, sec.Heading),
						FixHint:     "Update or remove the stale path reference in the documentation.",
					})
				}
			}
			for _, sym := range sec.ReferencedSyms {
				clean := strings.TrimSuffix(sym, "()")
				if delta.deletedSyms[clean] && !survivingSyms[clean] {
					out = append(out, model.Finding{
						RuleID:      "DOC_SYMBOL_OR_PATH_DRIFT",
						Category:    "doc-integrity",
						Severity:    model.SevBlocker,
						HardBlocker: true,
						File:        rel,
						Line:        sec.StartLine,
						Message:     fmt.Sprintf("Documentation references deleted symbol %q (section %q)", clean, sec.Heading),
						FixHint:     "Update or remove the stale symbol reference in the documentation.",
					})
				}
			}
			for _, cliFlag := range sec.ReferencedCLIs {
				if delta.deletedCLIs[cliFlag] {
					out = append(out, model.Finding{
						RuleID:      "DOC_SYMBOL_OR_PATH_DRIFT",
						Category:    "doc-integrity",
						Severity:    model.SevBlocker,
						HardBlocker: true,
						File:        rel,
						Line:        sec.StartLine,
						Message:     fmt.Sprintf("Documentation references removed CLI flag %q (section %q)", cliFlag, sec.Heading),
						FixHint:     "Update or remove the removed CLI flag from documentation.",
					})
				}
			}
			if len(delta.deletedRoutes) > 0 || len(delta.deletedTables) > 0 {
				// Filter out fenced code blocks AND negative-assertion lines (`removed`, `deprecated`, etc.)!
				activeBody := stripFencesAndNegativeLines(sec.Body)
				for rt := range delta.deletedRoutes {
					if !survivingRoutes[rt] && mentionsBacktickRoute(activeBody, rt) {
						out = append(out, model.Finding{
							RuleID:      "DOC_SYMBOL_OR_PATH_DRIFT",
							Category:    "doc-integrity",
							Severity:    model.SevBlocker,
							HardBlocker: true,
							File:        rel,
							Line:        sec.StartLine,
							Message:     fmt.Sprintf("Documentation references removed route %q (section %q)", rt, sec.Heading),
							FixHint:     "Update or remove the stale route from documentation.",
						})
					}
				}
				for tb := range delta.deletedTables {
					if !survivingTables[tb] && strings.Contains(activeBody, "`"+tb+"`") {
						out = append(out, model.Finding{
							RuleID:      "DOC_SYMBOL_OR_PATH_DRIFT",
							Category:    "doc-integrity",
							Severity:    model.SevBlocker,
							HardBlocker: true,
							File:        rel,
							Line:        sec.StartLine,
							Message:     fmt.Sprintf("Documentation references removed SQL table %q (section %q)", tb, sec.Heading),
							FixHint:     "Update or remove the stale SQL table from documentation.",
						})
					}
				}
			}
		}
		return out
	}

	var findings []model.Finding
	if repo != nil && headRef != "" {
		treeFiles, err := repo.ListTreeFiles(ctx, headRef, "")
		if err != nil {
			return nil
		}
		var mdPaths, specs []string
		for _, rel := range treeFiles {
			if !strings.HasSuffix(strings.ToLower(rel), ".md") || docindex.IsExcludedDocPath(rel) {
				continue
			}
			if len(docSources) > 0 && !rules.MatchAnyGlob(docSources, rel) {
				continue
			}
			mdPaths = append(mdPaths, rel)
			specs = append(specs, headRef+":"+rel)
		}
		blobs, bErr := repo.BatchShowFiles(ctx, specs)
		for _, rel := range mdPaths {
			var raw []byte
			if bErr == nil && blobs != nil {
				raw = blobs[headRef+":"+rel]
			} else {
				raw, _ = repo.ShowFile(ctx, headRef, rel)
			}
			if len(raw) > 0 {
				findings = append(findings, inspectDoc(rel, raw)...)
			}
		}
		return findings
	}

	if repo == nil {
		return nil
	}
	workingFiles, err := repo.ListWorkingFiles(ctx)
	if err == nil {
		for _, rel := range workingFiles {
			if !strings.HasSuffix(strings.ToLower(rel), ".md") || docindex.IsExcludedDocPath(rel) {
				continue
			}
			if len(docSources) > 0 && !rules.MatchAnyGlob(docSources, rel) {
				continue
			}
			if raw, rErr := repo.ReadWorkingFile(rel); rErr == nil {
				findings = append(findings, inspectDoc(rel, raw)...)
			}
		}
	}
	return findings
}

func stripFencesAndNegativeLines(body string) string {
	var b strings.Builder
	inFence := false
	for line := range strings.SplitSeq(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence || docindex.HasNegativeAssertion(line) {
			continue
		}
		b.WriteString(strings.ToLower(line))
		b.WriteByte('\n')
	}
	return b.String()
}

func mentionsBacktickRoute(activeLower, routeLower string) bool {
	if strings.Contains(activeLower, "`"+routeLower+"`") {
		return true
	}
	for _, m := range []string{"get ", "post ", "put ", "delete ", "patch "} {
		if strings.Contains(activeLower, "`"+m+routeLower+"`") {
			return true
		}
	}
	return false
}
