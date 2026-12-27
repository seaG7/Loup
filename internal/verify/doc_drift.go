package verify

import (
	"context"
	"fmt"
	"path/filepath"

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
	explicitDashFlagRe = model.NewLazyRegexp(`"(--[a-z][a-z0-9-]{2,32})"`)
	// Go stdlib flag registrations: flag.Bool("name", ...), fs.StringVar(&x, "name", ...)
	goFlagRegRe = model.NewLazyRegexp(`\b(?:flag|fs)\.(?:Bool|String|Int|Int64|Uint|Uint64|Float64|Duration|Var)(?:Var)?\(\s*(?:[^,"]+,\s*)?"([a-z][a-z0-9-]{2,32})"`)
	// Rust clap attribute: #[arg(long = "name")]
	rustClapLongRe = model.NewLazyRegexp(`\blong\s*=\s*"([a-z][a-z0-9-]{2,32})"`)
)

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
	// Only extract explicit `"--foo"` strings from files that actually register CLI flags
	// (prevents false DOC_SYMBOL_OR_PATH_DRIFT when removing `--quiet` from an exec.Command call!).
	hasCLIReg := strings.Contains(s, "flag.") || strings.Contains(s, "fs.") ||
		strings.Contains(s, "cobra") || strings.Contains(s, "urfave") ||
		strings.Contains(s, "argparse") || strings.Contains(s, "add_argument") ||
		strings.Contains(s, "click.option") || strings.Contains(s, "commander") ||
		strings.Contains(s, "yargs") || strings.Contains(s, "clap") || strings.Contains(s, "FlagSet")
	if hasCLIReg {
		for _, m := range explicitDashFlagRe.FindAllStringSubmatch(s, -1) {
			if len(m) >= 2 {
				out[m[1]] = true
			}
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

func checkDocDrift(ctx context.Context, repo *gitrepo.Repo, headRef string, docSources []string, g *graph.Graph, pairs []FilePair, repoFiles []*astcore.FileFacts, workingFiles []string, delta docDriftDelta) []model.Finding {
	survivingSyms := make(map[string]bool)
	survivingRoutes := make(map[string]bool)
	survivingTables := make(map[string]bool)

	// Populate surviving symbols/routes/tables from snapshot-consistent headFiles in BOTH local AND --ci modes!
	headFiles, _ := overlaySnapshotFiles(pairs, repoFiles)
	if len(headFiles) > 0 {
		for _, f := range headFiles {
			if f == nil {
				continue
			}
			for _, s := range f.Symbols {
				if s.Exported {
					survivingSyms[s.Name] = true
				}
			}
			for _, rt := range f.Routes {
				rl := strings.ToLower(strings.TrimSpace(rt.Path))
				if rl != "" {
					survivingRoutes[rl] = true
				}
			}
			for _, tbl := range f.Tables {
				tl := strings.ToLower(strings.TrimSpace(tbl.Name))
				if tl != "" {
					survivingTables[tl] = true
				}
			}
		}
	} else if g != nil && headRef == "" {
		for _, n := range g.Nodes {
			switch n.Kind {
			case model.NodeExportedSymbol:
				survivingSyms[n.Name] = true
			case model.NodeRoute:
				rt := strings.ToLower(strings.TrimSpace(n.Name))
				if _, p, ok := strings.Cut(rt, " "); ok {
					rt = strings.TrimSpace(p)
				}
				survivingRoutes[rt] = true
			case model.NodeTable:
				survivingTables[strings.ToLower(n.Name)] = true
			}
		}
	}

	inspectDoc := func(rel string, raw []byte) []model.Finding {
		var out []model.Finding
		raw = gitrepo.NormalizeLF(raw)
		for _, sec := range docindex.ParseMarkdown(rel, raw) {
			// Skip sections whose heading explicitly denotes historical/deprecated/removed content (`## Deprecated`, `## Removed`).
			if docindex.HasNegativeAssertion(sec.Heading) {
				continue
			}
			// Filter out fenced code blocks AND negative-assertion lines (`removed`, `deprecated`, etc.)
			// across ALL drift dimensions (files, symbols, CLI flags, routes, and SQL tables).
			activeBody := stripFencesAndNegativeLines(sec.Body)
			for _, refPath := range sec.ReferencedPath {
				if delta.deletedFiles[refPath] && strings.Contains(activeBody, strings.ToLower(refPath)) {
					out = append(out, model.Finding{
						RuleID:   "DOC_SYMBOL_OR_PATH_DRIFT",
						Category: "doc-integrity",
						Severity: model.SevBlocker,
						File:     rel,
						Line:     sec.StartLine,
						Message:  fmt.Sprintf("Documentation references deleted/renamed file %q (section %q)", refPath, sec.Heading),
						FixHint:  "Update or remove the stale path reference in the documentation.",
					})
				}
			}
			for _, sym := range sec.ReferencedSyms {
				clean := strings.TrimSuffix(sym, "()")
				if delta.deletedSyms[clean] && !survivingSyms[clean] && strings.Contains(activeBody, strings.ToLower(clean)) {
					out = append(out, model.Finding{
						RuleID:   "DOC_SYMBOL_OR_PATH_DRIFT",
						Category: "doc-integrity",
						Severity: model.SevBlocker,
						File:     rel,
						Line:     sec.StartLine,
						Message:  fmt.Sprintf("Documentation references deleted symbol %q (section %q)", clean, sec.Heading),
						FixHint:  "Update or remove the stale symbol reference in the documentation.",
					})
				}
			}
			for _, cliFlag := range sec.ReferencedCLIs {
				if delta.deletedCLIs[cliFlag] && strings.Contains(activeBody, strings.ToLower(cliFlag)) {
					out = append(out, model.Finding{
						RuleID:   "DOC_SYMBOL_OR_PATH_DRIFT",
						Category: "doc-integrity",
						Severity: model.SevBlocker,
						File:     rel,
						Line:     sec.StartLine,
						Message:  fmt.Sprintf("Documentation references removed CLI flag %q (section %q)", cliFlag, sec.Heading),
						FixHint:  "Update or remove the removed CLI flag from documentation.",
					})
				}
			}
			if len(delta.deletedRoutes) > 0 || len(delta.deletedTables) > 0 {
				for rt := range delta.deletedRoutes {
					if !survivingRoutes[rt] && mentionsBacktickRoute(activeBody, rt) {
						out = append(out, model.Finding{
							RuleID:   "DOC_SYMBOL_OR_PATH_DRIFT",
							Category: "doc-integrity",
							Severity: model.SevBlocker,
							File:     rel,
							Line:     sec.StartLine,
							Message:  fmt.Sprintf("Documentation references removed route %q (section %q)", rt, sec.Heading),
							FixHint:  "Update or remove the stale route from documentation.",
						})
					}
				}
				for tb := range delta.deletedTables {
					if !survivingTables[tb] && strings.Contains(activeBody, "`"+tb+"`") {
						out = append(out, model.Finding{
							RuleID:   "DOC_SYMBOL_OR_PATH_DRIFT",
							Category: "doc-integrity",
							Severity: model.SevBlocker,
							File:     rel,
							Line:     sec.StartLine,
							Message:  fmt.Sprintf("Documentation references removed SQL table %q (section %q)", tb, sec.Heading),
							FixHint:  "Update or remove the stale SQL table from documentation.",
						})
					}
				}
			}
		}
		return out
	}

	var findings []model.Finding
	if repo != nil && headRef != "" {
		var treeFiles []string
		var err error
		if headRef == ":0" {
			treeFiles, err = repo.ListIndexFiles(ctx)
		} else {
			treeFiles, err = repo.ListTreeFiles(ctx, headRef, "")
		}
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
	if len(workingFiles) == 0 {
		workingFiles, _ = repo.ListWorkingFiles(ctx)
	}
	var mdPaths []string
	for _, rel := range workingFiles {
		if !strings.HasSuffix(strings.ToLower(rel), ".md") || docindex.IsExcludedDocPath(rel) {
			continue
		}
		if len(docSources) > 0 && !rules.MatchAnyGlob(docSources, rel) {
			continue
		}
		mdPaths = append(mdPaths, rel)
	}
	if len(mdPaths) > 0 {
		rawByPath := repo.ReadWorkingFiles(mdPaths, 2*1024*1024)
		for _, rel := range mdPaths {
			if raw := rawByPath[filepath.ToSlash(rel)]; len(raw) > 0 {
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
