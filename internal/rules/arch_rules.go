package rules

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// findImportLine resolves the exact 1-based line number in `fromFile` that imports `firstHopTarget`,
// falling back to 1 when RepoFiles or Graph resolution does not supply a specific import line.
func findImportLine(ctx EvalContext, fromFile, firstHopTarget string) int {
	if fromFile == "" || firstHopTarget == "" || len(ctx.RepoFiles) == 0 {
		return 1
	}
	var ff *astcore.FileFacts
	for _, f := range ctx.RepoFiles {
		if f != nil && filepath.ToSlash(f.Path) == fromFile {
			ff = f
			break
		}
	}
	if ff == nil {
		return 1
	}
	if ctx.Graph != nil {
		for _, imp := range ff.Imports {
			if imp.TypeOnly {
				continue
			}
			for _, resolved := range ctx.Graph.ResolveImportFiles(ff.Path, ff.Lang, imp.Target) {
				if resolved == firstHopTarget && imp.Line > 0 {
					return imp.Line
				}
			}
		}
	}
	// Fallback substring match against target basename/stem
	stem := strings.TrimSuffix(filepath.Base(firstHopTarget), filepath.Ext(firstHopTarget))
	dir := filepath.ToSlash(filepath.Dir(firstHopTarget))
	for _, imp := range ff.Imports {
		if imp.Line <= 0 {
			continue
		}
		if (dir != "." && strings.Contains(imp.Target, dir)) || (stem != "" && strings.Contains(imp.Target, stem)) {
			return imp.Line
		}
	}
	return 1
}

// collectAffectedSources returns ChangedFiles ∪ g.ReverseReachable(ChangedFiles, maxHops-1) (deduplicated, sorted).
// Fixes the classic transitive boundary_deny blind spot when a middle file B changes to import C while A->B already existed!
func collectAffectedSources(g *graph.Graph, changed []string, maxHops int) []string {
	seen := make(map[string]bool, len(changed)*2)
	var out []string
	for _, f := range changed {
		nf := filepath.ToSlash(f)
		if !seen[nf] {
			seen[nf] = true
			out = append(out, nf)
		}
	}
	if g != nil && maxHops > 1 {
		for _, rev := range g.ReverseReachable(out, maxHops-1) {
			nr := filepath.ToSlash(rev)
			if !seen[nr] {
				seen[nr] = true
				out = append(out, nr)
			}
		}
	}
	slices.Sort(out)
	return out
}

func evalBoundaryDeny(r model.RuleSpec, ctx EvalContext) []model.Finding {
	if ctx.Graph == nil && len(r.DenyExternal) == 0 {
		return nil
	}
	hops := cmp.Or(r.MaxHops, 1)
	sources := collectAffectedSources(ctx.Graph, ctx.ChangedFiles, hops)
	factsByPath := make(map[string]*astcore.FileFacts, len(ctx.RepoFiles))
	if len(r.DenyExternal) > 0 {
		for _, ff := range ctx.RepoFiles {
			if ff != nil {
				factsByPath[filepath.ToSlash(ff.Path)] = ff
			}
		}
	}
	var findings []model.Finding
	for _, src := range sources {
		if r.ExcludeTests && (astcore.IsTestFile(src) || astcore.IsTestHelperFile(src)) {
			continue
		}
		if !MatchAnyGlob(r.Scope, src) {
			continue
		}
		if ctx.Graph != nil && len(r.DenyTargets) > 0 {
			chain, ok := ctx.Graph.ReachesTargetPathOpts(src, hops, r.AllowTypeOnly, func(t string) bool {
				return MatchAnyGlob(r.DenyTargets, t)
			})
			if ok && len(chain) >= 2 {
				witness := strings.Join(chain, " -> ")
				line := findImportLine(ctx, src, chain[1])
				findings = append(findings, model.Finding{
					RuleID:         "CUSTOM:" + r.ID,
					Category:       "custom-rule",
					Severity:       r.Severity,
					NoInlineWaiver: r.Severity == model.SevBlocker,
					File:           src,
					Line:           line,
					Message:        cmp.Or(r.Message, fmt.Sprintf("Forbidden dependency %s", witness)),
					Evidence:       witness,
				})
			}
		}
		// Optional deny_external: ban third-party external package imports inside scoped layers!
		if len(r.DenyExternal) > 0 {
			if ff := factsByPath[src]; ff != nil {
				for _, imp := range ff.Imports {
					if r.AllowTypeOnly && imp.TypeOnly {
						continue
					}
					if MatchAnyGlob(r.DenyExternal, imp.Target) {
						findings = append(findings, model.Finding{
							RuleID:         "CUSTOM:" + r.ID,
							Category:       "custom-rule",
							Severity:       r.Severity,
							NoInlineWaiver: r.Severity == model.SevBlocker,
							File:           src,
							Line:           max(1, imp.Line),
							Message:        cmp.Or(r.Message, fmt.Sprintf("Forbidden external package import %q in %s", imp.Target, src)),
							Evidence:       src + " -> " + imp.Target,
						})
					}
				}
			}
		}
	}
	return findings
}

func evalBoundaryAllow(r model.RuleSpec, ctx EvalContext, allAllowScopes []string) []model.Finding {
	if ctx.Graph == nil {
		return nil
	}
	hops := cmp.Or(r.MaxHops, 1)
	sources := collectAffectedSources(ctx.Graph, ctx.ChangedFiles, hops)
	changedSet := make(map[string]bool, len(ctx.ChangedFiles))
	for _, cf := range ctx.ChangedFiles {
		changedSet[filepath.ToSlash(cf)] = true
	}
	var findings []model.Finding
	for _, f := range sources {
		// Restrict boundary_allow checks to graph-indexed source files (never README.md, go.mod, CI YAML!)
		fromID, inGraph := ctx.Graph.FileNodeID(f)
		if !inGraph {
			continue
		}
		if r.ExcludeTests && (astcore.IsTestFile(f) || astcore.IsTestHelperFile(f)) {
			continue
		}
		inScope := MatchAnyGlob(r.Scope, f)
		if !inScope {
			if changedSet[f] && !astcore.IsTestFile(f) && !astcore.IsTestHelperFile(f) &&
				strings.EqualFold(r.UnclaimedModules, "forbid") && !MatchAnyGlob(allAllowScopes, f) && !MatchAnyGlob(r.AllowTargets, f) {
				findings = append(findings, model.Finding{
					RuleID:         "CUSTOM:" + r.ID,
					Category:       "custom-rule",
					Severity:       r.Severity,
					NoInlineWaiver: r.Severity == model.SevBlocker,
					File:           f,
					Line:           1,
					Message:        cmp.Or(r.Message, fmt.Sprintf("Unclaimed module %s is outside declared boundary scopes", f)),
				})
			}
			continue
		}
		if hops > 1 {
			chain, ok := ctx.Graph.ReachesTargetPathOpts(f, hops, r.AllowTypeOnly, func(dep string) bool {
				return !MatchAnyGlob(r.Scope, dep) && !MatchAnyGlob(r.AllowTargets, dep)
			})
			if ok && len(chain) >= 2 {
				witness := strings.Join(chain, " -> ")
				findings = append(findings, model.Finding{
					RuleID:         "CUSTOM:" + r.ID,
					Category:       "custom-rule",
					Severity:       r.Severity,
					NoInlineWaiver: r.Severity == model.SevBlocker,
					File:           f,
					Line:           findImportLine(ctx, f, chain[1]),
					Message:        cmp.Or(r.Message, fmt.Sprintf("Import %s is outside allow_targets", witness)),
					Evidence:       witness,
				})
			}
			continue
		}
		seenDep := make(map[string]bool)
		var deps []string
		for _, e := range ctx.Graph.OutEdges(fromID, 0) {
			if e.Kind != model.EdgeImports && (r.AllowTypeOnly || e.Kind != model.EdgeTypeImports) {
				continue
			}
			if int(e.To) >= len(ctx.Graph.Nodes) || ctx.Graph.Nodes[e.To].Kind != model.NodeFile {
				continue
			}
			dep := filepath.ToSlash(ctx.Graph.Nodes[e.To].File)
			if dep == "" || seenDep[dep] {
				continue
			}
			seenDep[dep] = true
			if MatchAnyGlob(r.Scope, dep) || MatchAnyGlob(r.AllowTargets, dep) {
				continue
			}
			deps = append(deps, dep)
		}
		slices.Sort(deps)
		for _, dep := range deps {
			findings = append(findings, model.Finding{
				RuleID:         "CUSTOM:" + r.ID,
				Category:       "custom-rule",
				Severity:       r.Severity,
				NoInlineWaiver: r.Severity == model.SevBlocker,
				File:           f,
				Line:           findImportLine(ctx, f, dep),
				Message:        cmp.Or(r.Message, fmt.Sprintf("Import %s -> %s is outside allow_targets", f, dep)),
				Evidence:       f + " -> " + dep,
			})
		}
	}
	return findings
}

// evalLayers enforces ordered top-down architectural layers: layer[0] (top) may import layer[1..N],
// but layer[i] MUST NOT import layer[j] where j < i (strictly no upward imports!).
func evalLayers(r model.RuleSpec, ctx EvalContext) []model.Finding {
	if ctx.Graph == nil || len(r.Layers) < 2 {
		return nil
	}
	layerOf := func(f string) int {
		for idx, globs := range r.Layers {
			if MatchAnyGlob(globs, f) {
				return idx
			}
		}
		return -1
	}
	hops := cmp.Or(r.MaxHops, 1)
	sources := collectAffectedSources(ctx.Graph, ctx.ChangedFiles, hops)
	var findings []model.Finding
	for _, src := range sources {
		if r.ExcludeTests && (astcore.IsTestFile(src) || astcore.IsTestHelperFile(src)) {
			continue
		}
		srcLayer := layerOf(src)
		if srcLayer <= 0 {
			continue // top layer (0) or outside declared layers
		}
		chain, ok := ctx.Graph.ReachesTargetPathOpts(src, hops, r.AllowTypeOnly, func(t string) bool {
			tl := layerOf(t)
			return tl >= 0 && tl < srcLayer
		})
		if !ok || len(chain) < 2 {
			continue
		}
		target := chain[len(chain)-1]
		witness := strings.Join(chain, " -> ")
		findings = append(findings, model.Finding{
			RuleID:         "CUSTOM:" + r.ID,
			Category:       "custom-rule",
			Severity:       r.Severity,
			NoInlineWaiver: r.Severity == model.SevBlocker,
			File:           src,
			Line:           findImportLine(ctx, src, chain[1]),
			Message:        cmp.Or(r.Message, fmt.Sprintf("Upward layer violation (L%d -> L%d): %s", srcLayer, layerOf(target), witness)),
			Evidence:       witness,
		})
	}
	return findings
}

// evalIndependence enforces mutual isolation among all globs in r.Modules (module A cannot import module B).
func evalIndependence(r model.RuleSpec, ctx EvalContext) []model.Finding {
	if ctx.Graph == nil || len(r.Modules) < 2 {
		return nil
	}
	moduleOf := func(f string) int {
		for idx, g := range r.Modules {
			if MatchAnyGlob([]string{g}, f) {
				return idx
			}
		}
		return -1
	}
	hops := cmp.Or(r.MaxHops, 1)
	sources := collectAffectedSources(ctx.Graph, ctx.ChangedFiles, hops)
	var findings []model.Finding
	for _, src := range sources {
		if r.ExcludeTests && (astcore.IsTestFile(src) || astcore.IsTestHelperFile(src)) {
			continue
		}
		mIdx := moduleOf(src)
		if mIdx < 0 {
			continue
		}
		chain, ok := ctx.Graph.ReachesTargetPathOpts(src, hops, r.AllowTypeOnly, func(t string) bool {
			tm := moduleOf(t)
			return tm >= 0 && tm != mIdx
		})
		if !ok || len(chain) < 2 {
			continue
		}
		witness := strings.Join(chain, " -> ")
		findings = append(findings, model.Finding{
			RuleID:         "CUSTOM:" + r.ID,
			Category:       "custom-rule",
			Severity:       r.Severity,
			NoInlineWaiver: r.Severity == model.SevBlocker,
			File:           src,
			Line:           findImportLine(ctx, src, chain[1]),
			Message:        cmp.Or(r.Message, fmt.Sprintf("Independent module boundary violated: %s", witness)),
			Evidence:       witness,
		})
	}
	return findings
}

// evalPublicInterface blocks external modules (outside r.Scope) from deep-importing internal files inside r.Scope
// instead of going through declared r.Entrypoints.
func evalPublicInterface(r model.RuleSpec, ctx EvalContext) []model.Finding {
	if ctx.Graph == nil || len(r.Scope) == 0 || len(r.Entrypoints) == 0 {
		return nil
	}
	var findings []model.Finding
	for _, rawF := range ctx.ChangedFiles {
		f := filepath.ToSlash(rawF)
		if r.ExcludeTests && (astcore.IsTestFile(f) || astcore.IsTestHelperFile(f)) {
			continue
		}
		if MatchAnyGlob(r.Scope, f) {
			continue // intra-module imports are allowed
		}
		fromID, ok := ctx.Graph.FileNodeID(f)
		if !ok {
			continue
		}
		isGoFile := strings.HasSuffix(strings.ToLower(f), ".go")
		var deps []string
		seenDep := make(map[string]bool)
		entrypointDirs := make(map[string]bool)
		for _, e := range ctx.Graph.OutEdges(fromID, 0) {
			if e.Kind != model.EdgeImports && (r.AllowTypeOnly || e.Kind != model.EdgeTypeImports) {
				continue
			}
			if int(e.To) >= len(ctx.Graph.Nodes) || ctx.Graph.Nodes[e.To].Kind != model.NodeFile {
				continue
			}
			dep := filepath.ToSlash(ctx.Graph.Nodes[e.To].File)
			if dep == "" || seenDep[dep] {
				continue
			}
			seenDep[dep] = true
			if MatchAnyGlob(r.Scope, dep) {
				if MatchAnyGlob(r.Entrypoints, dep) {
					entrypointDirs[filepath.ToSlash(filepath.Dir(dep))] = true
				} else {
					deps = append(deps, dep)
				}
			}
		}
		if len(deps) == 0 {
			continue
		}
		slices.Sort(deps)
		// For Go files, package-level imports fan out EdgeImports to every .go file in the imported directory.
		// If a non-entrypoint file shares the exact Go package directory of an allowed entrypoint, only flag it
		// when the caller actually references a symbol defined in that file (zero false positives on Go package imports!).
		var symRefFiles map[string]bool
		if isGoFile && len(entrypointDirs) > 0 {
			symRefFiles = collectFileReferencedTargetFiles(ctx.Graph, fromID)
		}
		for _, dep := range deps {
			if isGoFile && entrypointDirs[filepath.ToSlash(filepath.Dir(dep))] {
				if !symRefFiles[dep] {
					continue
				}
			}
			findings = append(findings, model.Finding{
				RuleID:         "CUSTOM:" + r.ID,
				Category:       "custom-rule",
				Severity:       r.Severity,
				NoInlineWaiver: r.Severity == model.SevBlocker,
				File:           f,
				Line:           findImportLine(ctx, f, dep),
				Message:        cmp.Or(r.Message, fmt.Sprintf("Deep import %s -> %s bypasses public_interface entrypoints %v", f, dep, r.Entrypoints)),
				Evidence:       f + " -> " + dep,
			})
		}
	}
	return findings
}

// collectFileReferencedTargetFiles returns all target file paths whose symbols are directly called/extended
// by `fromFileID` or any symbol defined inside `fromFileID`.
func collectFileReferencedTargetFiles(g *graph.Graph, fromFileID uint32) map[string]bool {
	out := make(map[string]bool)
	scan := func(uid uint32) {
		for _, e := range g.OutEdges(uid, 0) {
			if e.Kind != model.EdgeCalls && e.Kind != model.EdgeExtends {
				continue
			}
			if int(e.To) < len(g.Nodes) && g.Nodes[e.To].File != "" {
				out[filepath.ToSlash(g.Nodes[e.To].File)] = true
			}
		}
	}
	scan(fromFileID)
	for _, e := range g.OutEdges(fromFileID, model.EdgeDefines) {
		scan(e.To)
	}
	return out
}
