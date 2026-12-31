package main

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/hooks"
	"github.com/seaG7/Loup/internal/model"
)

var (
	goFailTestRe     = model.NewLazyRegexp(`(?m)^\s*--- FAIL:\s+([A-Za-z0-9_./-]+)`)
	goFailPkgLineRe  = model.NewLazyRegexp(`(?m)^FAIL\t(\S+)`)
	pytestFailedRe   = model.NewLazyRegexp(`(?m)^FAILED\s+([^\s]+\.py(?:::\S+)?)`)
	jsFailFileLineRe = model.NewLazyRegexp(`(?m)^\s*(?:FAIL|❯)\s+([^\s]+\.(?:test|spec)\.[A-Za-z0-9]+)`)
)

func isSafeExtractedTestTarget(tok string, allowPyNodeID bool) bool {
	t := strings.TrimSpace(tok)
	if t == "" || strings.HasPrefix(t, "-") || strings.Contains(t, "..") || strings.ContainsAny(t, "\r\n\x00") {
		return false
	}
	filePart := t
	if allowPyNodeID {
		if fp, _, ok := strings.Cut(t, "::"); ok {
			filePart = fp
		}
	}
	clean := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(filePart, `\`, "/")))
	return filepath.IsLocal(clean)
}

func isSafeGoPkgTarget(pkg string) bool {
	p := strings.TrimSpace(pkg)
	if p == "" || strings.HasPrefix(p, "-") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n\x00") {
		return false
	}
	return true
}

// extractFailedSuiteRecord parses failing test names/files from a failed suite's output
// so `loup test --failed` can re-run ONLY the failing tests on the next turn (strictly rejecting
// leading `-` flags or `..` traversal injected via untrusted test stdout!).
func extractFailedSuiteRecord(spec graph.TestCommand, raw []byte) FailedSuiteRecord {
	eco, _, targets := decomposeTestSpecForMatrix(spec)
	rec := FailedSuiteRecord{
		Dir:       spec.Dir,
		Bin:       spec.Bin,
		Args:      append([]string(nil), spec.Args...),
		Ecosystem: eco,
		LocalWrap: spec.UsesLocalWrapper,
	}
	clean := digest.StripANSI(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	switch eco {
	case "go":
		seen := make(map[string]bool)
		for _, m := range goFailTestRe.FindAllStringSubmatch(clean, -1) {
			name := strings.TrimSpace(m[1])
			if slash := strings.IndexByte(name, '/'); slash > 0 {
				name = name[:slash]
			}
			if name != "" && !strings.HasPrefix(name, "-") && !seen[name] {
				seen[name] = true
				rec.TestNames = append(rec.TestNames, name)
			}
		}
		for _, t := range targets {
			if (strings.HasPrefix(t, ".") || strings.Contains(t, "/")) && isSafeGoPkgTarget(t) {
				rec.Packages = append(rec.Packages, t)
			}
		}
		if len(rec.Packages) == 0 {
			for _, m := range goFailPkgLineRe.FindAllStringSubmatch(clean, -1) {
				if p := strings.TrimSpace(m[1]); isSafeGoPkgTarget(p) {
					rec.Packages = append(rec.Packages, p)
				}
			}
		}
	case "python":
		seen := make(map[string]bool)
		for _, m := range pytestFailedRe.FindAllStringSubmatch(clean, -1) {
			nodeID := strings.TrimSpace(m[1])
			if isSafeExtractedTestTarget(nodeID, true) && !seen[nodeID] {
				seen[nodeID] = true
				rec.TestFiles = append(rec.TestFiles, nodeID)
			}
		}
	case "js":
		seen := make(map[string]bool)
		for _, m := range jsFailFileLineRe.FindAllStringSubmatch(clean, -1) {
			f := strings.TrimSpace(m[1])
			if isSafeExtractedTestTarget(f, false) && !seen[f] {
				seen[f] = true
				rec.TestFiles = append(rec.TestFiles, f)
			}
		}
	}
	return rec
}

// buildFailedTestSpecs converts saved FailedSuiteRecords into narrowed TestCommand specs.
func buildFailedTestSpecs(st *LastFailedTestsState) []graph.TestCommand {
	if st == nil || len(st.Suites) == 0 {
		return nil
	}
	specs := make([]graph.TestCommand, 0, len(st.Suites))
	for _, rec := range st.Suites {
		sp := graph.TestCommand{
			Dir:              rec.Dir,
			Bin:              rec.Bin,
			Args:             append([]string(nil), rec.Args...),
			UsesLocalWrapper: rec.LocalWrap,
		}
		binNorm := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(filepath.Base(rec.Bin)), ".exe"), ".cmd")
		switch rec.Ecosystem {
		case "go":
			if len(rec.TestNames) > 0 {
				var patParts []string
				for _, n := range rec.TestNames {
					if n != "" && !strings.HasPrefix(n, "-") {
						patParts = append(patParts, "^"+regexp.QuoteMeta(n)+"$")
					}
				}
				if len(patParts) > 0 {
					args := []string{"test", "-run", strings.Join(patParts, "|")}
					for _, p := range rec.Packages {
						if isSafeGoPkgTarget(p) {
							args = append(args, p)
						}
					}
					if len(args) == 3 {
						args = append(args, "./...")
					}
					sp.Args = args
				}
			}
		case "python":
			var safeFiles []string
			for _, f := range rec.TestFiles {
				if isSafeExtractedTestTarget(f, true) {
					safeFiles = append(safeFiles, f)
				}
			}
			if len(safeFiles) > 0 {
				switch {
				case binNorm == "uv" || binNorm == "poetry":
					sp.Args = append([]string{"run", "pytest"}, safeFiles...)
				case (binNorm == "python" || binNorm == "python3") && len(rec.Args) >= 2 && rec.Args[0] == "-m":
					sp.Args = append([]string{"-m", rec.Args[1]}, safeFiles...)
				default:
					sp.Args = safeFiles
				}
			}
		case "js":
			var safeFiles []string
			for _, f := range rec.TestFiles {
				if isSafeExtractedTestTarget(f, false) {
					safeFiles = append(safeFiles, f)
				}
			}
			if len(safeFiles) > 0 {
				// Preserve runner prefix AND value-taking flags (e.g. `--config vitest.config.ts`) cleanly!
				var kept []string
				for i := 0; i < len(sp.Args); i++ {
					a := sp.Args[i]
					if a == "exec" || a == "x" || a == "--no-install" || a == "vitest" || a == "jest" || a == "run" || a == "test" {
						kept = append(kept, a)
						continue
					}
					if strings.HasPrefix(a, "-") {
						kept = append(kept, a)
						switch a {
						case "-c", "--config", "--root", "--dir", "--project", "--reporter", "--import", "--loader", "-r", "--require":
							if i+1 < len(sp.Args) {
								i++
								kept = append(kept, sp.Args[i])
							}
						}
						continue
					}
					break
				}
				sp.Args = append(kept, safeFiles...)
			}
		}
		specs = append(specs, sp)
	}
	return specs
}

// applyFailFastFlag injects the ecosystem-native fail-fast flag (`-failfast`, `-x`, `--bail=1`) when not already present.
func applyFailFastFlag(sp graph.TestCommand) graph.TestCommand {
	eco, _, _ := decomposeTestSpecForMatrix(sp)
	out := sp
	out.Args = append([]string(nil), sp.Args...)
	hasFlag := func(names ...string) bool {
		for _, a := range out.Args {
			for _, n := range names {
				if a == n || strings.HasPrefix(a, n+"=") {
					return true
				}
			}
		}
		return false
	}
	switch eco {
	case "go":
		if len(out.Args) > 0 && out.Args[0] == "test" && !hasFlag("-failfast", "--failfast") {
			out.Args = append([]string{"test", "-failfast"}, out.Args[1:]...)
		}
	case "python":
		if !hasFlag("-x", "--exitfirst", "--maxfail") {
			out.Args = append(out.Args, "-x")
		}
	case "js":
		if !hasFlag("--bail", "-b") {
			out.Args = append(out.Args, "--bail=1")
		}
	}
	return out
}

// selectPairedTestsFromJITFast attempts a <1ms 0-index fast path for `loup test` using `<cacheDir>/jit-index.json`.
// Succeeds ONLY when `jit-index.json` matches current HEAD SHA (fresh <=24h), EVERY changed non-doc file is
// a leaf file (zero external callers, not a hub, <4 paired tests so truncation never hides tests!), and all
// paired tests still exist on disk. Otherwise cleanly falls back to full symbol-blast-radius indexing!
func selectPairedTestsFromJITFast(ctx context.Context, repo *gitrepo.Repo, changes []gitrepo.FileChange, changedSet map[string]bool, includeSlow bool) ([]string, bool) {
	if repo == nil || len(changes) == 0 {
		return nil, false
	}
	cacheDir := repo.CacheDir()
	if cacheDir == "" {
		return nil, false
	}
	_, headSHA, fErr := gitrepo.OpenFast(ctx, repo.TopLevel)
	if fErr != nil || headSHA == "" {
		return nil, false
	}
	seen := make(map[string]bool)
	var out []string
	codeFilesChecked := 0
	for _, ch := range changes {
		if isNonCodeDocOrConfigPath(ch.Path) {
			continue
		}
		if ch.Kind == gitrepo.ChangeAdded || ch.Kind == gitrepo.ChangeDeleted {
			return nil, false
		}
		rel := filepath.ToSlash(ch.Path)
		if astcore.IsTestFile(rel) && !astcore.IsTestHelperFile(rel) && !strings.EqualFold(filepath.Base(rel), "conftest.py") {
			codeFilesChecked++
			if !seen[rel] {
				seen[rel] = true
				out = append(out, rel)
			}
			continue
		}
		ent, ok := hooks.LookupJITIndexForHead(cacheDir, headSHA, rel)
		// Fall back to exact graph blast-radius when file has external dependents, is a hub, or hit the 4-test cap!
		if !ok || len(ent.PairedTests) == 0 || ent.Hub || len(ent.Dependents) > 0 || len(ent.PairedTests) >= 4 {
			return nil, false
		}
		codeFilesChecked++
		for _, pt := range ent.PairedTests {
			np := filepath.ToSlash(pt)
			if !includeSlow && !changedSet[np] && isSlowOrNonUnitTestPath(np) {
				continue
			}
			if _, sErr := os.Stat(filepath.Join(repo.TopLevel, filepath.FromSlash(np))); sErr != nil {
				return nil, false
			}
			if !seen[np] {
				seen[np] = true
				out = append(out, np)
			}
		}
	}
	if codeFilesChecked == 0 || len(out) == 0 {
		return nil, false
	}
	slices.Sort(out)
	return out, true
}
