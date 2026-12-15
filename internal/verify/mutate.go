package verify

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// Mutant represents one single-operator diff-scoped mutation candidate.
type Mutant struct {
	File        string
	Line        int
	Original    string
	Mutated     string
	MutatedSrc  []byte
	Description string
	schemata    *schemataSpan
}

// MutateOptions configures optional `loup check --mutate` or budgeted high-risk auto-mutation execution.
type MutateOptions struct {
	BaseRef      string
	HeadRef      string
	MaxMutants   int           // Default 8 (5 in AutoMode)
	Jobs         int           // Parallel schemata workers (0 = auto min(4, GOMAXPROCS); 1 = serial)
	Timeout      time.Duration // Default 15s per test execution
	TotalTimeout time.Duration // Default 35s shared wall-clock budget across all mutants
	AutoMode     bool          // When true: probe toolchain upfront and skip gracefully with 1-line stderr notice instead of failing
	TestCmd      []string      // Optional override command (e.g. ["pytest", "-q"])
	Graph        *graph.Graph
	RepoFiles    []*astcore.FileFacts
}

type opSwap struct {
	from     string
	to       string
	wordOnly bool
}

// Order matters: strict JS/TS `===`/`!==` MUST precede `==`/`!=` so `===` never corrupts into `=!=`!
var mutationSwaps = []opSwap{
	{from: "===", to: "!=="},
	{from: "!==", to: "==="},
	{from: "<=", to: "<"},
	{from: ">=", to: ">"},
	{from: "==", to: "!="},
	{from: "!=", to: "=="},
	{from: "&&", to: "||"},
	{from: "||", to: "&&"},
	{from: "<", to: "<="},
	{from: ">", to: ">="},
	{from: "true", to: "false", wordOnly: true},
	{from: "false", to: "true", wordOnly: true},
}

// GenerateDiffMutants finds single-operator mutations strictly on newly added/modified production lines
// using LCS line diff (skipping comments, strings, multi-line raw strings, imports, constants, and test files).
func GenerateDiffMutants(relPath string, baseSrc, headSrc []byte, limit int) []Mutant {
	relPath = filepath.ToSlash(relPath)
	if limit <= 0 {
		limit = 8
	}
	if astcore.IsTestFile(relPath) || astcore.IsTestHelperFile(relPath) || isDocOrConfigPath(relPath) || len(headSrc) == 0 {
		return nil
	}
	headNorm := strings.ReplaceAll(string(headSrc), "\r\n", "\n")
	added := diffAddedLines(strings.ReplaceAll(string(baseSrc), "\r\n", "\n"), headNorm)
	if len(added) == 0 {
		return nil
	}
	lines := strings.Split(headNorm, "\n")

	// Track multi-line raw string lines (Go backticks, Python triple quotes) so we NEVER mutate inside them!
	inMultiLineStr := computeMultiLineStringLines(lines)

	lineNums := make([]int, 0, len(added))
	for ln := range added {
		lineNums = append(lineNums, ln)
	}
	slices.Sort(lineNums)

	var mutants []Mutant
	for _, ln := range lineNums {
		if len(mutants) >= limit {
			break
		}
		if ln < 1 || ln > len(lines) || inMultiLineStr[ln] {
			continue
		}
		origLine := lines[ln-1]
		trimmed := strings.TrimSpace(origLine)
		if isNonMutableLine(trimmed) {
			continue
		}
		if mutLine, desc, ok := mutateSingleOperator(origLine, relPath); ok {
			copyLines := slices.Clone(lines)
			copyLines[ln-1] = mutLine
			mutants = append(mutants, Mutant{
				File:        relPath,
				Line:        ln,
				Original:    strings.TrimSpace(origLine),
				Mutated:     strings.TrimSpace(mutLine),
				MutatedSrc:  []byte(strings.Join(copyLines, "\n")),
				Description: desc,
			})
		}
	}
	return mutants
}

func computeMultiLineStringLines(lines []string) map[int]bool {
	out := make(map[int]bool)
	inBacktick := false
	inTriple := ""
	for i, line := range lines {
		ln := i + 1
		if inBacktick {
			out[ln] = true
			if strings.Count(line, "`")%2 == 1 {
				inBacktick = false
			}
			continue
		}
		if inTriple != "" {
			out[ln] = true
			if strings.Count(line, inTriple)%2 == 1 {
				inTriple = ""
			}
			continue
		}
		if countBackticksOutsideDoubleQuotes(line)%2 == 1 {
			out[ln] = true
			inBacktick = true
		} else if strings.Count(line, `"""`)%2 == 1 {
			out[ln] = true
			inTriple = `"""`
		} else if strings.Count(line, `'''`)%2 == 1 {
			out[ln] = true
			inTriple = `'''`
		}
	}
	return out
}

func isNonMutableLine(trimmed string) bool {
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "package ") || strings.HasPrefix(trimmed, "import ") ||
		strings.HasPrefix(trimmed, "from ") || strings.HasPrefix(trimmed, "use ") ||
		strings.HasPrefix(trimmed, "const ") || strings.HasPrefix(trimmed, "type ") {
		return true
	}
	return false
}

// mutateSingleOperator swaps the first matching operator outside string literals and trailing comments (`//` and Python `#`).
func mutateSingleOperator(line, relPath string) (mutated, desc string, ok bool) {
	code := stripSimpleTrailingComment(line)
	if strings.HasSuffix(strings.ToLower(relPath), ".py") {
		code = stripPythonHashComment(code)
	}
	for _, sw := range mutationSwaps {
		if idx := findOutsideQuotes(code, sw.from, sw.wordOnly); idx >= 0 {
			mut := line[:idx] + sw.to + line[idx+len(sw.from):]
			return mut, sw.from + " -> " + sw.to, true
		}
	}
	return "", "", false
}

func stripPythonHashComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func countBackticksOutsideDoubleQuotes(line string) int {
	inDQ := false
	cnt := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inDQ {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == '"' {
				inDQ = false
			}
			continue
		}
		if c == '"' {
			inDQ = true
			continue
		}
		if c == '`' {
			cnt++
		}
	}
	return cnt
}

func findOutsideQuotes(s, needle string, wordOnly bool) int {
	inQuote := byte(0)
	for i := 0; i <= len(s)-len(needle); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(s) && inQuote != '`' {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '`' || (c == '\'' && !isRustLifetimeAt(s, i)) {
			inQuote = c
			continue
		}
		if !strings.HasPrefix(s[i:], needle) {
			continue
		}
		// Never match `==`/`!=` inside `===`/`!==` (check BOTH prev and next char!) or `<=`/`>=` inside `<<=`/`>>=`!
		prev := byte(0)
		if i > 0 {
			prev = s[i-1]
		}
		next := byte(0)
		if i+len(needle) < len(s) {
			next = s[i+len(needle)]
		}
		if (needle == "==" || needle == "!=") && (prev == '=' || prev == '!' || next == '=') {
			continue
		}
		if (needle == "<=" && prev == '<') || (needle == ">=" && prev == '>') {
			continue
		}
		// Safe bare `<` / `>`: ONLY swap whitespace-delimited binary comparisons (`a < b`, `n > 0`)
		// so generics (`List<T>`), JSX (`<div>`), channels (`ch <- x`), shifts (`<<`/`>>`), and arrows (`=>`/`->`) are NEVER mutated!
		if (needle == "<" || needle == ">") && (prev != ' ' && prev != '\t' || next != ' ' && next != '\t') {
			continue
		}
		if wordOnly {
			if i > 0 && isIdentByte(prev) {
				continue
			}
			if i+len(needle) < len(s) && isIdentByte(next) {
				continue
			}
		}
		return i
	}
	return -1
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// RunDiffMutations executes diff-scoped micro-mutation testing inside an isolated temporary git worktree
// (ZERO writes to the user's working tree — crash & Ctrl+C safe!).
func RunDiffMutations(ctx context.Context, repo *gitrepo.Repo, changes []gitrepo.FileChange, opts MutateOptions) ([]model.Finding, error) {
	findings, _, err := RunDiffMutationsWithSummary(ctx, repo, changes, opts)
	return findings, err
}

// RunDiffMutationsWithSummary runs diff-scoped AST Mutation Schemata + polyglot fallback and returns findings + MutationSummary.
func RunDiffMutationsWithSummary(ctx context.Context, repo *gitrepo.Repo, changes []gitrepo.FileChange, opts MutateOptions) ([]model.Finding, *MutationSummary, error) {
	if repo == nil || len(changes) == 0 {
		return nil, nil, nil
	}
	maxMutants := cmp.Or(opts.MaxMutants, 8)
	if opts.AutoMode && opts.MaxMutants == 0 {
		maxMutants = 5
	}
	timeout := cmp.Or(opts.Timeout, 15*time.Second)
	totalTimeout := cmp.Or(opts.TotalTimeout, 35*time.Second)

	// Collect per-file mutants and select round-robin across changed files so one large file cannot starve others.
	var perFileMutants [][]Mutant
	origByFile := make(map[string][]byte)
	for _, ch := range changes {
		if ch.Kind == gitrepo.ChangeDeleted {
			continue
		}
		var baseBytes, headBytes []byte
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			baseBytes, _ = repo.ShowFile(ctx, opts.BaseRef, cmp.Or(ch.OldPath, ch.Path))
		}
		if opts.HeadRef == "" {
			headBytes, _ = repo.ReadWorkingFile(ch.Path)
		} else {
			headBytes, _ = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
		}
		if len(headBytes) == 0 || isBinary(headBytes) {
			continue
		}
		normPath := filepath.ToSlash(ch.Path)
		origByFile[normPath] = headBytes
		if cands := GenerateASTDiffMutants(normPath, baseBytes, headBytes, maxMutants); len(cands) > 0 {
			perFileMutants = append(perFileMutants, cands)
		}
	}
	allMutants := selectMutantsRoundRobin(perFileMutants, maxMutants)
	if len(allMutants) == 0 {
		return nil, nil, nil
	}

	// Probe test runner binary availability BEFORE creating any git worktree!
	if !hasAvailableMutateToolchain(repo.TopLevel, repo.CacheDir(), allMutants, opts.TestCmd) {
		if opts.AutoMode {
			fmt.Fprintln(os.Stderr, "loup mutate (auto): skipping — no available test runner binary found in PATH")
			return nil, nil, nil
		}
		return nil, nil, nil
	}

	runCtx, cancelRun := context.WithTimeout(ctx, totalTimeout)
	defer cancelRun()

	tmpDir, err := os.MkdirTemp("", "loup-mutate-*")
	if err != nil {
		return nil, nil, fmt.Errorf("mutate tempdir: %w", err)
	}
	ref := cmp.Or(opts.HeadRef, "HEAD")
	addCmd := exec.CommandContext(runCtx, "git", "worktree", "add", "--detach", "--quiet", tmpDir, ref)
	addCmd.Dir = repo.TopLevel
	if out, err := addCmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, fmt.Errorf("mutate git worktree add: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	defer func() {
		rmCmd := exec.Command("git", "worktree", "remove", "--force", tmpDir)
		rmCmd.Dir = repo.TopLevel
		_ = rmCmd.Run()
		_ = os.RemoveAll(tmpDir)
		pruneCmd := exec.Command("git", "worktree", "prune")
		pruneCmd.Dir = repo.TopLevel
		_ = pruneCmd.Run()
	}()

	// Overlay working-tree changes (including removing renamed OldPath so Go never fails with duplicate decls!)
	if opts.HeadRef == "" {
		for _, ch := range changes {
			if ch.Kind == gitrepo.ChangeRenamed && ch.OldPath != "" {
				_ = os.Remove(filepath.Join(tmpDir, filepath.FromSlash(ch.OldPath)))
			}
			dst := filepath.Join(tmpDir, filepath.FromSlash(ch.Path))
			if ch.Kind == gitrepo.ChangeDeleted {
				_ = os.Remove(dst)
				continue
			}
			if raw, err := repo.ReadWorkingFile(ch.Path); err == nil {
				_ = os.MkdirAll(filepath.Dir(dst), 0o755)
				_ = os.WriteFile(dst, raw, 0o644)
			}
		}
	}

	// Symlink repo node_modules read-only into temp worktree when JS/TS mutants exist (enables ESM Vitest/pnpm!)
	for _, m := range allMutants {
		ext := strings.ToLower(filepath.Ext(m.File))
		if ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs" || ext == ".cjs" {
			linkNodeModulesIntoWorktree(repo.TopLevel, tmpDir)
			break
		}
	}

	baselineOK := make(map[string]bool)
	baselineChecked := make(map[string]bool)
	pyCoveredByCmd := make(map[string]map[string]bool)
	var findings []model.Finding

	// Fast path: Single-Compile Go Mutation Schemata (1 compile per package, parallel execution with isolated TMPDIR!)
	var handled map[int]bool
	var summary MutationSummary
	if len(opts.TestCmd) == 0 {
		var schFindings []model.Finding
		schFindings, handled, summary = runGoSchemataBatch(runCtx, tmpDir, allMutants, origByFile, timeout, opts.Jobs)
		findings = append(findings, schFindings...)
	}

	for idx, m := range allMutants {
		if handled[idx] {
			continue
		}
		if runCtx.Err() != nil {
			break // Shared wall-clock budget exhausted cleanly
		}
		paired := pairedMutateTests(opts.Graph, opts.RepoFiles, tmpDir, m.File)
		runDir, testCmd, extraEnv := resolveMutateTestExec(repo.TopLevel, repo.CacheDir(), tmpDir, m.File, opts.TestCmd, paired)
		if len(testCmd) == 0 || !isExecutableAvailable(testCmd[0], extraEnv) {
			continue
		}
		cmdKey := runDir + "\x00" + strings.Join(testCmd, "\x00")
		if !baselineChecked[cmdKey] {
			baselineChecked[cmdKey] = true
			ok, _, out := runTimedTest(runCtx, runDir, testCmd, extraEnv, timeout)
			// Skip 0-test runs across Go, Pytest, Rust, Vitest, Jest — never emit false MUTATION_SURVIVED!
			baselineOK[cmdKey] = ok && !isZeroTestOutput(out)
			if baselineOK[cmdKey] && strings.HasSuffix(strings.ToLower(m.File), ".py") {
				pyCoveredByCmd[cmdKey] = collectPythonCoveredLines(runCtx, runDir, testCmd, extraEnv, m.File, timeout)
			}
		}
		if !baselineOK[cmdKey] {
			continue
		}
		if pyCov := pyCoveredByCmd[cmdKey]; len(pyCov) > 0 && !pyCov[fmt.Sprintf("%s:%d", filepath.ToSlash(m.File), m.Line)] && !pyCov[fmt.Sprintf("%s:%d", path.Base(m.File), m.Line)] {
			summary.Uncovered++
			summary.UncoveredDiffLines = append(summary.UncoveredDiffLines, fmt.Sprintf("%s:%d", m.File, m.Line))
			summary.Survived++
			findings = append(findings, model.Finding{
				RuleID:   "MUTATION_SURVIVED",
				Category: "test-integrity",
				Severity: model.SevAdvisory,
				File:     m.File,
				Line:     m.Line,
				Message:  fmt.Sprintf("Diff mutant survived tests (%s, uncovered line): `%s` -> `%s`", m.Description, m.Original, m.Mutated),
				FixHint:  "Add a targeted unit test exercising this line and asserting behavior when this condition flips.",
			})
			continue
		}

		dst := filepath.Join(tmpDir, filepath.FromSlash(m.File))
		if err := os.WriteFile(dst, m.MutatedSrc, 0o644); err != nil {
			continue
		}
		survived, timedOut, mutOut := runTimedTest(runCtx, runDir, testCmd, extraEnv, timeout)
		if orig, ok := origByFile[m.File]; ok {
			_ = os.WriteFile(dst, orig, 0o644)
		}

		if timedOut {
			summary.TimedOut++
		} else if survived {
			summary.Survived++
			findings = append(findings, model.Finding{
				RuleID:   "MUTATION_SURVIVED",
				Category: "test-integrity",
				Severity: model.SevAdvisory,
				File:     m.File,
				Line:     m.Line,
				Message:  fmt.Sprintf("Diff mutant survived tests (%s): `%s` -> `%s`", m.Description, m.Original, m.Mutated),
				FixHint:  "Add a targeted assertion that fails when this boundary/boolean condition is flipped.",
			})
		} else if looksLikeCompileError(mutOut) {
			// Compile failures are NEVER counted as KILLED!
			summary.NotViable++
		} else {
			summary.Killed++
		}
	}

	if denom := summary.Killed + summary.Survived; denom > 0 {
		summary.Score = float64(summary.Killed) / float64(denom)
	}
	return findings, &summary, nil
}

// resolveMutateTestExec resolves polyglot test runner, working dir, and zero-write dependency env
// (Go nested modules, local node_modules/.bin vitest/jest with zero network egress, Python .venv pytest,
// and Rust CARGO_TARGET_DIR inside repo cache dir so user's repoRoot/target is never locked/written!).
func resolveMutateTestExec(repoRoot, cacheDir, workDir, relFile string, override []string, pairedTests []string) (runDir string, cmdArgs []string, extraEnv []string) {
	runDir = workDir
	if len(override) > 0 {
		return runDir, override, nil
	}
	relFile = strings.ReplaceAll(filepath.ToSlash(relFile), `\`, "/")
	ext := strings.ToLower(path.Ext(relFile))
	dir := path.Dir(relFile)

	switch ext {
	case ".go":
		cur := dir
		for {
			modDir := workDir
			if cur != "." && cur != "" {
				modDir = filepath.Join(workDir, filepath.FromSlash(cur))
			}
			if _, err := os.Stat(filepath.Join(modDir, "go.mod")); err == nil {
				relPkg := "."
				if cur == "." || cur == "" {
					if dir != "." && dir != "" {
						relPkg = "./" + dir
					}
				} else if dir != cur && strings.HasPrefix(dir, cur+"/") {
					relPkg = "./" + strings.TrimPrefix(dir, cur+"/")
				}
				pkgs := []string{relPkg}
				// Spec 10 C5: When the mutated Go package has 0 local *_test.go files, include cross-package
				// paired caller test packages so mutations are still verified by callers!
				if !dirHasGoTestFiles(filepath.Join(workDir, filepath.FromSlash(dir))) && len(pairedTests) > 0 {
					seenPkg := map[string]bool{relPkg: true}
					for _, pt := range pairedTests {
						if !strings.HasSuffix(strings.ToLower(pt), "_test.go") {
							continue
						}
						pdir := path.Dir(filepath.ToSlash(pt))
						cp := "."
						if cur == "." || cur == "" {
							if pdir != "." && pdir != "" {
								cp = "./" + pdir
							}
						} else if pdir != cur && strings.HasPrefix(pdir, cur+"/") {
							cp = "./" + strings.TrimPrefix(pdir, cur+"/")
						}
						if !seenPkg[cp] {
							seenPkg[cp] = true
							pkgs = append(pkgs, cp)
						}
					}
				}
				return modDir, append([]string{"go", "test", "-count=1"}, pkgs...), nil
			}
			if cur == "." || cur == "" {
				break
			}
			cur = path.Dir(cur)
		}

	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		// Walk nearest ancestor package.json for JS/TS monorepos (apps/web/package.json -> root package.json).
		cur := dir
		for {
			pkgWorkDir := workDir
			pkgRepoDir := repoRoot
			if cur != "." && cur != "" {
				pkgWorkDir = filepath.Join(workDir, filepath.FromSlash(cur))
				pkgRepoDir = filepath.Join(repoRoot, filepath.FromSlash(cur))
			}
			if pkgRaw, err := os.ReadFile(filepath.Join(pkgWorkDir, "package.json")); err == nil {
				lower := strings.ToLower(string(pkgRaw))
				// Prefer local package node_modules, fallback to workspace root node_modules.
				var binDirs, nodePaths []string
				for _, nm := range []string{filepath.Join(pkgRepoDir, "node_modules"), filepath.Join(repoRoot, "node_modules")} {
					if _, err := os.Stat(nm); err == nil {
						nodePaths = append(nodePaths, nm)
						binDirs = append(binDirs, filepath.Join(nm, ".bin"))
					}
				}
				var env []string
				if len(nodePaths) > 0 {
					env = append(env, "NODE_PATH="+strings.Join(nodePaths, string(os.PathListSeparator)))
					env = append(env, "PATH="+strings.Join(binDirs, string(os.PathListSeparator))+string(os.PathListSeparator)+os.Getenv("PATH"))
				}
				relPaired := make([]string, 0, len(pairedTests))
				for _, pt := range pairedTests {
					if cur != "." && cur != "" && strings.HasPrefix(pt, cur+"/") {
						relPaired = append(relPaired, strings.TrimPrefix(pt, cur+"/"))
					} else if cur == "." || cur == "" {
						relPaired = append(relPaired, pt)
					}
				}
				if strings.Contains(lower, `"vitest"`) {
					var base []string
					if localBin := findLocalBinMulti(binDirs, "vitest"); localBin != "" {
						base = []string{localBin, "run"}
					} else {
						base = []string{"npx", "--no-install", "vitest", "run"}
					}
					return pkgWorkDir, append(base, relPaired...), env
				}
				if strings.Contains(lower, `"jest"`) {
					var base []string
					if localBin := findLocalBinMulti(binDirs, "jest"); localBin != "" {
						base = []string{localBin}
					} else {
						base = []string{"npx", "--no-install", "jest"}
					}
					escaped := make([]string, len(relPaired))
					for i, pt := range relPaired {
						escaped[i] = escapeJestRegexPath(pt)
					}
					return pkgWorkDir, append(base, escaped...), env
				}
			}
			if cur == "." || cur == "" {
				break
			}
			cur = path.Dir(cur)
		}

	case ".py":
		pytestBin := "pytest"
		for _, cand := range []string{
			filepath.Join(repoRoot, ".venv", "bin", "pytest"),
			filepath.Join(repoRoot, ".venv", "Scripts", "pytest.exe"),
			filepath.Join(repoRoot, "venv", "bin", "pytest"),
			filepath.Join(repoRoot, "venv", "Scripts", "pytest.exe"),
		} {
			if _, err := os.Stat(cand); err == nil {
				pytestBin = cand
				break
			}
		}
		return workDir, append([]string{pytestBin, "-q"}, pairedTests...), nil

	case ".rs":
		// Keep Rust mutation build artifacts inside Loup's cache dir (NEVER lock/write user's repoRoot/target!)
		targetDir := filepath.Join(workDir, "target")
		if cacheDir != "" {
			targetDir = filepath.Join(cacheDir, "cargo-target")
		}
		extraEnv = append(extraEnv, "CARGO_TARGET_DIR="+targetDir)
		if crateName := findRustCrateNameForFile(workDir, relFile); crateName != "" {
			return workDir, []string{"cargo", "test", "-p", crateName, "--lib", "--quiet"}, extraEnv
		}
		return workDir, []string{"cargo", "test", "--quiet"}, extraEnv
	}
	return "", nil, nil
}

// pairedMutateTests scopes JS/TS/Pytest mutation runs to directly paired same-ecosystem test files (<=6)
// instead of executing the entire repository suite on every mutant.
func pairedMutateTests(g *graph.Graph, repoFiles []*astcore.FileFacts, workDir, relFile string) []string {
	ext := strings.ToLower(path.Ext(relFile))
	switch ext {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py":
	default:
		return nil
	}
	if g == nil && len(repoFiles) == 0 {
		return nil
	}
	paired := graph.FindPairedTests(g, repoFiles, nil, []string{relFile})
	var filtered []string
	for _, tf := range paired {
		if len(filtered) >= 6 {
			break
		}
		tl := strings.ToLower(tf)
		if astcore.IsTestHelperFile(tf) || strings.HasSuffix(tl, "__init__.py") {
			continue
		}
		if ext == ".go" {
			if !strings.HasSuffix(tl, "_test.go") {
				continue
			}
		} else if ext == ".py" {
			if !strings.HasSuffix(tl, ".py") {
				continue
			}
		} else {
			switch strings.ToLower(path.Ext(tl)) {
			case ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs":
			default:
				continue // Never pass Go/Java/Rust tests into Vitest/Jest!
			}
		}
		if _, err := os.Stat(filepath.Join(workDir, filepath.FromSlash(tf))); err == nil {
			filtered = append(filtered, tf)
		}
	}
	return filtered
}

func escapeJestRegexPath(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 8)
	for i := range len(p) {
		switch p[i] {
		case '(', ')', '[', ']', '{', '}', '+', '*', '?', '^', '$', '.', '|', '\\':
			b.WriteByte('\\')
		}
		b.WriteByte(p[i])
	}
	return b.String()
}

func findLocalBin(binDir, name string) string {
	for _, cand := range []string{filepath.Join(binDir, name+".cmd"), filepath.Join(binDir, name+".exe"), filepath.Join(binDir, name)} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return ""
}

func findLocalBinMulti(binDirs []string, name string) string {
	for _, d := range binDirs {
		if b := findLocalBin(d, name); b != "" {
			return b
		}
	}
	return ""
}

func selectMutantsRoundRobin(perFile [][]Mutant, limit int) []Mutant {
	if limit <= 0 || len(perFile) == 0 {
		return nil
	}
	var out []Mutant
	for round := 0; len(out) < limit; round++ {
		progressed := false
		for _, bucket := range perFile {
			if round < len(bucket) {
				out = append(out, bucket[round])
				progressed = true
				if len(out) >= limit {
					return out
				}
			}
		}
		if !progressed {
			break
		}
	}
	return out
}

func hasAvailableMutateToolchain(repoRoot, cacheDir string, mutants []Mutant, override []string) bool {
	if len(override) > 0 {
		return isExecutableAvailable(override[0], nil)
	}
	seenExt := make(map[string]bool)
	for _, m := range mutants {
		ext := strings.ToLower(path.Ext(m.File))
		if seenExt[ext] {
			continue
		}
		seenExt[ext] = true
		_, cmdArgs, extraEnv := resolveMutateTestExec(repoRoot, cacheDir, repoRoot, m.File, nil, nil)
		if len(cmdArgs) > 0 && isExecutableAvailable(cmdArgs[0], extraEnv) {
			return true
		}
	}
	return false
}
