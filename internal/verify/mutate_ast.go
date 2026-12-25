package verify

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// MutantStatus strictly classifies every mutation testing outcome (compile failures are NEVER counted as killed!).
type MutantStatus string

const (
	MutKilled    MutantStatus = "KILLED"
	MutSurvived  MutantStatus = "SURVIVED"
	MutTimedOut  MutantStatus = "TIMED_OUT"
	MutNotViable MutantStatus = "NOT_VIABLE"
	MutUncovered MutantStatus = "UNCOVERED"
)

// MutationSummary reports structured mutation testing metrics across a diff.
type MutationSummary struct {
	Killed             int      `json:"killed"`
	Survived           int      `json:"survived"`
	TimedOut           int      `json:"timed_out,omitzero"`
	NotViable          int      `json:"not_viable,omitzero"`
	Uncovered          int      `json:"uncovered,omitzero"`
	Score              float64  `json:"score"` // killed / (killed + survived)
	UncoveredDiffLines []string `json:"uncovered_diff_lines,omitzero"`
}

// schemataSpan records exact Go byte offsets for single-compile boolean expression schemata wrapping.
type schemataSpan struct {
	id          string
	startByte   int
	endByte     int
	origExpr    string
	mutExpr     string
	canSchemata bool // true for boolean expressions eligible for (__loupMut("id") && (mut)) || (!__loupMut("id") && (orig))
}

// GenerateASTDiffMutants produces AST-valid diff mutants for Go via `go/ast` and for JS/TS/Python/Rust/C#
// via tree-sitter CST (skipping const declarations, imports, comments, and strings; zero regex mutation).
func GenerateASTDiffMutants(relPath string, baseSrc, headSrc []byte, limit int) []Mutant {
	relPath = filepath.ToSlash(relPath)
	if limit <= 0 {
		limit = 8
	}
	if astcore.IsTestFile(relPath) || astcore.IsTestHelperFile(relPath) || isDocOrConfigPath(relPath) || len(headSrc) == 0 {
		return nil
	}
	if strings.ToLower(filepath.Ext(relPath)) != ".go" {
		return generateCSTDiffMutants(relPath, baseSrc, headSrc, limit)
	}
	if !goFileMatchesCurrentHost(relPath, headSrc) {
		return nil
	}

	headNorm := strings.ReplaceAll(string(headSrc), "\r\n", "\n")
	added := diffAddedLines(strings.ReplaceAll(string(baseSrc), "\r\n", "\n"), headNorm)
	if len(added) == 0 {
		return nil
	}
	src := []byte(headNorm)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, src, 0)
	if err != nil || file == nil {
		return nil
	}

	// Collect byte ranges of ALL `const (...)` declarations (both package-level AND function-local DeclStmt!)
	// so we NEVER mutate compile-time constants into non-constant `__loupMut(...)`!
	var constRanges [][2]int
	ast.Inspect(file, func(n ast.Node) bool {
		if gd, ok := n.(*ast.GenDecl); ok && gd.Tok == token.CONST {
			s := fset.Position(gd.Pos()).Offset
			e := fset.Position(gd.End()).Offset
			if s >= 0 && e > s {
				constRanges = append(constRanges, [2]int{s, e})
			}
		}
		return true
	})
	inConst := func(off int) bool {
		for _, r := range constRanges {
			if off >= r[0] && off <= r[1] {
				return true
			}
		}
		return false
	}

	var mutants []Mutant
	usedLines := make(map[int]bool)

	addMutant := func(pos, end token.Pos, desc, mutExpr string, canSchemata bool) bool {
		if len(mutants) >= limit {
			return false
		}
		p := fset.Position(pos)
		e := fset.Position(end)
		if p.Offset < 0 || e.Offset <= p.Offset || e.Offset > len(src) {
			return false
		}
		if _, isAdded := added[p.Line]; !isAdded || usedLines[p.Line] || inConst(p.Offset) {
			return false
		}
		origExpr := string(src[p.Offset:e.Offset])
		if origExpr == mutExpr || strings.Contains(origExpr, "\n") {
			return false
		}
		patched := make([]byte, 0, len(src)-(e.Offset-p.Offset)+len(mutExpr))
		patched = append(patched, src[:p.Offset]...)
		patched = append(patched, []byte(mutExpr)...)
		patched = append(patched, src[e.Offset:]...)

		usedLines[p.Line] = true
		mutants = append(mutants, Mutant{
			File:        relPath,
			Line:        p.Line,
			Original:    strings.TrimSpace(origExpr),
			Mutated:     strings.TrimSpace(mutExpr),
			MutatedSrc:  patched,
			Description: desc,
			schemata: &schemataSpan{
				startByte:   p.Offset,
				endByte:     e.Offset,
				origExpr:    origExpr,
				mutExpr:     mutExpr,
				canSchemata: canSchemata,
			},
		})
		return true
	}

	// Walk ONLY function bodies (never type/const/var package-level initializers where __loupMut can't wrap or const fails!)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if len(mutants) >= limit {
				return false
			}
			switch x := n.(type) {
			case *ast.CallExpr:
				// Arid-node pruning: skip logging, error-formatting, and telemetry calls!
				if isGoLoggingCall(x) {
					return false
				}
			case *ast.IfStmt:
				// Arid-node pruning: skip debug/verbose/trace-only guard branches ONLY when there is no
				// production `else` branch and no side-effecting `init` statement!
				if x.Else == nil && x.Init == nil && isGoDebugIfCond(x.Cond) {
					return false
				}
			case *ast.BinaryExpr:
				// Skip boilerplate Go `err != nil` / `err == nil` checks (high equivalent-mutant noise in error-handling paths!)
				if isGoErrNilComparison(x) {
					return true
				}
				opStr := x.Op.String()
				mutOp, isBool := goBinaryMutantOp(x.Op)
				if mutOp == "" {
					return true
				}
				// Never mutate string concatenation (`"a" + b`) into invalid `"a" - b`!
				if x.Op == token.ADD && (isGoStringLitExpr(x.X) || isGoStringLitExpr(x.Y)) {
					return true
				}
				xPos := fset.Position(x.Pos()).Offset
				opPos := fset.Position(x.OpPos).Offset
				endPos := fset.Position(x.End()).Offset
				if xPos < 0 || opPos < xPos || endPos > len(src) || opPos+len(opStr) > endPos {
					return true
				}
				mutExpr := string(src[xPos:opPos]) + mutOp + string(src[opPos+len(opStr):endPos])
				if addMutant(x.Pos(), x.End(), opStr+" -> "+mutOp, mutExpr, isBool) {
					return false
				}
				return true

			case *ast.UnaryExpr:
				if x.Op == token.NOT {
					xStart := fset.Position(x.X.Pos()).Offset
					xEnd := fset.Position(x.X.End()).Offset
					if xStart >= 0 && xEnd <= len(src) && xStart < xEnd {
						if addMutant(x.Pos(), x.End(), "remove !", string(src[xStart:xEnd]), true) {
							return false
						}
					}
				}

			case *ast.Ident:
				// Bare `true`/`false` literals may be assigned to named bool types (`type MyBool bool`), so skip schemata!
				if x.Name == "true" {
					addMutant(x.Pos(), x.End(), "true -> false", "false", false)
				} else if x.Name == "false" {
					addMutant(x.Pos(), x.End(), "false -> true", "true", false)
				}
			}
			return true
		})
	}

	slices.SortFunc(mutants, func(a, b Mutant) int {
		return cmp.Compare(a.Line, b.Line)
	})
	return mutants
}

func goBinaryMutantOp(op token.Token) (mut string, isBool bool) {
	switch op {
	case token.GEQ:
		return ">", true
	case token.LEQ:
		return "<", true
	case token.GTR:
		return ">=", true
	case token.LSS:
		return "<=", true
	case token.EQL:
		return "!=", true
	case token.NEQ:
		return "==", true
	case token.LAND:
		return "||", true
	case token.LOR:
		return "&&", true
	case token.ADD:
		return "-", false
	case token.SUB:
		return "+", false
	case token.MUL:
		return "/", false
	case token.QUO:
		return "*", false
	}
	return "", false
}

// runGoSchemataBatch compiles a Go package ONCE into a pre-compiled test binary (`loup-mut.test[.exe]`)
// with `000_loup_mutant.go` + boolean expression schemata, then runs all eligible mutants in parallel
// with isolated per-worker TMPDIR (serial retry on port/lock contention; fallback to single-mutant on compile error).
// Returns (findings, handledIndices, summary).
func runGoSchemataBatch(ctx context.Context, tmpDir string, mutants []Mutant, origByFile map[string][]byte, timeout time.Duration, jobs int) ([]model.Finding, map[int]bool, MutationSummary) {
	handled := make(map[int]bool)
	var summary MutationSummary
	var findings []model.Finding

	// Group eligible Go schemata mutants by Go package directory
	byPkg := make(map[string][]int)
	for i, m := range mutants {
		if strings.ToLower(filepath.Ext(m.File)) != ".go" || m.schemata == nil || !m.schemata.canSchemata {
			continue
		}
		pkgRel := path.Dir(m.File)
		byPkg[pkgRel] = append(byPkg[pkgRel], i)
	}
	if len(byPkg) == 0 {
		return nil, handled, summary
	}

	if jobs <= 0 {
		jobs = min(4, max(1, runtime.GOMAXPROCS(0)))
	}
	exeExt := ""
	if runtime.GOOS == "windows" {
		exeExt = ".exe"
	}

	pkgKeys := make([]string, 0, len(byPkg))
	for k := range byPkg {
		pkgKeys = append(pkgKeys, k)
	}
	slices.Sort(pkgKeys)

	for _, pkgRel := range pkgKeys {
		if ctx.Err() != nil {
			break
		}
		idxs := byPkg[pkgRel]
		pkgDir := tmpDir
		if pkgRel != "." && pkgRel != "" {
			pkgDir = filepath.Join(tmpDir, filepath.FromSlash(pkgRel))
		}
		pkgName := detectGoPackageName(pkgDir, filepath.Join(tmpDir, filepath.FromSlash(mutants[idxs[0]].File)))
		if pkgName == "" {
			continue
		}

		activeIdxs := idxs
		// Group active mutants by file and verify non-overlapping spans
		byFile := make(map[string][]int)
		for _, idx := range activeIdxs {
			byFile[mutants[idx].File] = append(byFile[mutants[idx].File], idx)
		}

		// 1. Write `000_loup_mutant.go` (lexicographically sorts BEFORE `A*.go` so package init() sees LOUP_MUTANT!)
		helperPath := filepath.Join(pkgDir, "000_loup_mutant.go")
		helperSrc := fmt.Sprintf("package %s\n\nimport \"os\"\n\nvar __loupActiveMutant = os.Getenv(\"LOUP_MUTANT\")\n\nfunc __loupMut(id string) bool { return __loupActiveMutant == id }\n", pkgName)
		if err := os.WriteFile(helperPath, []byte(helperSrc), 0o644); err != nil {
			continue
		}

		// 2. Patch each file with boolean schemata expressions (descending StartByte order!)
		var patchedFiles []string
		mutIDByIdx := make(map[int]string, len(activeIdxs))
		for relFile, fIdxs := range byFile {
			orig := origByFile[relFile]
			if len(orig) == 0 {
				continue
			}
			// Normalize LF so byte offsets from GenerateASTDiffMutants match 1:1!
			normOrig := bytes.ReplaceAll(orig, []byte("\r\n"), []byte("\n"))
			slices.SortFunc(fIdxs, func(a, b int) int {
				return cmp.Compare(mutants[b].schemata.startByte, mutants[a].schemata.startByte)
			})
			buf := slices.Clone(normOrig)
			okFile := true
			prevStart := len(buf) + 1
			pendingIDs := make(map[int]string, len(fIdxs))
			for _, idx := range fIdxs {
				sp := mutants[idx].schemata
				if sp.startByte < 0 || sp.endByte > len(buf) || sp.endByte > prevStart {
					okFile = false
					break
				}
				prevStart = sp.startByte
				mid := fmt.Sprintf("m%d", idx)
				pendingIDs[idx] = mid
				wrapped := fmt.Sprintf("((__loupMut(%q) && (%s)) || (!__loupMut(%q) && (%s)))", mid, sp.mutExpr, mid, sp.origExpr)
				next := make([]byte, 0, len(buf)-(sp.endByte-sp.startByte)+len(wrapped))
				next = append(next, buf[:sp.startByte]...)
				next = append(next, []byte(wrapped)...)
				next = append(next, buf[sp.endByte:]...)
				buf = next
			}
			if !okFile {
				continue
			}
			dst := filepath.Join(tmpDir, filepath.FromSlash(relFile))
			if err := os.WriteFile(dst, buf, 0o644); err == nil {
				patchedFiles = append(patchedFiles, relFile)
				for k, v := range pendingIDs {
					mutIDByIdx[k] = v
				}
			}
		}

		// Restore original package files + remove helper & test binary cleanly on exit of this package iteration
		cleanupPkg := func(binPath string) {
			_ = os.Remove(helperPath)
			if binPath != "" {
				_ = os.Remove(binPath)
			}
			for _, rf := range patchedFiles {
				if orig, ok := origByFile[rf]; ok {
					_ = os.WriteFile(filepath.Join(tmpDir, filepath.FromSlash(rf)), orig, 0o644)
				}
			}
		}

		// 3. Single compile per package with coverage instrumentation! (`go test -c -cover -o loup-mut.test[.exe] .`)
		binPath := filepath.Join(pkgDir, "loup-mut.test"+exeExt)
		covPath := filepath.Join(pkgDir, ".loup-cov.out")
		cCtx, cCancel := context.WithTimeout(ctx, max(timeout, 25*time.Second))
		cCmd := exec.CommandContext(cCtx, "go", "test", "-c", "-cover", "-o", binPath, ".")
		cCmd.Dir = pkgDir
		cOut, cErr := cCmd.CombinedOutput()
		cCancel()

		if cErr != nil || !fileExistsNonEmpty(binPath) {
			// Compile failure -> clean up and leave `handled[idx]=false` so fallback single-mutant handles valid ones
			// (NEVER count a compile failure as KILLED!).
			_ = cOut
			cleanupPkg(binPath)
			continue
		}

		// 4. Verify baseline (`LOUP_MUTANT=""`) passes, runs >= 1 test, AND captures coverage in the SAME run!
		baseStatus, baseOut := runPreCompiledMutant(ctx, pkgDir, binPath, "", covPath, timeout)
		coveredLines := parseGoCoverProfile(covPath)
		_ = os.Remove(covPath)
		if baseStatus != MutSurvived || isZeroTestOutput(baseOut) {
			// Baseline failed or 0 tests -> mark handled so we don't emit false MUTATION_SURVIVED
			for _, idx := range activeIdxs {
				handled[idx] = true
			}
			cleanupPkg(binPath)
			continue
		}

		// Track uncovered diff lines from baseline coverage (still execute or short-circuit surviving uncovered mutants!)
		var toExec []int
		for _, idx := range activeIdxs {
			m := mutants[idx]
			if len(coveredLines) > 0 && !coveredLines[path.Base(m.File)+":"+strconv.Itoa(m.Line)] {
				summary.Uncovered++
				summary.UncoveredDiffLines = append(summary.UncoveredDiffLines, fmt.Sprintf("%s:%d", m.File, m.Line))
				// An uncovered diff line is mathematically guaranteed to survive tests — zero execution needed!
				handled[idx] = true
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
			toExec = append(toExec, idx)
		}

		// 5. Execute covered mutants in parallel with isolated per-worker TMPDIR!
		type resItem struct {
			idx    int
			status MutantStatus
			output string
		}
		results := make([]resItem, len(toExec))
		if len(toExec) > 0 {
			sem := make(chan struct{}, min(jobs, len(toExec)))
			var wg sync.WaitGroup
			for slot, idx := range toExec {
				mid := mutIDByIdx[idx]
				if mid == "" {
					continue
				}
				wg.Add(1)
				go func(s, mIdx int, mID string) {
					defer wg.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-ctx.Done():
						results[s] = resItem{idx: mIdx, status: MutTimedOut}
						return
					}
					st, out := runPreCompiledMutant(ctx, pkgDir, binPath, mID, "", timeout)
					results[s] = resItem{idx: mIdx, status: st, output: out}
				}(slot, idx, mid)
			}
			wg.Wait()
		}

		// Serial retry for any mutant that hit port/lock contention under parallel execution
		for i, r := range results {
			if r.status == MutKilled && looksLikeConcurrencyContention(r.output) {
				if mid := mutIDByIdx[r.idx]; mid != "" {
					st, out := runPreCompiledMutant(ctx, pkgDir, binPath, mid, "", timeout)
					results[i].status = st
					results[i].output = out
				}
			}
		}

		for _, r := range results {
			if mutIDByIdx[r.idx] == "" {
				continue
			}
			handled[r.idx] = true
			m := mutants[r.idx]
			switch r.status {
			case MutSurvived:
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
			case MutKilled:
				summary.Killed++
			case MutTimedOut:
				summary.TimedOut++
			}
		}
		cleanupPkg(binPath)
	}

	if denom := summary.Killed + summary.Survived; denom > 0 {
		summary.Score = float64(summary.Killed) / float64(denom)
	}
	return findings, handled, summary
}

func runPreCompiledMutant(ctx context.Context, pkgDir, binPath, mutantID, coverOut string, timeout time.Duration) (MutantStatus, string) {
	tCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	workerTmp, err := os.MkdirTemp("", "loup-mut-w-*")
	if err == nil {
		defer os.RemoveAll(workerTmp)
	}
	args := []string{"-test.count=1"}
	if coverOut != "" {
		args = append(args, "-test.coverprofile="+coverOut)
	}
	cmd := exec.CommandContext(tCtx, binPath, args...)
	cmd.Dir = pkgDir
	env := append(os.Environ(), "LOUP_MUTANT="+mutantID)
	if workerTmp != "" {
		env = append(env, "TMPDIR="+workerTmp, "TEMP="+workerTmp, "TMP="+workerTmp)
	}
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	if tCtx.Err() == context.DeadlineExceeded {
		return MutTimedOut, out.String()
	}
	if runErr == nil {
		return MutSurvived, out.String()
	}
	return MutKilled, out.String()
}

func isGoStringLitExpr(e ast.Expr) bool {
	bl, ok := e.(*ast.BasicLit)
	return ok && bl.Kind == token.STRING
}

func detectGoPackageName(pkgDir, targetFile string) string {
	if targetFile != "" {
		fset := token.NewFileSet()
		if f, err := parser.ParseFile(fset, targetFile, nil, parser.PackageClauseOnly); err == nil && f != nil && f.Name != nil {
			return f.Name.Name
		}
	}
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		if f, err := parser.ParseFile(fset, filepath.Join(pkgDir, e.Name()), nil, parser.PackageClauseOnly); err == nil && f != nil && f.Name != nil {
			return f.Name.Name
		}
	}
	return ""
}

// parseGoCoverProfile parses a Go coverage profile written during the single-compile baseline run,
// returning `"basefile.go:line" -> true` for executed lines.
func parseGoCoverProfile(covFile string) map[string]bool {
	raw, err := os.ReadFile(covFile)
	if err != nil || len(raw) == 0 {
		return nil
	}
	covered := make(map[string]bool)
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		cnt, _ := strconv.Atoi(fields[2])
		if cnt <= 0 {
			continue
		}
		filePart, spanPart, ok := strings.Cut(fields[0], ":")
		if !ok {
			continue
		}
		startSpec, endSpec, ok := strings.Cut(spanPart, ",")
		if !ok {
			continue
		}
		sLineStr, _, _ := strings.Cut(startSpec, ".")
		eLineStr, _, _ := strings.Cut(endSpec, ".")
		sLine, _ := strconv.Atoi(sLineStr)
		eLine, _ := strconv.Atoi(eLineStr)
		base := path.Base(filepath.ToSlash(filePart))
		for ln := sLine; ln <= eLine; ln++ {
			covered[base+":"+strconv.Itoa(ln)] = true
		}
	}
	return covered
}

func looksLikeConcurrencyContention(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, "address already in use") ||
		strings.Contains(l, "bind: only one usage") ||
		strings.Contains(l, "database is locked") ||
		strings.Contains(l, "cannot access the file because it is being used by another process")
}

func fileExistsNonEmpty(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

func looksLikeCompileError(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, "[build failed]") ||
		strings.Contains(l, "syntaxerror") ||
		strings.Contains(l, "cannot use ") ||
		strings.Contains(l, "undefined: ") ||
		strings.Contains(l, "error[e")
}

func isExecutableAvailable(bin string, extraEnv []string) bool {
	if bin == "" {
		return false
	}
	if filepath.IsAbs(bin) || strings.ContainsAny(bin, `/\`) {
		_, err := os.Stat(bin)
		return err == nil
	}
	if _, err := exec.LookPath(bin); err == nil {
		return true
	}
	for _, kv := range extraEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, "PATH") {
			for _, dir := range filepath.SplitList(v) {
				if findLocalBin(dir, bin) != "" {
					return true
				}
			}
		}
	}
	return false
}

func isZeroTestOutput(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, "[no test files]") ||
		strings.Contains(l, "no tests to run") ||
		strings.Contains(l, "collected 0 items") ||
		strings.Contains(l, "running 0 tests") ||
		strings.Contains(l, "no test files found") ||
		strings.Contains(l, "no tests found")
}

func goFileMatchesCurrentHost(relPath string, src []byte) bool {
	base := strings.TrimSuffix(path.Base(filepath.ToSlash(relPath)), ".go")
	if idx := strings.LastIndexByte(base, '_'); idx >= 0 {
		suf := base[idx+1:]
		switch suf {
		case "unix":
			if runtime.GOOS == "windows" || runtime.GOOS == "plan9" || runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
				return false
			}
		case "linux", "darwin", "windows", "freebsd", "openbsd", "netbsd", "dragonfly", "solaris", "aix", "plan9", "js", "wasip1":
			if suf != runtime.GOOS {
				return false
			}
		case "amd64", "arm64", "386", "arm", "wasm", "riscv64", "ppc64le", "s390x":
			if suf != runtime.GOARCH {
				return false
			}
		}
	}
	tagOK := func(tag string) bool {
		switch tag {
		case runtime.GOOS, runtime.GOARCH, "gc":
			return true
		case "unix":
			return runtime.GOOS != "windows" && runtime.GOOS != "plan9" && runtime.GOOS != "js" && runtime.GOOS != "wasip1"
		case "cgo":
			return false
		}
		return false
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(line)
		if strings.HasPrefix(tr, "package ") {
			break
		}
		if constraint.IsGoBuild(tr) || constraint.IsPlusBuild(tr) {
			if expr, err := constraint.Parse(tr); err == nil && !expr.Eval(tagOK) {
				return false
			}
		}
	}
	return true
}

func runTimedTest(ctx context.Context, dir string, args []string, extraEnv []string, timeout time.Duration) (ok bool, timedOut bool, out string) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, args[0], args[1:]...)
	cmd.Dir = dir
	if len(extraEnv) > 0 {
		cmd.Env = mergeEnvCaseInsensitive(os.Environ(), extraEnv)
	}
	cmd.WaitDelay = 2 * time.Second
	raw, err := cmd.CombinedOutput()
	if tctx.Err() == context.DeadlineExceeded {
		return false, true, string(raw)
	}
	return err == nil, false, string(raw)
}

func mergeEnvCaseInsensitive(base, overrides []string) []string {
	out := slices.Clone(base)
	for _, ov := range overrides {
		k, _, ok := strings.Cut(ov, "=")
		if !ok {
			continue
		}
		replaced := false
		for i, cur := range out {
			if ck, _, ok2 := strings.Cut(cur, "="); ok2 && strings.EqualFold(ck, k) {
				out[i] = ov
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, ov)
		}
	}
	return out
}

// splitShellArgs parses a command string respecting single/double quotes (so `--mutate-cmd 'go test -run "TestA|TestB" ./...'` works!).
func splitShellArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	inTok := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == inQuote {
				inQuote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if c == '\'' || c == '"' {
			inQuote = c
			inTok = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if inTok {
				out = append(out, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(c)
		inTok = true
	}
	if inTok {
		out = append(out, cur.String())
	}
	return out
}
