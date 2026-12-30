package digest

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

var (
	ansiRe          = model.NewLazyRegexp(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ghTsRe          = model.NewLazyRegexp(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z\s+`)
	infraRe         = model.NewLazyRegexp(`(?i)(ETIMEDOUT|ECONNRESET|502 Bad Gateway|503 Service Unavailable|rate limit exceeded|TLS handshake timeout|Killed\s*$|exit (code|status) 137|OOMKilled|signal: killed|out of memory|connection refused|context deadline exceeded)`)
	compileRe       = model.NewLazyRegexp(`(?i)(syntax error:|SyntaxError:|undefined:|cannot use .* as|imported and not used|declared and not used|not enough arguments|too many arguments|does not implement|cannot assign|redeclared in this block|unknown field|cannot convert|has no field or method|TS\d{4}:|error\[E\d{4}\]|error\s+(?:CS|MSB|C|LNK|FS)\d{4}:|ModuleNotFoundError|ImportError|cannot find package|no required module provides|unresolved import|mismatched types|undefined reference to|\.py:\d+(?::\d+)?(?::\s+error:\s+.*\[[a-z0-9_-]+\]|\s+-\s+error:))`)
	failStartRe     = model.NewLazyRegexp(`(--- FAIL:|FAIL[\t ]+\S|\bFAILED\b|ERROR at (?:setup|teardown) of \S|ERROR collecting \S+|WARNING:\s+DATA RACE|Failure/Error:|FAILURES!|AssertionError|Expected:|Received:|got .* want|panic:|fatal error:|SIGSEGV:|error\[E\d{4}\]|^\s*●\s+\S|^_{4,}\s+\S|^----\s+\S+.*stdout\s+----|^\s*[×✕]\s+\S|^\s*\d+\)\s+\[|^error:\s+\S|^\[ERROR\]\s+\S|^\s*Failed\s+\S+\s+\[|^npm\s+ERR!\s+\S|^ERR_PNPM_\S+|^\s*ERROR:\s+(?:Could not find|ResolutionImpossible|No matching distribution|Failed building wheel)|^\s*×\s+No solution found|^\s*(?:[A-Za-z]:[/\\])?(?:[A-Za-z0-9_./\\@\[\]-]|\([A-Za-z0-9_.-]+\))+\.[a-zA-Z0-9]+(?:\(\d+,\d+\):\s*(?:fatal\s+)?error\s+(?:TS|CS|MSB|C|LNK|FS)\d+|:\d+:\d+\s+-\s+error(?:\s+TS\d+|:))|^\s*\d+:\d+\s+error\s+\S|^\s*(?:[A-Za-z]:[/\\])?(?:[A-Za-z0-9_./\\@\[\]-]|\([A-Za-z0-9_.-]+\))+\.(?:go|py|ts|tsx|js|jsx|mjs|cjs|rs|vue|svelte|json|css|cs|c|cc|cpp|h|hpp|java|kt|swift|dart|zig):\d+:\d+(?::\s+(?:(?:fatal\s+)?error\b|[A-Z]{1,6}\d{3,4}\b|lint/\S+|format\b|.*\([a-z0-9_-]+\)$|\S)|\s+(?:lint/\S+|format\b))|^\s*(?:[A-Za-z]:[/\\])?[A-Za-z0-9_./\\-]+\.py:\d+:\s+(?:error:|in\s+\S+|E\s+|[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Failure)\b)|^(?:[A-Za-z]:[/\\])?[A-Za-z0-9_./\\-]+\.(?:c|cc|cpp|h|hpp|java|kt|swift|dart|zig):\d+:\s+(?:fatal\s+)?error:|^[A-Z]{1,6}\d{3,4}\s+\S)`)
	blockSplitRe    = model.NewLazyRegexp(`^(--- FAIL:|ERROR at (?:setup|teardown) of \S|ERROR collecting \S+|WARNING:\s+DATA RACE|Failure/Error:|fatal error:|SIGSEGV:|●\s+\S|FAIL\s{2,}\S|[×✕]\s+\S|\d+\)\s+\[|FAILED\s+\S|Failed\s+\S+\s+\[|\[ERROR\]\s+\S|____+\s+\S|----\s+\S+.*stdout\s+----|npm\s+ERR!\s+\S|ERR_PNPM_\S+|error(?:\[E\d{4}\])?:|(?:[A-Za-z]:[/\\])?(?:[A-Za-z0-9_./\\@\[\]-]|\([A-Za-z0-9_.-]+\))+\.[a-zA-Z0-9]+(?:\(\d+,\d+\):\s*(?:fatal\s+)?error\s+(?:TS|CS|MSB|C|LNK|FS)\d+|:\d+:\d+\s+-\s+error(?:\s+TS\d+|:))|\d+:\d+\s+(?:error|warning)\s+\S|(?:[A-Za-z]:[/\\])?(?:[A-Za-z0-9_./\\@\[\]-]|\([A-Za-z0-9_.-]+\))+\.(?:go|py|ts|tsx|js|jsx|mjs|cjs|rs|vue|svelte|json|css|cs|c|cc|cpp|h|hpp|java|kt|swift|dart|zig):\d+:\d+(?::\s+\S|\s+(?:lint/\S+|format\b))|(?:[A-Za-z]:[/\\])?[A-Za-z0-9_./\\-]+\.py:\d+:\s+(?:error:|in\s+\S+|[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Failure)\b)|(?:[A-Za-z]:[/\\])?[A-Za-z0-9_./\\-]+\.(?:c|cc|cpp|h|hpp|java|kt|swift|dart|zig):\d+:\s+(?:fatal\s+)?error:|[A-Z]{1,6}\d{3,4}\s+\S)`)
	noiseLineRe     = model.NewLazyRegexp(`(?i)^(\s*--- PASS:|\s*PASS(?:\s+\S|$)|go: downloading |Downloading |npm warn |added \d+ packages|Resolved \d+ packages? in |Prepared \d+ packages? in |Installed \d+ packages? in |Uninstalled \d+ packages? in |Built \S+ @ |Audited \d+ packages? in |##\[endgroup\]|\s*ok\s+\S+\s+\d|\s*[✓✔√]\s+|\S+::\S+\s+PASSED\b|.*?\bPASSED\s+\[\s*\d+%\]|error:\s+(?:could not compile|aborting due to)\b)`)
	goFailPkgRe     = model.NewLazyRegexp(`^FAIL\t(\S+)\s+`)
	goRunTestRe     = model.NewLazyRegexp(`^=== (?:RUN|CONT)\s+(\S+)`)
	goBuildHdrRe    = model.NewLazyRegexp(`^#\s+\S+`)
	goPanicFrameRe  = model.NewLazyRegexp(`^([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)\.(?:\(\*?[A-Za-z0-9_]+\)\.)?(Test[A-Za-z0-9_]+|Fuzz[A-Za-z0-9_]+|[A-Za-z_][A-Za-z0-9_]*(?:\.func\d+)*)\(`)
	eslintFileRe    = model.NewLazyRegexp(`^(?:[A-Za-z]:[/\\])?(?:[A-Za-z0-9_./\\@\[\]-]|\([A-Za-z0-9_.-]+\))+\.(?:ts|tsx|js|jsx|mjs|cjs|vue|svelte)$`)
	eslintDiagRe    = model.NewLazyRegexp(`^\s*(\d+):(\d+)\s+(error|warning)\s+`)
	prefixedLintRe  = model.NewLazyRegexp(`:\d+:\d+(?::\s+(?:error\b|warning\b|[A-Z]{1,6}\d{3,4}\b|lint/\S+|format\b|.*\([a-z0-9_-]+\)$)|\s+(?:lint/\S+|format\b)|\s+-\s+error:)`)
	pyLineErrRe     = model.NewLazyRegexp(`\.py:\d+:\s+(?:error:|in\s+\S+|E\s+|[A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Failure)\b)`)
	playwrightHdrRe = model.NewLazyRegexp(`^\d+\)\s+\[`)
	cargoFailLineRe = model.NewLazyRegexp(`^test\s+(\S+)\s+\.\.\.\s+FAILED$`)
	cargoStdoutRe   = model.NewLazyRegexp(`^----\s+(\S+)\s+stdout\s+----$`)
	failHeaderRe    = model.NewLazyRegexp(`^FAIL\s+\S+`)
	jsTestTimeRe    = model.NewLazyRegexp(`\s*(?:\(\s*\d+(?:\.\d+)?\s*m?s\s*\)|\d+(?:\.\d+)?\s*m?s)$`)
	pytestSummaryRe = model.NewLazyRegexp(`^=+\s*short test summary info\s*=+$`)
	ownerRepoRe     = model.NewLazyRegexp(`^[\w.-]+/[\w.-]+$`)
	runIDRe         = model.NewLazyRegexp(`^\d+$`)
)

// StripANSI removes CSI (including private/SGR) and OSC (e.g. OSC 8 hyperlinks) terminal escape sequences.
func StripANSI(s string) string {
	return ansiRe.ReplaceAllString(s, "")
}

// FailureItem is a single structured failure preserving full assertion diffs and project stack frames.
type FailureItem struct {
	Source        string             `json:"source"`
	FailureClass  model.FailureClass `json:"failure_class"`
	Title         string             `json:"title"`
	Details       string             `json:"details"` // NEVER truncated to 120 chars! Preserves full diffs!
	Snippet       string             `json:"snippet,omitzero"`
	ReproCmd      string             `json:"repro_cmd,omitzero"`
	Occurrences   int                `json:"occurrences,omitzero"`
	RelatedTitles []string           `json:"related_titles,omitzero"`
	RawStartLine  int                `json:"raw_start_line,omitzero"`
	RawEndLine    int                `json:"raw_end_line,omitzero"`
}

// Brief is the LogDx-CI distilled Repair Brief.
type Brief struct {
	RawLines       int                        `json:"raw_lines"`
	OutLines       int                        `json:"out_lines"`
	FailureClasses map[model.FailureClass]int `json:"failure_classes"`
	Failures       []FailureItem              `json:"failures"`
	ToolFindings   []model.Finding            `json:"tool_findings,omitzero"`
}

// ParseRawLog runs the streaming Tier-B LogDx-CI Hybrid Anchor+Window parser over raw CI/test logs.
// Uses bufio.Scanner with 16 MB line buffer (zero 3x string copies), resets cleanly on job boundaries,
// and preserves full assertion diffs & project stack frames.
func ParseRawLog(raw []byte) *Brief {
	brief := &Brief{
		FailureClasses: make(map[model.FailureClass]int),
	}

	// Fixed 150-line ring buffer for OOM/crash tail fallback (zero 60-90 MB RAM retention on 32 MB logs!).
	const tailCap = 150
	tailRing := make([]string, tailCap)
	tailCount := 0
	var lastRunCmd string
	var detectedJSPM string // pnpm | yarn | bun | npx
	var currentBlock []string
	var lastLintFile string
	var lastJSFailFile string
	var lastGoRunTest string
	var blockPanicGoTest string
	var blockPanicGoPkg string
	blockStartLine := 0
	blockEndLine := 0
	inFailure := false
	truncated := false
	blankStreak := 0
	sawPytestDetail := false
	inPytestSummary := false
	pytestReproByTest := make(map[string]string)
	goBlockStartIdx := 0

	flushBlock := func() {
		if len(currentBlock) == 0 {
			return
		}
		if truncated {
			currentBlock = append(currentBlock, "... (truncated at 120 lines — inspect full job log if needed)")
		}
		text := strings.Join(currentBlock, "\n")
		fc := classifyText(text)
		title := strings.TrimSpace(currentBlock[0])
		if strings.HasPrefix(title, "panic:") || strings.HasPrefix(title, "fatal error:") || strings.HasPrefix(title, "SIGSEGV:") {
			if blockPanicGoPkg != "" && blockPanicGoTest != "" {
				title = blockPanicGoPkg + "::" + blockPanicGoTest
			} else if blockPanicGoTest != "" {
				title = "--- FAIL: " + blockPanicGoTest + " (panic)"
			} else if blockPanicGoPkg != "" {
				title = blockPanicGoPkg + "::(panic)"
			}
		}
		repro := lastRunCmd
		if repro == "" && lastJSFailFile != "" {
			jsRunner := cmp.Or(detectedJSPM, detectJSPackageManagerFromCwd(), "npx")
			if rest, ok := strings.CutPrefix(title, "● "); ok {
				name := strings.TrimSpace(jsTestTimeRe.ReplaceAllString(strings.TrimSpace(rest), ""))
				repro = fmt.Sprintf("%s jest %s -t %q", jsRunner, lastJSFailFile, name)
			} else if rest, ok := strings.CutPrefix(title, "✕ "); ok {
				name := strings.TrimSpace(jsTestTimeRe.ReplaceAllString(strings.TrimSpace(rest), ""))
				repro = fmt.Sprintf("%s jest %s -t %q", jsRunner, lastJSFailFile, name)
			} else if rest, ok := strings.CutPrefix(title, "× "); ok {
				name := strings.TrimSpace(jsTestTimeRe.ReplaceAllString(strings.TrimSpace(rest), ""))
				repro = fmt.Sprintf("%s vitest run %s -t %q", jsRunner, lastJSFailFile, name)
			} else if strings.HasPrefix(title, "FAIL ") && strings.Contains(title, " > ") {
				if _, testPart, ok := strings.Cut(title, " > "); ok {
					name := strings.TrimSpace(jsTestTimeRe.ReplaceAllString(strings.TrimSpace(testPart), ""))
					repro = fmt.Sprintf("%s vitest run %s -t %q", jsRunner, lastJSFailFile, name)
				}
			}
		}
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "raw-log",
			FailureClass: fc,
			Title:        title,
			Details:      text,
			ReproCmd:     repro,
			RawStartLine: blockStartLine,
			RawEndLine:   blockEndLine,
		})
		brief.OutLines += len(currentBlock)
		currentBlock = nil
		blockPanicGoTest = ""
		blockPanicGoPkg = ""
		blockStartLine = 0
		blockEndLine = 0
		inFailure = false
		truncated = false
		blankStreak = 0
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		brief.RawLines++
		line := strings.TrimRight(sc.Text(), "\r")
		line = ansiRe.ReplaceAllString(line, "")
		line = ghTsRe.ReplaceAllString(line, "")

		// Multi-job boundary resets failure block and repro command cleanly!
		if strings.HasPrefix(line, "=== JOB: ") {
			flushBlock()
			lastRunCmd = ""
			lastLintFile = ""
			lastJSFailFile = ""
			lastGoRunTest = ""
			sawPytestDetail = false
			inPytestSummary = false
			goBlockStartIdx = len(brief.Failures)
			continue
		}

		if cmd, ok := strings.CutPrefix(strings.TrimSpace(line), "##[group]Run "); ok {
			flushBlock()
			lastLintFile = ""
			lastJSFailFile = ""
			lastGoRunTest = ""
			sawPytestDetail = false
			inPytestSummary = false
			goBlockStartIdx = len(brief.Failures)
			cmd = strings.TrimSpace(cmd)
			// Skip GitHub Actions meta-steps (e.g. actions/checkout@v4) from ReproCmd!
			if !strings.Contains(cmd, "@v") && !strings.HasPrefix(cmd, "actions/") {
				lastRunCmd = cmd
			}
			continue
		}

		trimmed := strings.TrimSpace(line)

		// Detect JS package manager (pnpm/yarn/bun) from runner banners or lastRunCmd for accurate repro commands!
		if detectedJSPM == "" {
			lowLine := strings.ToLower(trimmed)
			switch {
			case strings.Contains(lowLine, "err_pnpm_") || strings.HasPrefix(lowLine, "> ") && strings.Contains(lowLine, "pnpm") || strings.HasPrefix(strings.ToLower(lastRunCmd), "pnpm "):
				detectedJSPM = "pnpm exec"
			case strings.HasPrefix(lowLine, "yarn run ") || strings.HasPrefix(strings.ToLower(lastRunCmd), "yarn "):
				detectedJSPM = "yarn exec"
			case strings.HasPrefix(lowLine, "bun test") || strings.HasPrefix(strings.ToLower(lastRunCmd), "bun "):
				detectedJSPM = "bunx"
			}
		}

		// Extract package path from Go goroutine panic stack frames (`github.com/org/pkg.TestFoo.func1(...)`, `pkg.(*Svc).Run(...)`)!
		// Skip stdlib frames so the first user/module package wins!
		if inFailure && blockPanicGoPkg == "" {
			if pm := goPanicFrameRe.FindStringSubmatch(trimmed); len(pm) >= 3 && !isGoStdlibPanicPkg(pm[1]) {
				blockPanicGoPkg = pm[1]
				if blockPanicGoTest == "" && strings.HasPrefix(pm[2], "Test") {
					if dot := strings.IndexByte(pm[2], '.'); dot > 0 {
						blockPanicGoTest = pm[2][:dot]
					} else {
						blockPanicGoTest = pm[2]
					}
				}
			}
		}

		// Track active Go test name (`=== RUN` / `=== CONT`) so panics without `--- FAIL:` keep test identity!
		// When a child subtest passes (`--- PASS: TestParent/sub1`), pop back to `TestParent` instead of clearing!
		if m := goRunTestRe.FindStringSubmatch(trimmed); len(m) >= 2 {
			lastGoRunTest = m[1]
		} else if rest, ok := strings.CutPrefix(trimmed, "--- PASS:"); ok {
			if fields := strings.Fields(rest); len(fields) > 0 && fields[0] == lastGoRunTest {
				if slash := strings.LastIndexByte(lastGoRunTest, '/'); slash > 0 {
					lastGoRunTest = lastGoRunTest[:slash]
				} else {
					lastGoRunTest = ""
				}
			}
		} else if rest, ok := strings.CutPrefix(trimmed, "--- SKIP:"); ok {
			if fields := strings.Fields(rest); len(fields) > 0 && fields[0] == lastGoRunTest {
				if slash := strings.LastIndexByte(lastGoRunTest, '/'); slash > 0 {
					lastGoRunTest = lastGoRunTest[:slash]
				} else {
					lastGoRunTest = ""
				}
			}
		}

		// Track ESLint stylish file headers (`src/app.ts` or `app/(group)/page.tsx`) across multiple files!
		if eslintFileRe.MatchString(trimmed) && (!inFailure || lastLintFile != "" || blankStreak >= 1) {
			if inFailure {
				flushBlock()
			}
			lastLintFile = trimmed
			tailRing[tailCount%tailCap] = line
			tailCount++
			continue
		}

		// Track Go compiler package header (`# github.com/acme/pkg`) so build errors stay grouped clearly!
		if goBuildHdrRe.MatchString(trimmed) && !strings.HasPrefix(trimmed, "##[") {
			flushBlock()
			inFailure = true
			blockStartLine = brief.RawLines
			blockEndLine = brief.RawLines
			currentBlock = append(currentBlock, line)
			blankStreak = 0
			tailRing[tailCount%tailCap] = line
			tailCount++
			continue
		}

		// Go package failure trailer (`FAIL\tgithub.com/acme/pkg\t0.02s` or `FAIL\tpkg [build failed]`):
		// Backfill package hint onto preceding `--- FAIL:` items so EnrichWithSourceSnippets resolves Go basenames,
		// AND emit a package failure if no `--- FAIL:` item was captured (e.g. build failure or TestMain os.Exit(1))!
		if m := goFailPkgRe.FindStringSubmatch(line); len(m) >= 2 {
			flushBlock()
			lastGoRunTest = ""
			pkg := strings.TrimSpace(m[1])
			if len(brief.Failures) == goBlockStartIdx {
				fc := classifyText(line)
				brief.FailureClasses[fc]++
				brief.Failures = append(brief.Failures, FailureItem{
					Source:       "raw-log",
					FailureClass: fc,
					Title:        strings.TrimSpace(line),
					Details:      line,
					ReproCmd:     lastRunCmd,
					RawStartLine: brief.RawLines,
					RawEndLine:   brief.RawLines,
				})
				brief.OutLines++
			} else if pkg != "" {
				for i := goBlockStartIdx; i < len(brief.Failures); i++ {
					if strings.HasPrefix(brief.Failures[i].Title, "--- FAIL:") && !strings.Contains(brief.Failures[i].Title, "::") {
						testName := strings.TrimSpace(strings.TrimPrefix(brief.Failures[i].Title, "--- FAIL:"))
						if sp := strings.IndexByte(testName, ' '); sp > 0 {
							testName = testName[:sp]
						}
						brief.Failures[i].Title = pkg + "::" + testName
					}
				}
			}
			goBlockStartIdx = len(brief.Failures)
			continue
		}

		// Pytest `=== short test summary info ===`: skip duplicate `FAILED path::test` lines when full `____ test ____` blocks were already captured!
		if pytestSummaryRe.MatchString(trimmed) {
			flushBlock()
			inPytestSummary = true
			continue
		}
		if inPytestSummary && sawPytestDetail {
			if strings.HasPrefix(trimmed, "FAILED ") || strings.HasPrefix(trimmed, "ERROR ") {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 && strings.Contains(fields[1], "::") && strings.Contains(fields[1], ".py") {
					nodeID := fields[1]
					if _, testLeaf, ok := strings.Cut(nodeID, "::"); ok && testLeaf != "" {
						pytestReproByTest[testLeaf] = nodeID
						// Pytest detail headers render class methods with `.` (`TestAuth.test_login`), while summary uses `::` (`TestAuth::test_login`).
						if dotLeaf := strings.ReplaceAll(testLeaf, "::", "."); dotLeaf != testLeaf {
							pytestReproByTest[dotLeaf] = nodeID
						}
					}
				}
				continue
			}
		}

		if noiseLineRe.MatchString(line) {
			if inFailure {
				flushBlock()
			}
			continue
		}
		if isFrameworkNoiseFrame(line) {
			if inFailure && (len(currentBlock) == 0 || !strings.HasPrefix(currentBlock[len(currentBlock)-1], "  [...")) {
				currentBlock = append(currentBlock, "  [... framework/runtime frames collapsed]")
				blockEndLine = brief.RawLines
			}
			continue
		}
		tailRing[tailCount%tailCap] = line
		tailCount++

		if strings.HasPrefix(trimmed, "____") && strings.HasSuffix(trimmed, "____") {
			sawPytestDetail = true
		}

		// Attach file path prefix to ESLint stylish diagnostic lines (`  12:5  error|warning  ...`) for clustering & snippets!
		diagLine := line
		isEslintDiag := false
		if lastLintFile != "" && eslintDiagRe.MatchString(line) {
			if m := eslintDiagRe.FindStringSubmatch(line); len(m) >= 4 {
				rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), m[1]+":"+m[2]))
				diagLine = fmt.Sprintf("%s:%s:%s: %s", lastLintFile, m[1], m[2], rest)
				isEslintDiag = true
			}
		}

		// Capture Jest/Vitest file path from `FAIL  src/a.test.ts` banners (whether inFailure or starting fresh!).
		if failHeaderRe.MatchString(trimmed) {
			if flds := strings.Fields(trimmed); len(flds) >= 2 && strings.Contains(flds[1], ".") {
				lastJSFailFile = flds[1]
			}
		}

		if isEslintDiag || failStartRe.MatchString(line) || compileRe.MatchString(line) || infraRe.MatchString(line) ||
			integrityBlockRe.MatchString(line) || contractBreakRe.MatchString(line) || lintStyleRe.MatchString(line) {
			if inFailure && (isEslintDiag || blockSplitRe.MatchString(trimmed)) {
				// 1. Do NOT flush a Jest/Vitest `FAIL  src/a.test.ts` file banner (with optional indented `describe` headers)
				//    as an orphan failure when followed by `● Suite > test`, `× test`, or `✕ test`!
				if len(currentBlock) >= 1 && len(currentBlock) <= 4 && failHeaderRe.MatchString(strings.TrimSpace(currentBlock[0])) &&
					(strings.HasPrefix(trimmed, "● ") || strings.HasPrefix(trimmed, "× ") || strings.HasPrefix(trimmed, "✕ ")) {
					if flds := strings.Fields(strings.TrimSpace(currentBlock[0])); len(flds) >= 2 && strings.Contains(flds[1], ".") {
						lastJSFailFile = flds[1]
					}
					currentBlock = []string{diagLine}
					blockStartLine = brief.RawLines
					blockEndLine = brief.RawLines
					blankStreak = 0
					continue
				}
				// 2. Do NOT let a generic `error: ...`, pytest traceback line (`tests/x.py:10: in foo`),
				//    or chained Python exception split an active test failure block in half!
				if (strings.HasPrefix(trimmed, "error:") || pyLineErrRe.MatchString(trimmed) || isPytestChainedExcLine(trimmed)) && isActiveTestBlock(currentBlock) {
					if len(currentBlock) < 120 {
						currentBlock = append(currentBlock, diagLine)
						blockEndLine = brief.RawLines
					} else {
						truncated = true
					}
					blankStreak = 0
					continue
				}
				// 3. Keep Go compiler error lines (`file.go:10:2: ...`) grouped under their `# pkg` header instead of splitting into 1-line blocks!
				if len(currentBlock) > 0 && goBuildHdrRe.MatchString(strings.TrimSpace(currentBlock[0])) {
					if len(currentBlock) < 120 {
						currentBlock = append(currentBlock, diagLine)
						blockEndLine = brief.RawLines
					} else {
						truncated = true
					}
					blankStreak = 0
					continue
				}
				flushBlock()
			}
			if !inFailure {
				blockStartLine = brief.RawLines
				if lastGoRunTest != "" && (strings.HasPrefix(trimmed, "panic:") || strings.HasPrefix(trimmed, "fatal error:") || strings.HasPrefix(trimmed, "SIGSEGV:")) {
					blockPanicGoTest = lastGoRunTest
				}
			}
			inFailure = true
			blankStreak = 0
			if len(currentBlock) < 120 {
				currentBlock = append(currentBlock, diagLine)
				blockEndLine = brief.RawLines
			} else {
				truncated = true
			}
			continue
		}
		if inFailure {
			if trimmed == "" {
				blankStreak++
				// Single blank line ends single-line compiler/linter blocks (rustc, tsc, ruff, eslint, mypy) cleanly!
				if blankStreak >= 2 || (blankStreak >= 1 && isSingleBlankTerminatedBlock(currentBlock)) {
					flushBlock()
					continue
				}
			} else {
				blankStreak = 0
			}
			if len(currentBlock) < 120 {
				currentBlock = append(currentBlock, diagLine)
				blockEndLine = brief.RawLines
			} else {
				truncated = true
			}
		}
	}
	flushBlock()
	if err := sc.Err(); err != nil {
		brief.FailureClasses[model.FailInfraFlaky]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "raw-log",
			FailureClass: model.FailInfraFlaky,
			Title:        "Log scanner error (truncated line >16 MB)",
			Details:      err.Error(),
		})
	}

	// OOM / Crash Fallback (exit 137 / SIGSEGV without summary): emit last <=150 clean lines ONLY if log shows failure/crash!
	if len(brief.Failures) == 0 && tailCount > 0 {
		n := min(tailCount, tailCap)
		tail := make([]string, 0, n)
		startIdx := 0
		if tailCount > tailCap {
			startIdx = tailCount % tailCap
		}
		for i := range n {
			tail = append(tail, tailRing[(startIdx+i)%tailCap])
		}
		text := strings.Join(tail, "\n")
		if looksLikeUnstructuredFailure(text) {
			fc := classifyText(text)
			brief.FailureClasses[fc]++
			brief.Failures = append(brief.Failures, FailureItem{
				Source:       "tail-fallback",
				FailureClass: fc,
				Title:        "Crash / OOM / unstructured failure (last lines preserved)",
				Details:      text,
				ReproCmd:     lastRunCmd,
			})
			brief.OutLines += len(tail)
		}
	}
	brief.dedupGoSubtestParents()
	brief.dedupCargoTestSummaries()
	brief.synthesizeSingleTestRepros(pytestReproByTest)
	brief.ClusterFailures()
	return brief
}

// dedupCargoTestSummaries removes redundant 1-line `test mod::fn ... FAILED` rows when a detailed
// `---- mod::fn stdout ----` block was already captured for the same Rust test.
func (b *Brief) dedupCargoTestSummaries() {
	if len(b.Failures) < 2 {
		return
	}
	hasDetailed := make(map[string]bool)
	for _, f := range b.Failures {
		if m := cargoStdoutRe.FindStringSubmatch(strings.TrimSpace(f.Title)); len(m) >= 2 {
			hasDetailed[m[1]] = true
		}
	}
	if len(hasDetailed) == 0 {
		return
	}
	kept := make([]FailureItem, 0, len(b.Failures))
	for _, f := range b.Failures {
		if m := cargoFailLineRe.FindStringSubmatch(strings.TrimSpace(f.Title)); len(m) >= 2 && hasDetailed[m[1]] {
			if b.FailureClasses[f.FailureClass] > 0 {
				b.FailureClasses[f.FailureClass]--
				if b.FailureClasses[f.FailureClass] == 0 {
					delete(b.FailureClasses, f.FailureClass)
				}
			}
			continue
		}
		kept = append(kept, f)
	}
	b.Failures = kept
}

// dedupGoSubtestParents removes redundant bare parent `--- FAIL: TestFoo` (and intermediate `TestFoo/group`)
// summaries when at least one failing child subtest `TestFoo/...` is already captured in the same package.
func (b *Brief) dedupGoSubtestParents() {
	if len(b.Failures) < 2 {
		return
	}
	hasSubtest := make(map[string]bool)
	extractGoName := func(title string) (pkg, name string, ok bool) {
		if p, t, hasSep := strings.Cut(title, "::"); hasSep && strings.HasPrefix(t, "Test") {
			return p, t, true
		}
		if rest, isDash := strings.CutPrefix(strings.TrimSpace(title), "--- FAIL:"); isDash {
			fields := strings.Fields(rest)
			if len(fields) > 0 && strings.HasPrefix(fields[0], "Test") {
				return "", fields[0], true
			}
		}
		return "", "", false
	}
	for _, f := range b.Failures {
		if pkg, name, ok := extractGoName(f.Title); ok {
			for cur := name; ; {
				slash := strings.LastIndexByte(cur, '/')
				if slash <= 0 {
					break
				}
				cur = cur[:slash]
				hasSubtest[pkg+"\x00"+cur] = true
			}
		}
	}
	if len(hasSubtest) == 0 {
		return
	}
	kept := make([]FailureItem, 0, len(b.Failures))
	for _, f := range b.Failures {
		if pkg, name, ok := extractGoName(f.Title); ok {
			if hasSubtest[pkg+"\x00"+name] && strings.Count(strings.TrimSpace(f.Details), "\n") == 0 {
				if b.FailureClasses[f.FailureClass] > 0 {
					b.FailureClasses[f.FailureClass]--
					if b.FailureClasses[f.FailureClass] == 0 {
						delete(b.FailureClasses, f.FailureClass)
					}
				}
				continue
			}
		}
		kept = append(kept, f)
	}
	b.Failures = kept
}

// synthesizeSingleTestRepros populates crisp, shell-safe single-test repro commands when ReproCmd is empty,
// so agents can immediately re-run the exact failing test without running the whole suite.
func (b *Brief) synthesizeSingleTestRepros(pytestReproByTest map[string]string) {
	for i := range b.Failures {
		f := &b.Failures[i]
		if f.ReproCmd != "" {
			continue
		}
		// Go: `github.com/org/repo/pkg::TestFoo/sub` (skip `command-line-arguments`)
		if pkg, testName, ok := strings.Cut(f.Title, "::"); ok && pkg != "command-line-arguments" && strings.HasPrefix(testName, "Test") &&
			!strings.ContainsAny(pkg, " \t\r\n'\"$;|&`<>()\\") && !strings.ContainsAny(testName, " \t\r\n'") {
			parts := strings.Split(testName, "/")
			for j, pt := range parts {
				parts[j] = "^" + regexp.QuoteMeta(pt) + "$"
			}
			f.ReproCmd = fmt.Sprintf("go test %s -run '%s'", pkg, strings.Join(parts, "/"))
			continue
		}
		// Pytest `FAILED tests/test_x.py::test_foo ...`
		if rest, ok := strings.CutPrefix(strings.TrimSpace(f.Title), "FAILED "); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 && strings.Contains(fields[0], "::") && strings.Contains(fields[0], ".py") && !strings.ContainsAny(fields[0], "\r\n") {
				f.ReproCmd = "pytest " + quoteReproArg(fields[0])
				continue
			}
		}
		// Pytest full failure header `____ test_foo ____`, `____ TestCls.test_foo ____`, or `____ ERROR at setup of test_foo ____`!
		if strings.HasPrefix(f.Title, "____") && strings.HasSuffix(f.Title, "____") {
			leaf := strings.TrimSpace(strings.Trim(f.Title, "_ "))
			isSetupOrTeardown := false
			for _, pfx := range []string{"ERROR at setup of ", "ERROR at teardown of ", "ERROR at call of "} {
				if strings.HasPrefix(leaf, pfx) {
					leaf = strings.TrimPrefix(leaf, pfx)
					isSetupOrTeardown = true
				}
			}
			if nodeID := pytestReproByTest[leaf]; nodeID != "" && !strings.ContainsAny(nodeID, "\r\n") {
				f.ReproCmd = "pytest " + quoteReproArg(nodeID)
				continue
			}
			if isSetupOrTeardown && leaf != "" && !strings.ContainsAny(leaf, "\r\n") {
				f.ReproCmd = "pytest -k " + quoteReproArg(leaf)
				continue
			}
		}
		// Direct `ERROR at setup of test_foo` title without `____` wrapper
		if strings.HasPrefix(f.Title, "ERROR at setup of ") || strings.HasPrefix(f.Title, "ERROR at teardown of ") {
			leaf := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(f.Title, "ERROR at setup of "), "ERROR at teardown of "))
			if nodeID := pytestReproByTest[leaf]; nodeID != "" && !strings.ContainsAny(nodeID, "\r\n") {
				f.ReproCmd = "pytest " + quoteReproArg(nodeID)
				continue
			}
			if leaf != "" && !strings.ContainsAny(leaf, "\r\n") {
				f.ReproCmd = "pytest -k " + quoteReproArg(leaf)
				continue
			}
		}
		// Pytest collection failure (`ERROR collecting tests/test_x.py`)
		if rest, ok := strings.CutPrefix(strings.TrimSpace(f.Title), "ERROR collecting "); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 && !strings.ContainsAny(fields[0], "\r\n") {
				f.ReproCmd = "pytest " + quoteReproArg(fields[0])
				continue
			}
		}
		// Cargo test detailed stdout or summary failure (`---- mod::fn stdout ----` / `test mod::fn ... FAILED`)
		if m := cargoStdoutRe.FindStringSubmatch(strings.TrimSpace(f.Title)); len(m) >= 2 && !strings.ContainsAny(m[1], "\r\n") {
			f.ReproCmd = "cargo test " + quoteReproArg(m[1]) + " -- --exact"
			continue
		}
		if m := cargoFailLineRe.FindStringSubmatch(strings.TrimSpace(f.Title)); len(m) >= 2 && !strings.ContainsAny(m[1], "\r\n") {
			f.ReproCmd = "cargo test " + quoteReproArg(m[1]) + " -- --exact"
			continue
		}
	}
}

func quoteReproArg(s string) string {
	safe := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '/' || c == ':' || c == '-' || c == '+') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func looksLikeUnstructuredFailure(s string) bool {
	l := strings.ToLower(s)
	for _, kw := range []string{"error", "fail", "panic", "fatal", "killed", "oom", "sigsegv", "exit code", "exit status", "exception", "traceback", "segfault"} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

type junitFail struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

type junitCase struct {
	Classname string     `xml:"classname,attr"`
	Name      string     `xml:"name,attr"`
	Failure   *junitFail `xml:"failure"`
	Error     *junitFail `xml:"error"`
}

type junitSuite struct {
	Suites []junitSuite `xml:"testsuite"` // supports nested <testsuite> (Vitest/Jest/JUnit5)!
	Cases  []junitCase  `xml:"testcase"`
}

// ParseJUnitXML parses Tier-A JUnit XML reports recursively with zero interleaving.
func ParseJUnitXML(raw []byte) (*Brief, error) {
	var root junitSuite
	if err := xml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse junit xml: %w", err)
	}
	var allCases []junitCase
	var collect func(s junitSuite)
	collect = func(s junitSuite) {
		allCases = append(allCases, s.Cases...)
		for _, sub := range s.Suites {
			collect(sub)
		}
	}
	collect(root)

	brief := &Brief{
		RawLines:       bytes.Count(raw, []byte("\n")) + 1,
		FailureClasses: make(map[model.FailureClass]int),
	}
	for _, tc := range allCases {
		f := tc.Failure
		if f == nil {
			f = tc.Error
		}
		if f == nil {
			continue
		}
		details := strings.TrimSpace(f.Message + "\n" + strings.TrimSpace(f.Text))
		fc := classifyText(details)
		if fc == model.FailLintStyle {
			fc = model.FailTestAssertion
		}
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "junit",
			FailureClass: fc,
			Title:        strings.TrimSpace(tc.Classname + "::" + tc.Name),
			Details:      details,
		})
		brief.OutLines += strings.Count(details, "\n") + 2
	}
	brief.ClusterFailures()
	return brief, nil
}

// ParseGoTestJSON parses Tier-A `go test -json` streams deterministically, including Go 1.24+ ImportPath build-fail and package panics.
func ParseGoTestJSON(raw []byte) *Brief {
	type goEvent struct {
		Action     string `json:"Action"`
		Package    string `json:"Package"`
		ImportPath string `json:"ImportPath"`
		Test       string `json:"Test"`
		Output     string `json:"Output"`
	}
	brief := &Brief{
		RawLines:       bytes.Count(raw, []byte("\n")) + 1,
		FailureClasses: make(map[model.FailureClass]int),
	}
	logsByKey := make(map[string][]string)
	failedKeys := make(map[string]bool)

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		var ev goEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		pkg := cmp.Or(ev.Package, ev.ImportPath)
		target := ev.Test
		if target == "" {
			target = "(package)"
		}
		key := pkg + "::" + target
		switch ev.Action {
		case "output", "build-output":
			logsByKey[key] = append(logsByKey[key], strings.TrimRight(ev.Output, "\r\n"))
		case "fail", "build-fail":
			if ev.Test != "" || ev.Action == "build-fail" || len(logsByKey[key]) > 0 {
				failedKeys[key] = true
			}
		}
	}

	// Deduplicate Go parent/subtest noise AND redundant `pkg::(package)` summary rows when a test in pkg already failed!
	pkgHasFailedTest := make(map[string]bool)
	for key := range failedKeys {
		pkg, testName, _ := strings.Cut(key, "::")
		if testName != "(package)" {
			pkgHasFailedTest[pkg] = true
		}
		if testName == "(package)" || !strings.Contains(testName, "/") {
			continue
		}
		parent := testName
		for idx := strings.LastIndexByte(parent, '/'); idx > 0; idx = strings.LastIndexByte(parent, '/') {
			parent = parent[:idx]
			pKey := pkg + "::" + parent
			if failedKeys[pKey] && !goParentHasUniqueError(logsByKey[pKey]) {
				delete(failedKeys, pKey)
			}
		}
	}
	for pkg := range pkgHasFailedTest {
		pKey := pkg + "::(package)"
		if failedKeys[pKey] && !goPkgHasUniqueError(logsByKey[pKey]) {
			delete(failedKeys, pKey)
		}
	}

	// Deterministic ordering via Go 1.23+ slices.Sorted(maps.Keys(...))!
	for _, key := range slices.Sorted(maps.Keys(failedKeys)) {
		pkg, testName, _ := strings.Cut(key, "::")
		details := strings.Join(logsByKey[key], "\n")
		fc := classifyText(details)
		repro := fmt.Sprintf("go test %s", pkg)
		if testName != "(package)" {
			repro = fmt.Sprintf("go test %s -run '%s'", pkg, escapeGoSubtestRegex(testName))
		}
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "go-test-json",
			FailureClass: fc,
			Title:        key,
			Details:      details,
			ReproCmd:     repro,
		})
		brief.OutLines += len(logsByKey[key]) + 1
	}
	brief.ClusterFailures()
	return brief
}

func goParentHasUniqueError(lines []string) bool {
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "=== RUN") || strings.HasPrefix(t, "=== PAUSE") ||
			strings.HasPrefix(t, "=== CONT") || strings.HasPrefix(t, "=== NAME") ||
			strings.HasPrefix(t, "--- FAIL:") || strings.HasPrefix(t, "--- PASS:") ||
			strings.HasPrefix(t, "--- SKIP:") {
			continue
		}
		return true
	}
	return false
}

func goPkgHasUniqueError(lines []string) bool {
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || t == "FAIL" || strings.HasPrefix(t, "FAIL\t") || strings.HasPrefix(t, "FAIL ") ||
			strings.HasPrefix(t, "exit status ") || strings.HasPrefix(t, "PASS") {
			continue
		}
		return true
	}
	return false
}

// escapeGoSubtestRegex wraps each `/` segment in `^...$` so `-run` matches the exact subtest!
func escapeGoSubtestRegex(testName string) string {
	parts := strings.Split(testName, "/")
	for i, p := range parts {
		parts[i] = "^" + regexp.QuoteMeta(strings.ReplaceAll(p, "'", "")) + "$"
	}
	return strings.Join(parts, "/")
}

// FetchFailedGitHubRunLogs fetches failed job logs directly via GitHub REST API (16 MB/job, 32 MB total cap).
func FetchFailedGitHubRunLogs(ctx context.Context, ownerRepo, runID, token string, offline bool) ([]byte, error) {
	if offline {
		return nil, errors.New("network egress disabled (offline mode / LOUP_OFFLINE=1)")
	}
	if !ownerRepoRe.MatchString(ownerRepo) {
		return nil, fmt.Errorf("invalid owner/repo %q", ownerRepo)
	}
	if !runIDRe.MatchString(runID) {
		return nil, fmt.Errorf("invalid run ID %q", runID)
	}

	client := &http.Client{Timeout: 20 * time.Second}
	jobsURL := fmt.Sprintf("https://api.github.com/repos/%s/actions/runs/%s/jobs?per_page=100", ownerRepo, runID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jobsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch github jobs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github jobs API returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Jobs []struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			Conclusion string `json:"conclusion"`
		} `json:"jobs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}

	const maxTotalBytes = 32 * 1024 * 1024
	var combined bytes.Buffer
	var fetchErrs []error
	for _, job := range payload.Jobs {
		if job.Conclusion != "failure" && job.Conclusion != "timed_out" {
			continue
		}
		if combined.Len() >= maxTotalBytes {
			break
		}
		logBytes, err := fetchSingleJobLog(ctx, client, ownerRepo, job.ID, token)
		if err != nil {
			fetchErrs = append(fetchErrs, fmt.Errorf("job %s: %w", job.Name, err))
			continue
		}
		fmt.Fprintf(&combined, "=== JOB: %s ===\n", job.Name)
		remaining := maxTotalBytes - combined.Len()
		if remaining <= 0 {
			break
		}
		if len(logBytes) > remaining {
			logBytes = logBytes[:remaining]
		}
		combined.Write(logBytes)
		combined.WriteByte('\n')
	}
	if combined.Len() == 0 && len(fetchErrs) > 0 {
		return nil, errors.Join(fetchErrs...)
	}
	return combined.Bytes(), nil
}

func fetchSingleJobLog(ctx context.Context, client *http.Client, ownerRepo string, jobID int64, token string) ([]byte, error) {
	logURL := fmt.Sprintf("https://api.github.com/repos/%s/actions/jobs/%d/logs", ownerRepo, jobID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, logURL, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
}

// FormatText renders the LogDx-CI Repair Brief cleanly within the default 3000-token budget.
func (b *Brief) FormatText() string {
	return b.FormatTextWithBudget(3000)
}

func isActiveTestBlock(lines []string) bool {
	if len(lines) == 0 {
		return false
	}
	first := strings.TrimSpace(lines[0])
	return strings.HasPrefix(first, "--- FAIL:") || strings.HasPrefix(first, "● ") ||
		strings.HasPrefix(first, "× ") || strings.HasPrefix(first, "✕ ") || strings.HasPrefix(first, "____") ||
		strings.HasPrefix(first, "---- ") ||
		strings.HasPrefix(first, "ERROR collecting ") || strings.HasPrefix(first, "ERROR at ") ||
		failHeaderRe.MatchString(first) || playwrightHdrRe.MatchString(first) ||
		strings.HasPrefix(first, "panic:") || strings.HasPrefix(first, "fatal error:")
}

func isPytestChainedExcLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "During handling of the above exception") ||
		strings.HasPrefix(trimmed, "The above exception was the direct cause")
}

func isSingleBlankTerminatedBlock(lines []string) bool {
	if len(lines) == 0 {
		return false
	}
	first := strings.TrimSpace(lines[0])
	// NOTE: tsc `--pretty` (`file.ts:10:5 - error TS2345: ...`) puts a blank line BEFORE its code frame
	// and `The expected type comes from...` continuation, so do NOT terminate it on the first blank line!
	if strings.Contains(first, " - error TS") {
		return false
	}
	return strings.HasPrefix(first, "error[E") || strings.HasPrefix(first, "error:") ||
		eslintDiagRe.MatchString(first) || prefixedLintRe.MatchString(first) ||
		pyLineErrRe.MatchString(first) ||
		strings.Contains(first, "): error ") || strings.Contains(first, "): fatal error ")
}

func isGoStdlibPanicPkg(pkg string) bool {
	if first, _, ok := strings.Cut(pkg, "/"); ok && strings.Contains(first, ".") {
		return false
	}
	for _, std := range []string{"runtime/", "testing/", "encoding/", "net/", "os/", "io/", "fmt/", "sync/", "syscall/", "reflect/", "database/", "crypto/", "internal/", "bufio/", "bytes/", "strings/", "time/"} {
		if strings.HasPrefix(pkg, std) {
			return true
		}
	}
	return false
}

func detectJSPackageManagerFromCwd() string {
	switch {
	case fileExistsInCwd("pnpm-lock.yaml"):
		return "pnpm exec"
	case fileExistsInCwd("yarn.lock"):
		return "yarn exec"
	case fileExistsInCwd("bun.lock") || fileExistsInCwd("bun.lockb"):
		return "bunx"
	default:
		return ""
	}
}

func fileExistsInCwd(name string) bool {
	fi, err := os.Stat(name)
	return err == nil && !fi.IsDir()
}

func isFrameworkNoiseFrame(line string) bool {
	l := strings.ToLower(line)
	return strings.Contains(l, "/node_modules/") || strings.Contains(l, `\node_modules\`) ||
		strings.Contains(l, "node:internal/") || strings.Contains(l, "(internal/modules/") ||
		strings.Contains(l, "at processticksandrejections") || strings.Contains(l, "jest-circus/") || strings.Contains(l, "vitest/dist/") ||
		strings.Contains(l, "/site-packages/") || strings.Contains(l, `\site-packages\`) ||
		strings.Contains(l, "/_pytest/") || strings.Contains(l, `\_pytest\`) ||
		strings.Contains(l, "/pluggy/") || strings.Contains(l, `\pluggy\`) ||
		strings.Contains(l, "/unittest/case.py") || strings.Contains(l, `\unittest\case.py`) ||
		strings.Contains(l, "/unittest/runner.py") || strings.Contains(l, `\unittest\runner.py`) ||
		strings.Contains(l, "importlib/_bootstrap") || strings.Contains(l, `importlib\_bootstrap`) ||
		strings.Contains(l, "runtime/panic.go:") || strings.Contains(l, "runtime/debug.go:") ||
		strings.Contains(l, "runtime/proc.go:") || strings.Contains(l, "runtime/asm_") ||
		strings.Contains(l, "testing/testing.go:") || strings.Contains(l, "testing.trunner(") ||
		strings.Contains(l, "/rustc/") || strings.Contains(l, `\rustc\`) ||
		strings.Contains(l, "core::panicking::") || strings.Contains(l, "std::panicking::") ||
		strings.Contains(l, "at system.runtimemethodhandle.") || strings.Contains(l, "at xunit.sdk.") ||
		strings.Contains(l, "at nunit.framework.internal.") || strings.Contains(l, "at org.junit.jupiter.")
}
