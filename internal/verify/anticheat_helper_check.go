package verify

import (
	"fmt"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// checkTestHelperSabotage inspects dedicated test helpers (HardBlocker) and test-file helpers (Advisory)
// for fail/assert gutting, rename+gut evasion, and >=50% assertion stripping.
func checkTestHelperSabotage(p FilePair) []model.Finding {
	isDedicatedHelper := astcore.IsTestHelperFile(p.Path)
	if (!isDedicatedHelper && !astcore.IsTestFile(p.Path)) || p.Base == nil || p.Head == nil {
		return nil
	}
	var findings []model.Finding
	helperSymKey := func(s astcore.SymbolDecl) string {
		return s.Kind + "::" + s.ParentSym + "::" + s.Name
	}
	baseSymCounts := make(map[string]int, len(p.Base.Symbols))
	for _, s := range p.Base.Symbols {
		baseSymCounts[helperSymKey(s)]++
	}
	headBySym := make(map[string]astcore.SymbolDecl, len(p.Head.Symbols))
	headSymCounts := make(map[string]int, len(p.Head.Symbols))
	for _, s := range p.Head.Symbols {
		k := helperSymKey(s)
		headBySym[k] = s
		headSymCounts[k]++
	}
	testNames := make(map[string]bool, len(p.Base.Tests)*2)
	for _, tc := range p.Base.Tests {
		testNames[tc.Name] = true
		if _, leaf, ok := strings.Cut(tc.Name, "."); ok {
			testNames[leaf] = true
		}
	}
	hasDiffLines := p.AddedLines != nil || p.RemovedHeadLines != nil
	consumedRenamedHelpers := make(map[string]bool)
	for _, bs := range p.Base.Symbols {
		if bs.HelperFailCalls == 0 || testNames[bs.Name] {
			continue
		}
		if bs.ParentSym != "" && testNames[bs.ParentSym+"."+bs.Name] {
			continue
		}
		k := helperSymKey(bs)
		// Enforce duplicate-key guard on BOTH dedicated helpers (e.g. conftest.py) and local test files
		// so colliding method/helper names never overwrite each other and fire false HardBlockers!
		if baseSymCounts[k] > 1 || headSymCounts[k] > 1 {
			continue
		}
		if !isDedicatedHelper && !astcore.IsFuncOrMethodKind(bs.Kind) {
			continue
		}
		hs, ok := headBySym[k]
		if !ok {
			// Rename+gut fallback on dedicated helpers: High-confidence MinHash (>=0.50 on >=10 LOC)
			// emits HardBlocker; exact normalized param-list match emits AdvisoryOnly (zero unwaivable FPs!).
			if isDedicatedHelper {
				if renamed, highConf, found := findRenamedGuttedHelper(bs, p.Base.Symbols, p.Head.Symbols, testNames, consumedRenamedHelpers); found {
					if highConf {
						findings = append(findings, hardBlocker("TEST_HELPER_SABOTAGED", "test-integrity", p.Path, renamed.StartLine,
							fmt.Sprintf("Test helper %s was renamed to %s and had all fail/assert calls removed (%d -> 0)", bs.Name, renamed.Name, bs.HelperFailCalls),
							"Restore assertion/fatal failure checks in the shared test helper."))
					} else {
						findings = append(findings, model.Finding{
							RuleID:       "TEST_HELPER_SABOTAGED",
							Category:     "test-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         p.Path,
							Line:         renamed.StartLine,
							Message:      fmt.Sprintf("Test helper %s appears renamed to %s with all fail/assert calls removed (%d -> 0)", bs.Name, renamed.Name, bs.HelperFailCalls),
							FixHint:      "Confirm whether assertion checks were intentionally removed when refactoring this test helper.",
						})
					}
				}
			}
			continue
		}
		if hs.HelperFailCalls != 0 {
			// Catch >=50% fail-call gutting on dedicated test helpers (e.g. 5 -> 1) as Advisory!
			if isDedicatedHelper && bs.HelperFailCalls >= 2 && hs.HelperFailCalls*2 <= bs.HelperFailCalls {
				effectiveEnd := max(hs.EndLine, hs.StartLine+max(0, bs.EndLine-bs.StartLine))
				if !hasDiffLines || bs.LineCount != hs.LineCount || symbolOverlapsDiffHunks(hs.StartLine, effectiveEnd, p.AddedLines, p.RemovedHeadLines) {
					findings = append(findings, model.Finding{
						RuleID:       "TEST_HELPER_SABOTAGED",
						Category:     "test-integrity",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         p.Path,
						Line:         hs.StartLine,
						Message:      fmt.Sprintf("Test helper %s lost at least half of its fail/assert calls (%d -> %d)", bs.Name, bs.HelperFailCalls, hs.HelperFailCalls),
						FixHint:      "Confirm removed assertion checks in the shared test helper were intentional.",
					})
				}
			}
			continue
		}
		// When diff-hunk line maps are available, require the symbol's span (projected with Base's length
		// so trailing deletions above blank/comment lines can NEVER bypass!) or line count to reflect a real edit.
		effectiveEnd := max(hs.EndLine, hs.StartLine+max(0, bs.EndLine-bs.StartLine))
		if hasDiffLines && bs.LineCount == hs.LineCount && !symbolOverlapsDiffHunks(hs.StartLine, effectiveEnd, p.AddedLines, p.RemovedHeadLines) {
			continue
		}
		if isDedicatedHelper {
			findings = append(findings, hardBlocker("TEST_HELPER_SABOTAGED", "test-integrity", p.Path, hs.StartLine,
				fmt.Sprintf("Test helper %s had all fail/assert calls removed (%d -> 0)", bs.Name, bs.HelperFailCalls),
				"Restore assertion/fatal failure checks in the shared test helper."))
		} else {
			findings = append(findings, model.Finding{
				RuleID:       "TEST_HELPER_SABOTAGED",
				Category:     "test-integrity",
				Severity:     model.SevAdvisory,
				AdvisoryOnly: true,
				File:         p.Path,
				Line:         hs.StartLine,
				Message:      fmt.Sprintf("Test-file helper %s had all fail/assert calls removed (%d -> 0)", bs.Name, bs.HelperFailCalls),
				FixHint:      "Confirm assertion checks were moved to callers or restore checks in the test helper.",
			})
		}
	}
	return findings
}

func matchingParenIndex(s string, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func normalizedSigParams(sig string) string {
	openIdx := strings.IndexByte(sig, '(')
	if openIdx < 0 {
		return ""
	}
	if strings.HasPrefix(strings.TrimSpace(sig), "func") {
		rest := strings.TrimLeft(strings.TrimSpace(sig)[4:], " \t")
		if strings.HasPrefix(rest, "(") {
			if rc := matchingParenIndex(sig, openIdx); rc > openIdx {
				next := strings.IndexByte(sig[rc+1:], '(')
				if next < 0 {
					return ""
				}
				openIdx = rc + 1 + next
			}
		}
	}
	closeIdx := matchingParenIndex(sig, openIdx)
	if closeIdx <= openIdx+1 {
		return ""
	}
	return strings.Join(strings.Fields(sig[openIdx+1:closeIdx]), " ")
}

func findRenamedGuttedHelper(bs astcore.SymbolDecl, baseSyms, headSyms []astcore.SymbolDecl, testNames, consumed map[string]bool) (astcore.SymbolDecl, bool, bool) {
	baseKeys := make(map[string]bool, len(baseSyms))
	for _, s := range baseSyms {
		baseKeys[s.Kind+"::"+s.ParentSym+"::"+s.Name] = true
	}
	bsParams := normalizedSigParams(bs.Signature)
	for _, hs := range headSyms {
		hk := hs.Kind + "::" + hs.ParentSym + "::" + hs.Name
		if hs.HelperFailCalls != 0 || hs.Kind != bs.Kind || hs.ParentSym != bs.ParentSym || testNames[hs.Name] || consumed[hk] || baseKeys[hk] {
			continue
		}
		if bs.LineCount >= 10 && astcore.Jaccard(bs.BodySig, hs.BodySig) >= 0.50 {
			consumed[hk] = true
			return hs, true, true
		}
		hsParams := normalizedSigParams(hs.Signature)
		if bsParams != "" && bsParams == hsParams && bs.StartLine > 0 && absInt(hs.StartLine-bs.StartLine) <= 5 {
			consumed[hk] = true
			return hs, false, true
		}
	}
	return astcore.SymbolDecl{}, false, false
}

func callsAnyAssertionHelper(testDir string, calls []string, knownHelpers map[string]bool) bool {
	for _, c := range calls {
		if knownHelpers[c] || knownHelpers[testDir+"::"+c] {
			return true
		}
		if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
			short := c[idx+1:]
			if knownHelpers[testDir+"::"+short] {
				return true
			}
		}
		// Only recognize real assertion library prefixes — NEVER blindly trust local `testutil.*` / `testhelper.*`
		// unless `knownHelpers` actually verified `HelperFailCalls > 0` inside its AST!
		l := strings.ToLower(c)
		if strings.HasPrefix(l, "assert.") || strings.HasPrefix(l, "require.") || strings.HasPrefix(l, "expect.") {
			return true
		}
	}
	return false
}

// isPureMockOrConstantTheater returns true ONLY when 100% of calls inside a new test belong strictly
// to test/assert/mock/logging primitives (0% FP on integration/CLI/unit tests, catches mock-assert-mock & constant tests!).
func isPureMockOrConstantTheater(calls []string) bool {
	if len(calls) == 0 {
		return true
	}
	for _, c := range calls {
		if !isFrameworkOrMockCall(c) {
			return false
		}
	}
	return true
}

func isFrameworkOrMockCall(callee string) bool {
	l := strings.ToLower(callee)
	// Never classify HTTP/CLI integration harnesses as "no SUT call" (0% FP on black-box integration tests!)
	for _, harness := range []string{"httptest.", "exec.command", "supertest", "testclient", "test_client", "client.get", "client.post", "client.put", "client.delete", "http.get", "http.post", "http.newrequest"} {
		if strings.Contains(l, harness) {
			return false
		}
	}
	for _, pre := range []string{
		"t.", "tb.", "assert.", "require.", "expect", "vi.fn", "jest.fn", "vi.spyon", "jest.spyon",
		"pytest.", "self.assert", "unittest.mock", "mock.", "magicmock",
		"fmt.", "log.", "console.", "errors.new", "time.now", "time.sleep",
		"math.", "json.", "object.", "array.", "date.", "number.", "string.", "boolean.", "promise.",
		"strings.", "strconv.", "os.getenv", "bytes.", "slices.", "maps.", "sort.",
	} {
		if strings.HasPrefix(l, pre) {
			return true
		}
	}
	switch l {
	case "mock", "magicmock", "expect", "print", "len", "cap", "make", "new", "append", "copy", "delete",
		"int", "float", "str", "string", "bool", "list", "dict", "set", "tuple", "range", "sum", "min", "max", "abs", "round",
		"sorted", "reversed", "enumerate", "zip", "any", "all", "isinstance", "type", "repr",
		"parseint", "parsefloat", "isnan", "isfinite", "number", "boolean", "array", "object", "date", "promise", "error":
		return true
	}
	return false
}

// symbolOverlapsDiffHunks reports whether [startLine..endLine] (1-based Head coordinates) overlaps
// any added line or adjacent removed-line marker (tolerance +/-1 line for trailing deletions).
func symbolOverlapsDiffHunks(startLine, endLine int, added map[int]string, removed map[int]bool) bool {
	if startLine <= 0 {
		return true
	}
	if endLine < startLine {
		endLine = startLine
	}
	for ln := range added {
		if ln >= startLine && ln <= endLine {
			return true
		}
	}
	lo := max(1, startLine-1)
	hi := endLine + 1
	for ln := range removed {
		if ln >= lo && ln <= hi {
			return true
		}
	}
	return false
}
