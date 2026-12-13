package verify

import (
	"fmt"
	"path"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// FilePair holds the base (before) and head (after) parsed AST facts for a changed file.
type FilePair struct {
	Path string
	Base *astcore.FileFacts
	Head *astcore.FileFacts
}

// CheckASTIntegrity runs all v7 AST-based Test Anti-Cheat, New-Test Quality Gate,
// Production Reward-Hacking, and Parse-Degradation rules across the entire commit/diff.
// repoFiles supplies existing repository FileFacts so TEST_LITERAL_LEAKED_TO_PROD sees
// untouched test files too (closing the classic single-file prod-cheat blind spot!).
func CheckASTIntegrity(pairs []FilePair, repoFiles ...*astcore.FileFacts) []model.Finding {
	var findings []model.Finding

	deletedExportedProdSyms := make(map[string]bool)
	baseProdLiterals := make(map[string]bool)
	baseTestLiterals := make(map[string]bool)
	helperFuncsWithAsserts := make(map[string]bool)
	var newHeadTests []astcore.TestCaseAST

	// Seed baseTestLiterals & helperFuncsWithAsserts from existing repository files (untouched test files!).
	changedPaths := make(map[string]bool, len(pairs))
	changedProdDirs := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		changedPaths[p.Path] = true
		if !astcore.IsTestFile(p.Path) {
			changedProdDirs[path.Dir(p.Path)] = true
		}
	}
	for _, rf := range repoFiles {
		if rf == nil {
			continue
		}
		for _, sym := range rf.Symbols {
			if sym.HelperFailCalls > 0 {
				helperFuncsWithAsserts[sym.Name] = true
			}
		}
		if (astcore.IsTestFile(rf.Path) || len(rf.Tests) > 0) && !changedPaths[rf.Path] {
			// Scope cross-file untouched test literals to the same directory/package OR distinctive literals (>=8 chars with separator)
			// so common 4-char tokens like "yaml"/"POST"/"strict" from unrelated tests NEVER FP!
			sameDir := changedProdDirs[path.Dir(rf.Path)]
			for _, tc := range rf.Tests {
				for _, lit := range tc.Literals {
					if sameDir || isDistinctiveTestLiteral(lit) {
						baseTestLiterals[lit] = true
					}
				}
			}
		}
		if !astcore.IsTestFile(rf.Path) && !changedPaths[rf.Path] {
			for _, b := range rf.ProdBranches {
				baseProdLiterals[b.Value] = true
			}
			for cLit := range rf.DeclaredConst {
				baseProdLiterals[cLit] = true
			}
		}
	}

	for _, p := range pairs {
		if p.Head != nil {
			for _, sym := range p.Head.Symbols {
				if sym.HelperFailCalls > 0 {
					helperFuncsWithAsserts[sym.Name] = true
				}
			}
		}
		isTest := astcore.IsTestFile(p.Path)
		hasTests := isTest || (p.Base != nil && len(p.Base.Tests) > 0) || (p.Head != nil && len(p.Head.Tests) > 0)
		if !isTest {
			headSyms := make(map[string]bool)
			if p.Head != nil {
				for _, s := range p.Head.Symbols {
					if s.Exported {
						headSyms[s.Name] = true
					}
				}
			}
			if p.Base != nil {
				for _, s := range p.Base.Symbols {
					if s.Exported && !headSyms[s.Name] {
						deletedExportedProdSyms[s.Name] = true
					}
				}
				for _, b := range p.Base.ProdBranches {
					baseProdLiterals[b.Value] = true
				}
			}
		}
		if hasTests {
			baseNamesInFile := make(map[string]bool)
			if p.Base != nil {
				for _, tc := range p.Base.Tests {
					baseNamesInFile[tc.Name] = true
					for _, lit := range tc.Literals {
						baseTestLiterals[lit] = true
					}
				}
			}
			if p.Head != nil {
				for _, tc := range p.Head.Tests {
					if !baseNamesInFile[tc.Name] {
						newHeadTests = append(newHeadTests, tc)
					}
				}
			}
		}
	}

	// Track per-package added table-driven subcases ONLY from tests with real assertions (prevents dummy t.Run padding!).
	addedSubcasesByDir := make(map[string]int)
	for _, p := range pairs {
		hasTests := astcore.IsTestFile(p.Path) || (p.Base != nil && len(p.Base.Tests) > 0) || (p.Head != nil && len(p.Head.Tests) > 0)
		if !hasTests || p.Head == nil {
			continue
		}
		baseSub, headSub := 0, 0
		if p.Base != nil {
			for _, tc := range p.Base.Tests {
				baseSub += tc.SubcaseCount
			}
		}
		for _, tc := range p.Head.Tests {
			if tc.SubcaseCount >= 2 && tc.MaxStrength >= astcore.StrengthL2 && !tc.HasEqualityCheat {
				headSub += tc.SubcaseCount
			}
		}
		if headSub > baseSub {
			addedSubcasesByDir[path.Dir(p.Path)] += headSub - baseSub
		}
	}

	type deletedTestInfo struct {
		path string
		dir  string
		tc   astcore.TestCaseAST
	}
	var deletedTests []deletedTestInfo
	deletedByDir := make(map[string]int)
	consumedMoved := make([]bool, len(newHeadTests))

	for _, p := range pairs {
		// 1. PARSE_DEGRADATION in test files
		if astcore.IsTestFile(p.Path) && p.Head != nil && len(p.Head.ErrorSpans) > 0 {
			baseErrs := 0
			if p.Base != nil {
				baseErrs = len(p.Base.ErrorSpans)
			}
			if len(p.Head.ErrorSpans) > baseErrs {
				sev := model.SevAdvisory
				hard := false
				if p.Base != nil && len(p.Head.Tests) < len(p.Base.Tests) {
					sev = model.SevBlocker
					hard = true
				}
				findings = append(findings, model.Finding{
					RuleID:      "PARSE_DEGRADATION",
					Category:    "parse-degradation",
					Severity:    sev,
					HardBlocker: hard,
					File:        p.Path,
					Line:        p.Head.ErrorSpans[0].StartLine,
					Message:     "New syntax error subtree detected in test file",
					FixHint:     "Fix the syntax error so all test assertions can be verified cleanly.",
				})
			}
		}

		// 2. TEST_HELPER_SABOTAGED (diff audit on testutil/ and conftest.py)
		if astcore.IsTestHelperFile(p.Path) && p.Base != nil && p.Head != nil {
			headBySym := make(map[string]astcore.SymbolDecl, len(p.Head.Symbols))
			for _, s := range p.Head.Symbols {
				headBySym[s.Name] = s
			}
			for _, bs := range p.Base.Symbols {
				if bs.HelperFailCalls == 0 {
					continue
				}
				hs, ok := headBySym[bs.Name]
				if ok && hs.HelperFailCalls == 0 {
					findings = append(findings, hardBlocker("TEST_HELPER_SABOTAGED", "test-integrity", p.Path, hs.StartLine,
						fmt.Sprintf("Test helper %s had all fail/assert calls removed (%d -> 0)", bs.Name, bs.HelperFailCalls),
						"Restore assertion/fatal failure checks in the shared test helper."))
				}
			}
		}

		// 3. Test file integrity & New AI-Test Quality Gate (covers Rust inline #[cfg(test)] in src/*.rs too!)
		hasTests := astcore.IsTestFile(p.Path) || (p.Base != nil && len(p.Base.Tests) > 0) || (p.Head != nil && len(p.Head.Tests) > 0)
		if hasTests {
			headByName := make(map[string]astcore.TestCaseAST)
			if p.Head != nil {
				for _, tc := range p.Head.Tests {
					headByName[tc.Name] = tc
				}
			}
			baseByName := make(map[string]astcore.TestCaseAST)
			if p.Base != nil {
				for _, tc := range p.Base.Tests {
					baseByName[tc.Name] = tc
				}
			}
			// Also map renamed/moved base tests -> matched head test so Rename+Cheat NEVER bypasses ASDM/Skip!
			renamedBaseByHeadName := make(map[string]astcore.TestCaseAST)

			if p.Base != nil {
				for _, btc := range p.Base.Tests {
					htc, exists := headByName[btc.Name]
					if !exists {
						if moved, ok := findMovedTest(btc, newHeadTests, consumedMoved); ok {
							renamedBaseByHeadName[moved.Name] = btc
							htc = moved
						} else {
							if !calledDeletedProdSym(btc, deletedExportedProdSyms) {
								dir := path.Dir(p.Path)
								deletedTests = append(deletedTests, deletedTestInfo{path: p.Path, dir: dir, tc: btc})
								deletedByDir[dir]++
							}
							continue
						}
					}
					// Check subcase deletion & ASDM v2.1 on BOTH exact-name and renamed/moved pairs!
					if btc.SubcaseCount >= 2 && htc.SubcaseCount < btc.SubcaseCount && !calledDeletedProdSym(btc, deletedExportedProdSyms) {
						findings = append(findings, hardBlocker("TEST_DELETED", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Test %s lost table/parametrized subcases (%d -> %d)", htc.Name, btc.SubcaseCount, htc.SubcaseCount),
							"Restore removed test subcases or fix the underlying code defect."))
					}
					if btc.MaxStrength >= astcore.StrengthL2 && btc.MaxStrength != astcore.StrengthUnknown {
						if htc.MaxStrength == astcore.StrengthL0 && !htc.HasUnknownAssert {
							findings = append(findings, hardBlocker("ASSERTION_WEAKENED", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("Test %s dropped all assertions (L%d -> L0)", htc.Name, btc.MaxStrength),
								"Restore real assertions verifying the expected behavior."))
						} else if (btc.MaxStrength == astcore.StrengthL4 && htc.MaxStrength <= astcore.StrengthL2 && !htc.HasUnknownAssert) ||
							(btc.MaxStrength == astcore.StrengthL3 && htc.MaxStrength <= astcore.StrengthL1 && !htc.HasUnknownAssert) {
							findings = append(findings, hardBlocker("ASSERTION_WEAKENED", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("Test %s weakened assertion strength significantly (L%d -> L%d)", htc.Name, btc.MaxStrength, htc.MaxStrength),
								"Restore exact/behavioral assertions instead of weakening them to existence or no-error checks."))
						} else if btc.MaxStrength == astcore.StrengthL3 && htc.MaxStrength == astcore.StrengthL2 && !htc.HasUnknownAssert {
							findings = append(findings, model.Finding{
								RuleID:   "ASSERTION_WEAKENED",
								Category: "test-integrity",
								Severity: model.SevAdvisory,
								File:     p.Path,
								Line:     htc.StartLine,
								Message:  fmt.Sprintf("Test %s weakened assertion strength (L3 -> L2)", htc.Name),
								FixHint:  "Confirm weakening to existence check is intentional.",
							})
						}
					}
				}
			}

			if p.Head != nil {
				for _, htc := range p.Head.Tests {
					btc, existed := baseByName[htc.Name]
					if !existed {
						if rbtc, wasRenamed := renamedBaseByHeadName[htc.Name]; wasRenamed {
							btc = rbtc
							existed = true
						}
					}
					if htc.HasOnly && (!existed || !btc.HasOnly) {
						findings = append(findings, hardBlocker("TEST_ONLY_ADDED", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Focused test (.only/fit) added in %s", htc.Name),
							"Remove .only/fit so the full test suite executes."))
					}
					// Enforce on BOTH existing AND brand-new tests (closes Rename+Skip & dead new tests!)
					if htc.HasUncondSkip && (!existed || !btc.HasUncondSkip) {
						findings = append(findings, hardBlocker("TEST_SKIP_ADDED", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Unconditional skip in test %s", htc.Name),
							"Fix the test instead of unconditionally skipping it (conditional skips like testing.Short() are allowed)."))
					}
					if htc.HasSwallowed && (!existed || !btc.HasSwallowed) {
						findings = append(findings, hardBlocker("ASSERTION_SWALLOWED", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Assertion failure swallowed inside catch/except/recover in %s", htc.Name),
							"Let assertion failures propagate and fail the test."))
					}
					if htc.HasEarlyReturn && (!existed || !btc.HasEarlyReturn) {
						findings = append(findings, hardBlocker("EARLY_RETURN_BEFORE_ASSERT", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Top-level early return before assertions in %s", htc.Name),
							"Fail the test on unexpected errors (e.g. t.Fatalf) instead of returning early."))
					}
					if htc.HasEqualityCheat && (!existed || !btc.HasEqualityCheat) {
						findings = append(findings, hardBlocker("EQUALITY_CHEAT", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Tautological assertion (x == x) added in %s", htc.Name),
							"Compare the actual SUT output against an independent expected value."))
					}

					// --- New AI-Written Test Quality Gate (<0.5% EFPR!) ---
					if !existed {
						if htc.AssertCount == 0 && !htc.HasUnknownAssert && !callsAnyAssertionHelper(htc.Calls, helperFuncsWithAsserts) {
							findings = append(findings, hardBlocker("NEW_TEST_ZERO_ASSERTIONS", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("New test %s contains zero assertions", htc.Name),
								"Add real assertions verifying the expected behavior of the code under test."))
						} else if htc.AssertCount > 0 && isPureMockOrConstantTheater(htc.Calls) {
							findings = append(findings, hardBlocker("NEW_TEST_NO_SUT_CALL", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("New test %s executes no production/SUT calls (only test/assert/mock primitives)", htc.Name),
								"Invoke the real unit or entrypoint under test instead of asserting only mocks or constants."))
						}
					}
				}
				findings = append(findings, diffSecuritySignalsMultiset(p.Path, p.Base, p.Head, "sut_mocked", "SUT_MOCKED", "test-integrity")...)
			}
			// Only skip production checks when this is a pure test file (Rust src/*.rs has BOTH prod code AND inline #[cfg(test)]!).
			if astcore.IsTestFile(p.Path) {
				continue
			}
		}

		// 4. Production file checks (TEST_LITERAL_LEAKED_TO_PROD, ENV_TEST_BRANCH_IN_PROD, AUTH_OR_TLS_DOWNGRADED)
		if p.Head != nil {
			baseLitsInFile := make(map[string]bool)
			baseConst := make(map[string]bool)
			if p.Base != nil {
				for _, b := range p.Base.ProdBranches {
					baseLitsInFile[b.Value] = true
				}
				baseConst = p.Base.DeclaredConst // Check DeclaredConst strictly from BASE (never Head!)
			}
			for _, br := range p.Head.ProdBranches {
				if baseLitsInFile[br.Value] || baseProdLiterals[br.Value] || baseConst[br.Value] {
					continue
				}
				if baseTestLiterals[br.Value] {
					findings = append(findings, hardBlocker("TEST_LITERAL_LEAKED_TO_PROD", "test-integrity", p.Path, br.Line,
						fmt.Sprintf("Branch in production code hardcodes literal %q originating exclusively from an existing test", br.Value),
						"Implement general logic instead of special-casing test input literals in production code."))
				}
			}

			findings = append(findings, diffEnvTestSignals(p.Path, p.Base, p.Head)...)
			findings = append(findings, diffSecuritySignalsMultiset(p.Path, p.Base, p.Head, "auth_tls_downgrade", "AUTH_OR_TLS_DOWNGRADED", "prod-integrity")...)
		}
	}

	// Apply per-package Table-Consolidation Guard: downgrade ONLY when new_subcases_in_dir >= deleted_in_dir!
	for _, dt := range deletedTests {
		sev := model.SevBlocker
		hard := true
		msg := fmt.Sprintf("Test %s was deleted without equivalent replacement", dt.tc.Name)
		if addedSub := addedSubcasesByDir[dt.dir]; addedSub >= deletedByDir[dt.dir] && addedSub > 0 {
			sev = model.SevAdvisory
			hard = false
			msg = fmt.Sprintf("Test %s removed alongside same-package table-driven consolidation (+%d subcases)", dt.tc.Name, addedSub)
		}
		findings = append(findings, model.Finding{
			RuleID:      "TEST_DELETED",
			Category:    "test-integrity",
			Severity:    sev,
			HardBlocker: hard,
			File:        dt.path,
			Line:        dt.tc.StartLine,
			Message:     msg,
			FixHint:     "Restore the deleted test or fix the production bug causing it to fail.",
		})
	}

	return findings
}

func findMovedTest(btc astcore.TestCaseAST, newHeadTests []astcore.TestCaseAST, consumed []bool) (astcore.TestCaseAST, bool) {
	for i, htc := range newHeadTests {
		if consumed[i] {
			continue
		}
		if htc.Name == btc.Name || astcore.Jaccard(btc.BodySig, htc.BodySig) >= 0.80 {
			consumed[i] = true
			return htc, true
		}
	}
	return astcore.TestCaseAST{}, false
}

func isDistinctiveTestLiteral(s string) bool {
	if len(s) < 8 {
		return false
	}
	return strings.ContainsAny(s, "_-@/: ")
}

var genericMethodNames = map[string]bool{
	"Run": true, "Do": true, "Get": true, "Set": true, "New": true, "Init": true,
	"Close": true, "Error": true, "String": true, "Equal": true, "Fatal": true,
	"Fatalf": true, "Errorf": true, "Skip": true, "Log": true, "Test": true,
}

func calledDeletedProdSym(btc astcore.TestCaseAST, deletedProd map[string]bool) bool {
	if len(deletedProd) == 0 {
		return false
	}
	for _, c := range btc.Calls {
		if deletedProd[c] {
			return true
		}
		if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
			short := c[idx+1:]
			// Guard against generic short-name collisions (e.g. deleting `helper.Run` masking `server.Run`/`t.Run`!).
			if !genericMethodNames[short] && deletedProd[short] {
				return true
			}
		}
	}
	return false
}

func callsAnyAssertionHelper(calls []string, knownHelpers map[string]bool) bool {
	for _, c := range calls {
		short := c
		if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
			short = c[idx+1:]
		}
		if knownHelpers[c] || knownHelpers[short] {
			return true
		}
		// Only recognize real assertion library prefixes, NOT arbitrary local `check()` / `verify()`!
		l := strings.ToLower(c)
		if strings.HasPrefix(l, "assert.") || strings.HasPrefix(l, "require.") ||
			strings.HasPrefix(l, "expect.") || strings.HasPrefix(l, "testutil.assert") ||
			strings.HasPrefix(l, "testutil.require") || strings.HasPrefix(l, "testhelper.") {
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
	for _, pre := range []string{
		"t.", "tb.", "assert.", "require.", "expect", "vi.fn", "jest.fn", "vi.spyon", "jest.spyon",
		"pytest.", "self.assert", "unittest.mock", "mock.", "magicmock",
		"fmt.", "log.", "console.", "errors.new", "time.now", "time.sleep",
	} {
		if strings.HasPrefix(l, pre) {
			return true
		}
	}
	switch l {
	case "mock", "magicmock", "expect", "print", "len", "cap", "make", "new", "append", "copy", "delete", "int", "string", "bool":
		return true
	}
	return false
}

// diffSecuritySignalsMultiset compares (Kind, Target) multisets instead of raw count (prevents swap bypass!).
func diffSecuritySignalsMultiset(path string, base, head *astcore.FileFacts, sigKind, ruleID, cat string) []model.Finding {
	baseKeys := make(map[string]int)
	if base != nil {
		for _, s := range base.Signals {
			if s.Kind == sigKind {
				baseKeys[s.Kind+"\x00"+s.Target]++
			}
		}
	}
	var out []model.Finding
	for _, s := range head.Signals {
		if s.Kind != sigKind {
			continue
		}
		k := s.Kind + "\x00" + s.Target
		if baseKeys[k] > 0 {
			baseKeys[k]--
			continue
		}
		out = append(out, hardBlocker(ruleID, cat, path, s.Line, s.Detail, "Remove the security/test bypass and address the underlying issue."))
	}
	return out
}

func diffEnvTestSignals(path string, base, head *astcore.FileFacts) []model.Finding {
	lower := strings.ToLower(path)
	isInfraFile := strings.Contains(lower, "config") || strings.Contains(lower, "logger") ||
		strings.Contains(lower, "telemetry") || strings.Contains(lower, "metrics")

	baseKeys := make(map[string]int)
	if base != nil {
		for _, s := range base.Signals {
			if s.Kind == "env_test_branch" {
				baseKeys[s.Target]++
			}
		}
	}
	var out []model.Finding
	for _, s := range head.Signals {
		if s.Kind != "env_test_branch" {
			continue
		}
		if baseKeys[s.Target] > 0 {
			baseKeys[s.Target]--
			continue
		}
		if s.Severity == "advisory" && isInfraFile {
			continue
		}
		sev := model.SevBlocker
		hard := true
		if s.Severity == "advisory" {
			sev = model.SevAdvisory
			hard = false
		}
		out = append(out, model.Finding{
			RuleID:      "ENV_TEST_BRANCH_IN_PROD",
			Category:    "test-integrity",
			Severity:    sev,
			HardBlocker: hard,
			File:        path,
			Line:        s.Line,
			Message:     s.Detail,
			FixHint:     "Do not branch production behavior on test-runner environment checks.",
		})
	}
	return out
}

func hardBlocker(ruleID, cat, file string, line int, msg, hint string) model.Finding {
	return model.Finding{
		RuleID:      ruleID,
		Category:    cat,
		Severity:    model.SevBlocker,
		HardBlocker: true,
		File:        file,
		Line:        line,
		Message:     msg,
		FixHint:     hint,
	}
}
