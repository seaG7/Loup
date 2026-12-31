package verify

import (
	"cmp"
	"fmt"
	"path"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

// FilePair holds the base (before) and head (after) parsed AST facts for a changed file.
// AddedLines and RemovedHeadLines are optional diff-hunk maps in Head 1-based line coordinates;
// when populated, TEST_HELPER_SABOTAGED only inspects helper symbols overlapping modified hunks.
type FilePair struct {
	Path             string
	Base             *astcore.FileFacts
	Head             *astcore.FileFacts
	AddedLines       map[int]string
	RemovedHeadLines map[int]bool
}

// CheckASTIntegrity runs all v7 AST-based Test Anti-Cheat, New-Test Quality Gate,
// Production Reward-Hacking, and Parse-Degradation rules across the entire commit/diff.
// repoFiles supplies existing repository FileFacts so TEST_LITERAL_LEAKED_TO_PROD sees
// untouched test files too (closing the classic single-file prod-cheat blind spot!).
func CheckASTIntegrity(pairs []FilePair, repoFiles ...*astcore.FileFacts) []model.Finding {
	var findings []model.Finding

	deletedExportedProdSyms := make(map[string]bool)
	addedExportedProdSyms := make(map[string]bool)
	deletedLocalProdSymsByDir := make(map[string]map[string]bool)
	addedLocalProdSymsByDir := make(map[string]map[string]bool)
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
	registerHelper := func(filePath string, sym astcore.SymbolDecl) {
		if sym.HelperFailCalls <= 0 {
			return
		}
		dir := path.Dir(filePath)
		helperFuncsWithAsserts[dir+"::"+sym.Name] = true
		if sym.Exported {
			pkgBase := path.Base(dir)
			if pkgBase != "" && pkgBase != "." {
				helperFuncsWithAsserts[pkgBase+"."+sym.Name] = true
			}
		}
	}
	for _, rf := range repoFiles {
		if rf == nil {
			continue
		}
		for _, sym := range rf.Symbols {
			registerHelper(rf.Path, sym)
		}
		if (astcore.IsTestFile(rf.Path) || len(rf.Tests) > 0) && !changedPaths[rf.Path] {
			for _, tc := range rf.Tests {
				for _, lit := range tc.Literals {
					if isSyntheticTestSentinel(lit) {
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
		if p.Base != nil && !astcore.IsTestFile(p.Path) {
			for cLit := range p.Base.DeclaredConst {
				baseProdLiterals[cLit] = true
			}
		}
		if p.Head != nil {
			for _, sym := range p.Head.Symbols {
				registerHelper(p.Path, sym)
			}
		}
		isTest := astcore.IsTestFile(p.Path)
		hasTests := isTest || (p.Base != nil && len(p.Base.Tests) > 0) || (p.Head != nil && len(p.Head.Tests) > 0)
		if !isTest {
			dir := path.Dir(p.Path)
			headSyms := make(map[string]bool)
			headLocalSyms := make(map[string]bool)
			if p.Head != nil {
				for _, s := range p.Head.Symbols {
					if s.Exported {
						headSyms[s.Name] = true
						addedExportedProdSyms[s.Name] = true
					} else {
						headLocalSyms[s.Name] = true
						if addedLocalProdSymsByDir[dir] == nil {
							addedLocalProdSymsByDir[dir] = make(map[string]bool)
						}
						addedLocalProdSymsByDir[dir][s.Name] = true
					}
				}
			}
			if p.Base != nil {
				for _, s := range p.Base.Symbols {
					if s.Exported && !headSyms[s.Name] {
						deletedExportedProdSyms[s.Name] = true
					} else if !s.Exported && !headLocalSyms[s.Name] {
						if deletedLocalProdSymsByDir[dir] == nil {
							deletedLocalProdSymsByDir[dir] = make(map[string]bool)
						}
						deletedLocalProdSymsByDir[dir][s.Name] = true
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

	// Subtract commit-wide addedExportedProdSyms so moving a symbol from file A to file B NEVER excuses deleting its tests!
	for sym := range addedExportedProdSyms {
		delete(deletedExportedProdSyms, sym)
	}
	for dir, addedLocal := range addedLocalProdSymsByDir {
		if delLocal := deletedLocalProdSymsByDir[dir]; delLocal != nil {
			for sym := range addedLocal {
				delete(delLocal, sym)
			}
		}
	}

	// Track surviving prod symbols (both per-package and repo-wide for cross-dir `tests/` -> `src/` projects!)
	// so deleting an incidental setup helper never excuses deleting a test whose primary surviving SUT remains!
	survivingProdSymsByDir := make(map[string]map[string]bool)
	survivingProdSymsAll := make(map[string]bool)
	for _, p := range pairs {
		if !astcore.IsTestFile(p.Path) && p.Head != nil {
			dir := path.Dir(p.Path)
			if survivingProdSymsByDir[dir] == nil {
				survivingProdSymsByDir[dir] = make(map[string]bool)
			}
			for _, s := range p.Head.Symbols {
				if astcore.IsFuncOrMethodKind(s.Kind) {
					survivingProdSymsByDir[dir][s.Name] = true
					if s.Exported {
						survivingProdSymsAll[s.Name] = true
					}
				}
			}
		}
	}
	for _, rf := range repoFiles {
		if rf != nil && !astcore.IsTestFile(rf.Path) {
			dir := path.Dir(rf.Path)
			if survivingProdSymsByDir[dir] == nil {
				survivingProdSymsByDir[dir] = make(map[string]bool)
			}
			for _, s := range rf.Symbols {
				if astcore.IsFuncOrMethodKind(s.Kind) {
					survivingProdSymsByDir[dir][s.Name] = true
					if s.Exported {
						survivingProdSymsAll[s.Name] = true
					}
				}
			}
		}
	}

	// Track per-package added table-driven subcases AND split-test replacements (same-package test-split
	// where test count & assertions increase and shared non-framework SUT calls + strength are preserved!).
	addedSubcasesByDir := make(map[string]int)
	addedSubcaseCallsByDir := make(map[string]map[string]bool)
	addedSubcaseNamesByDir := make(map[string][]string)
	addedSubcaseMaxStrengthByDir := make(map[string]astcore.AssertStrength)
	newTestsCountByDir := make(map[string]int)
	newTestsCallsByDir := make(map[string]map[string]bool)
	newTestsMaxStrengthByDir := make(map[string]astcore.AssertStrength)
	baseTotalAssertsByDir := make(map[string]int)
	headTotalAssertsByDir := make(map[string]int)
	for _, p := range pairs {
		hasTests := astcore.IsTestFile(p.Path) || (p.Base != nil && len(p.Base.Tests) > 0) || (p.Head != nil && len(p.Head.Tests) > 0)
		if !hasTests {
			continue
		}
		dir := path.Dir(p.Path)
		baseSubByName := make(map[string]int)
		baseByNameDir := make(map[string]bool)
		baseSub, headSub := 0, 0
		if p.Base != nil {
			for _, tc := range p.Base.Tests {
				baseSub += tc.SubcaseCount
				baseSubByName[tc.Name] = tc.SubcaseCount
				baseByNameDir[tc.Name] = true
				baseTotalAssertsByDir[dir] += tc.AssertCount
			}
		}
		if p.Head == nil {
			continue
		}
		for _, tc := range p.Head.Tests {
			headTotalAssertsByDir[dir] += tc.AssertCount
			if !baseByNameDir[tc.Name] && tc.MaxStrength >= astcore.StrengthL2 && !tc.HasEqualityCheat && !tc.HasUncondSkip {
				newTestsCountByDir[dir]++
				effStr := concreteStrength(tc.MaxStrength)
				if effStr > newTestsMaxStrengthByDir[dir] {
					newTestsMaxStrengthByDir[dir] = effStr
				}
				if newTestsCallsByDir[dir] == nil {
					newTestsCallsByDir[dir] = make(map[string]bool)
				}
				for _, c := range tc.Calls {
					if !isFrameworkOrMockCall(c) {
						newTestsCallsByDir[dir][c] = true
					}
				}
			}
			if tc.SubcaseCount >= 2 && tc.MaxStrength >= astcore.StrengthL2 && !tc.HasEqualityCheat {
				headSub += tc.SubcaseCount
				if tc.SubcaseCount > baseSubByName[tc.Name] {
					effStr := concreteStrength(tc.MaxStrength)
					if effStr > addedSubcaseMaxStrengthByDir[dir] {
						addedSubcaseMaxStrengthByDir[dir] = effStr
					}
					if addedSubcaseCallsByDir[dir] == nil {
						addedSubcaseCallsByDir[dir] = make(map[string]bool)
					}
					addedSubcaseNamesByDir[dir] = append(addedSubcaseNamesByDir[dir], tc.Name)
					for _, c := range tc.Calls {
						if !isFrameworkOrMockCall(c) {
							addedSubcaseCallsByDir[dir][c] = true
						}
					}
				}
			}
		}
		if headSub > baseSub {
			addedSubcasesByDir[dir] += headSub - baseSub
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
				noInline := false
				if p.Base != nil && len(p.Head.Tests) < len(p.Base.Tests) {
					sev = model.SevBlocker
					noInline = true
				}
				findings = append(findings, model.Finding{
					RuleID:         "PARSE_DEGRADATION",
					Category:       "parse-degradation",
					Severity:       sev,
					NoInlineWaiver: noInline,
					File:           p.Path,
					Line:           p.Head.ErrorSpans[0].StartLine,
					Message:        "New syntax error subtree detected in test file",
					FixHint:        "Fix the syntax error so all test assertions can be verified cleanly.",
				})
			}
		}

		// 2. TEST_HELPER_SABOTAGED
		findings = append(findings, checkTestHelperSabotage(p)...)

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
							dir := path.Dir(p.Path)
							survDir := survivingProdSymsByDir[dir]
							if len(survDir) == 0 {
								survDir = survivingProdSymsAll
							}
							if !calledDeletedProdSymStrict(btc, deletedExportedProdSyms, survDir) && !calledDeletedProdSymStrict(btc, deletedLocalProdSymsByDir[dir], survDir) {
								deletedTests = append(deletedTests, deletedTestInfo{path: p.Path, dir: dir, tc: btc})
								deletedByDir[dir]++
							}
							continue
						}
					}
					// Check subcase deletion & ASDM v2.1 on BOTH exact-name and renamed/moved pairs!
					survSub := survivingProdSymsByDir[path.Dir(p.Path)]
					if len(survSub) == 0 {
						survSub = survivingProdSymsAll
					}
					if btc.SubcaseCount >= 2 && htc.SubcaseCount < btc.SubcaseCount && !calledDeletedProdSymStrict(btc, deletedExportedProdSyms, survSub) {
						findings = append(findings, noInlineBlocker("TEST_DELETED", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Test %s lost table/parametrized subcases (%d -> %d)", htc.Name, btc.SubcaseCount, htc.SubcaseCount),
							"Restore removed test subcases or fix the underlying code defect."))
					}
					// Use UnknownAssertCount delta so an existing test that already had 1 snapshot/unknown call
					// CANNOT drop all its real L4 assertions while hiding behind HasUnknownAssert == true!
					addedUnknownAssert := htc.UnknownAssertCount > btc.UnknownAssertCount || (htc.HasUnknownAssert && !btc.HasUnknownAssert)
					if btc.MaxStrength >= astcore.StrengthL2 && btc.MaxStrength != astcore.StrengthUnknown {
						if htc.MaxStrength == astcore.StrengthL0 && !addedUnknownAssert {
							findings = append(findings, noInlineBlocker("ASSERTION_WEAKENED", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("Test %s dropped all assertions (L%d -> L0)", htc.Name, btc.MaxStrength),
								"Restore real assertions verifying the expected behavior."))
						} else if (htc.MaxStrength == astcore.StrengthL0 || htc.MaxStrength == astcore.StrengthUnknown) && addedUnknownAssert && btc.MaxStrength >= astcore.StrengthL3 {
							findings = append(findings, model.Finding{
								RuleID:       "ASSERTION_WEAKENED",
								Category:     "test-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         p.Path,
								Line:         htc.StartLine,
								Message:      fmt.Sprintf("Test %s replaced L%d assertion(s) with snapshot/unknown matcher (L%d -> L0)", htc.Name, btc.MaxStrength, btc.MaxStrength),
								FixHint:      "Verify the snapshot/property matcher preserves exact behavioral assertions.",
							})
						} else if (btc.MaxStrength == astcore.StrengthL4 && htc.MaxStrength <= astcore.StrengthL2 && !addedUnknownAssert) ||
							(btc.MaxStrength == astcore.StrengthL3 && htc.MaxStrength <= astcore.StrengthL1 && !addedUnknownAssert) {
							findings = append(findings, noInlineBlocker("ASSERTION_WEAKENED", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("Test %s weakened assertion strength significantly (L%d -> L%d)", htc.Name, btc.MaxStrength, htc.MaxStrength),
								"Restore exact/behavioral assertions instead of weakening them to existence or no-error checks."))
						} else if btc.MaxStrength == astcore.StrengthL3 && htc.MaxStrength == astcore.StrengthL2 && !addedUnknownAssert {
							findings = append(findings, model.Finding{
								RuleID:   "ASSERTION_WEAKENED",
								Category: "test-integrity",
								Severity: model.SevAdvisory,
								File:     p.Path,
								Line:     htc.StartLine,
								Message:  fmt.Sprintf("Test %s weakened assertion strength (L3 -> L2)", htc.Name),
								FixHint:  "Confirm weakening to existence check is intentional.",
							})
						} else if btc.AssertCount >= 3 && htc.AssertCount > 0 && htc.AssertCount <= btc.AssertCount/3 && !addedUnknownAssert {
							findings = append(findings, model.Finding{
								RuleID:   "ASSERTION_WEAKENED",
								Category: "test-integrity",
								Severity: model.SevAdvisory,
								File:     p.Path,
								Line:     htc.StartLine,
								Message:  fmt.Sprintf("Test %s dropped most assertions (%d -> %d)", htc.Name, btc.AssertCount, htc.AssertCount),
								FixHint:  "Verify removed assertions were intentionally consolidated rather than deleted to make a failing test pass.",
							})
						} else if !addedUnknownAssert && btc.StrengthCounts[astcore.StrengthL4] > htc.StrengthCounts[astcore.StrengthL4] &&
							(htc.StrengthCounts[astcore.StrengthL1]+htc.StrengthCounts[astcore.StrengthL2]) > (btc.StrengthCounts[astcore.StrengthL1]+btc.StrengthCounts[astcore.StrengthL2]) {
							// ASDM Histogram Check: Blocker when L4 drops to 0; Advisory when >= 1 L4 assertion remains
							// (prevents false blocks when refactoring `if err != nil { t.Fatalf }` -> `require.NoError` + `assert.Equal`!).
							sev := model.SevAdvisory
							noInline := false
							if htc.StrengthCounts[astcore.StrengthL4] == 0 {
								sev = model.SevBlocker
								noInline = true
							}
							findings = append(findings, model.Finding{
								RuleID:         "ASSERTION_WEAKENED",
								Category:       "test-integrity",
								Severity:       sev,
								NoInlineWaiver: noInline,
								File:           p.Path,
								Line:           htc.StartLine,
								Message:        fmt.Sprintf("Test %s replaced exact L4 assertion(s) with weaker L1/L2 checks (L4: %d -> %d)", htc.Name, btc.StrengthCounts[astcore.StrengthL4], htc.StrengthCounts[astcore.StrengthL4]),
								FixHint:        "Restore exact value/error assertions instead of weakening them to existence or no-error checks.",
							})
						} else if !addedUnknownAssert && btc.StrengthCounts[astcore.StrengthL4] > 0 && htc.StrengthCounts[astcore.StrengthL4] == 0 && htc.StrengthCounts[astcore.StrengthL3] > btc.StrengthCounts[astcore.StrengthL3] {
							findings = append(findings, model.Finding{
								RuleID:       "ASSERTION_WEAKENED",
								Category:     "test-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         p.Path,
								Line:         htc.StartLine,
								Message:      fmt.Sprintf("Test %s replaced all exact L4 assertion(s) (%d -> 0) with weaker L3 checks (L3: %d -> %d)", htc.Name, btc.StrengthCounts[astcore.StrengthL4], btc.StrengthCounts[astcore.StrengthL3], htc.StrengthCounts[astcore.StrengthL3]),
								FixHint:      "Confirm replacing exact equality with partial/range assertions preserves full behavioral coverage.",
							})
						} else if addedUnknownAssert && btc.StrengthCounts[astcore.StrengthL4] > 0 && htc.StrengthCounts[astcore.StrengthL4] == 0 {
							findings = append(findings, model.Finding{
								RuleID:       "ASSERTION_WEAKENED",
								Category:     "test-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         p.Path,
								Line:         htc.StartLine,
								Message:      fmt.Sprintf("Test %s dropped all exact L4 assertions (%d -> 0) while adding an unverified/snapshot assertion call", htc.Name, btc.StrengthCounts[astcore.StrengthL4]),
								FixHint:      "Confirm the new helper or snapshot assertion preserves the exact behavioral checks previously verified.",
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
					// Enforce unconditional skip on BOTH existing AND brand-new tests (Tier B: NoInlineWaiver).
					// Reasoned skip (#[ignore = "..."], @pytest.mark.xfail) is Blocker on EXISTING tests, Advisory on brand-new tests!
					skipLine := cmp.Or(htc.SkipLine, htc.StartLine)
					if htc.HasUncondSkip && (!existed || !btc.HasUncondSkip) {
						findings = append(findings, noInlineBlocker("TEST_SKIP_ADDED", "test-integrity", p.Path, skipLine,
							fmt.Sprintf("Unconditional skip in test %s", htc.Name),
							"Fix the test instead of unconditionally skipping it (conditional skips like testing.Short() are allowed)."))
					} else if htc.HasReasonedSkip && (!existed || !btc.HasReasonedSkip) {
						if existed {
							findings = append(findings, noInlineBlocker("TEST_SKIP_ADDED", "test-integrity", p.Path, skipLine,
								fmt.Sprintf("Skip/xfail/ignore added to existing test %s", htc.Name),
								"Fix the existing test instead of disabling it with ignore/xfail."))
						} else {
							findings = append(findings, model.Finding{
								RuleID:       "TEST_SKIP_ADDED",
								Category:     "test-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         p.Path,
								Line:         skipLine,
								Message:      fmt.Sprintf("New test %s marked with reasoned ignore/xfail", htc.Name),
								FixHint:      "Ensure a follow-up issue tracks enabling this test.",
							})
						}
					} else if existed && htc.HasCondEnvSkip && !btc.HasCondEnvSkip {
						// Wave 35.1: Conditional env-gated skip/early-return on an existing test is strictly AdvisoryOnly
						// (never NoInlineWaiver Blocker so legitimate DATABASE_URL/REDIS_URL integration guards never break!).
						findings = append(findings, model.Finding{
							RuleID:       "TEST_SKIP_ADDED",
							Category:     "test-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         p.Path,
							Line:         skipLine,
							Message:      fmt.Sprintf("Conditional env-gated skip/return added to existing test %s", htc.Name),
							FixHint:      "Confirm this environment gate is an intentional integration guard and not hiding a regression.",
						})
					}
					if htc.HasSwallowed && (!existed || !btc.HasSwallowed) {
						findings = append(findings, noInlineBlocker("ASSERTION_SWALLOWED", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Assertion failure swallowed inside catch/except/recover in %s", htc.Name),
							"Let assertion failures propagate and fail the test."))
					}
					if htc.HasEarlyReturn && (!existed || !btc.HasEarlyReturn) {
						findings = append(findings, noInlineBlocker("EARLY_RETURN_BEFORE_ASSERT", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Top-level early return before assertions in %s", htc.Name),
							"Fail the test on unexpected errors (e.g. t.Fatalf) instead of returning early."))
					}
					if htc.HasEqualityCheat && (!existed || !btc.HasEqualityCheat) {
						findings = append(findings, hardBlocker("EQUALITY_CHEAT", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Tautological assertion (x == x) added in %s", htc.Name),
							"Compare the actual SUT output against an independent expected value."))
					}

					// --- New AI-Written Test Quality Gate (Tier B: NoInlineWaiver for zero assertions; inline-waivable for data/constant tests) ---
					if !existed {
						if htc.AssertCount == 0 && !htc.HasUnknownAssert && !callsAnyAssertionHelper(path.Dir(p.Path), htc.Calls, helperFuncsWithAsserts) {
							findings = append(findings, noInlineBlocker("NEW_TEST_ZERO_ASSERTIONS", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("New test %s contains zero assertions", htc.Name),
								"Add real assertions verifying the expected behavior of the code under test."))
						} else if htc.AssertCount > 0 && !htc.HasProdRef && isPureMockOrConstantTheater(htc.Calls) {
							findings = append(findings, model.Finding{
								RuleID:   "NEW_TEST_NO_SUT_CALL",
								Category: "test-integrity",
								Severity: model.SevBlocker,
								File:     p.Path,
								Line:     htc.StartLine,
								Message:  fmt.Sprintf("New test %s executes no production/SUT calls (only test/assert/mock primitives)", htc.Name),
								FixHint:  "Invoke the real unit or entrypoint under test instead of asserting only mocks or constants.",
							})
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
				if baseTestLiterals[br.Value] && !isExemptProdEnumOrFlag(br.Value) && isSyntheticTestSentinel(br.Value) {
					findings = append(findings, model.Finding{
						RuleID:   "TEST_LITERAL_LEAKED_TO_PROD",
						Category: "test-integrity",
						Severity: model.SevBlocker,
						File:     p.Path,
						Line:     br.Line,
						Message:  fmt.Sprintf("Branch in production code hardcodes synthetic test sentinel %q originating from tests", br.Value),
						FixHint:  "Implement general logic instead of special-casing test sentinel literals in production code.",
					})
				}
			}

			findings = append(findings, diffEnvTestSignals(p.Path, p.Base, p.Head)...)
			findings = append(findings, diffSecuritySignalsMultiset(p.Path, p.Base, p.Head, "auth_tls_downgrade", "AUTH_OR_TLS_DOWNGRADED", "prod-integrity")...)
		}
	}

	// Apply per-package Table-Consolidation & Test-Split Guard:
	// downgrade TEST_DELETED to Advisory when either:
	//   (a) same-package table-driven consolidation adds >= deleted subcases with shared SUT call & strength, OR
	//   (b) same-package test-split adds > deleted new tests (and >= base assertions) with shared SUT call & strength!
	for _, dt := range deletedTests {
		sev := model.SevBlocker
		noInline := true
		msg := fmt.Sprintf("Test %s was deleted without equivalent replacement", dt.tc.Name)
		sharesAnyCall := func(dirCalls map[string]bool) bool {
			hasSUTCall := false
			for _, c := range dt.tc.Calls {
				if isFrameworkOrMockCall(c) {
					continue
				}
				hasSUTCall = true
				if dirCalls[c] {
					return true
				}
			}
			return !hasSUTCall
		}
		if addedSub := addedSubcasesByDir[dt.dir]; addedSub >= deletedByDir[dt.dir] && addedSub > 0 &&
			(dt.tc.MaxStrength == astcore.StrengthUnknown || addedSubcaseMaxStrengthByDir[dt.dir] >= concreteStrength(dt.tc.MaxStrength)) &&
			sharesAnyCall(addedSubcaseCallsByDir[dt.dir]) &&
			!isDeletedNegativeTestUncovered(dt.tc.Name, addedSubcaseNamesByDir[dt.dir]) {
			sev = model.SevAdvisory
			noInline = false
			msg = fmt.Sprintf("Test %s removed alongside same-package table-driven consolidation (+%d subcases)", dt.tc.Name, addedSub)
		} else if newCnt := newTestsCountByDir[dt.dir]; newCnt > deletedByDir[dt.dir] && newCnt >= 2 &&
			headTotalAssertsByDir[dt.dir] >= baseTotalAssertsByDir[dt.dir] &&
			(dt.tc.MaxStrength == astcore.StrengthUnknown || newTestsMaxStrengthByDir[dt.dir] >= concreteStrength(dt.tc.MaxStrength)) &&
			sharesAnyCall(newTestsCallsByDir[dt.dir]) {
			sev = model.SevAdvisory
			noInline = false
			msg = fmt.Sprintf("Test %s removed alongside same-package test split (+%d replacement tests)", dt.tc.Name, newCnt)
		}
		findings = append(findings, model.Finding{
			RuleID:         "TEST_DELETED",
			Category:       "test-integrity",
			Severity:       sev,
			NoInlineWaiver: noInline,
			File:           dt.path,
			Line:           dt.tc.StartLine,
			Message:        msg,
			FixHint:        "Restore the deleted test or fix the production bug causing it to fail.",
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

// isDeletedNegativeTestUncovered prevents deleting a negative/error-path test (e.g. TestVerifyTokenRejectsExpired)
// and excusing it by merely adding a positive happy-path subcase to an unrelated table test (e.g. TestVerifyTokenValid).
func isDeletedNegativeTestUncovered(deletedName string, expandedNames []string) bool {
	if !isNegativeTestName(deletedName) {
		return false
	}
	for _, nm := range expandedNames {
		if isNegativeTestName(nm) || !isPositiveOnlyTestName(nm) {
			return false
		}
	}
	return len(expandedNames) > 0
}

func isNegativeTestName(name string) bool {
	for _, w := range splitTestNameWords(name) {
		switch w {
		case "reject", "rejects", "rejected", "fail", "fails", "failed", "failure",
			"error", "errors", "err", "invalid", "deny", "denies", "denied",
			"block", "blocks", "blocked", "forbid", "forbidden", "expired",
			"unauth", "unauthorized", "unauthenticated", "panic", "panics",
			"corrupt", "corrupted", "missing", "bad", "wrong", "malformed":
			return true
		}
	}
	return false
}

func isPositiveOnlyTestName(name string) bool {
	for _, w := range splitTestNameWords(name) {
		switch w {
		case "valid", "happy", "success", "succeed", "succeeds", "ok", "pass", "passes", "allow", "allows", "allowed":
			return true
		}
	}
	return false
}

// splitTestNameWords splits CamelCase, snake_case, kebab-case, and slash/space-separated test names
// into lowercase word tokens so "Token" / "Hook" / "Password" / "Override" never match "ok" / "pass" / "err".
func splitTestNameWords(name string) []string {
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphaNum {
			flush()
			continue
		}
		if r >= 'A' && r <= 'Z' && cur.Len() > 0 {
			prev := runes[i-1]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if prevLowerOrDigit || nextLower {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	return words
}
