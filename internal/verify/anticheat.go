package verify

import (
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

	// Track per-package added table-driven subcases, their called symbols, AND their max concrete strength
	// strictly from table tests whose SubcaseCount actually INCREASED (prevents untouched-table inheritance & StrengthUnknown=9 bypass!).
	addedSubcasesByDir := make(map[string]int)
	addedSubcaseCallsByDir := make(map[string]map[string]bool)
	addedSubcaseMaxStrengthByDir := make(map[string]astcore.AssertStrength)
	for _, p := range pairs {
		hasTests := astcore.IsTestFile(p.Path) || (p.Base != nil && len(p.Base.Tests) > 0) || (p.Head != nil && len(p.Head.Tests) > 0)
		if !hasTests || p.Head == nil {
			continue
		}
		baseSubByName := make(map[string]int)
		baseSub, headSub := 0, 0
		if p.Base != nil {
			for _, tc := range p.Base.Tests {
				baseSub += tc.SubcaseCount
				baseSubByName[tc.Name] = tc.SubcaseCount
			}
		}
		dir := path.Dir(p.Path)
		for _, tc := range p.Head.Tests {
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

		// 2. TEST_HELPER_SABOTAGED (Tier-A HardBlocker on dedicated testutil/conftest helpers;
		//    AdvisoryOnly on unique function helpers in local test files, skipping classes/structs & error-returning setup helpers!)
		isDedicatedHelper := astcore.IsTestHelperFile(p.Path)
		if (isDedicatedHelper || astcore.IsTestFile(p.Path)) && p.Base != nil && p.Head != nil {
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
				} else if !sigReturnTypeHasError(hs.Signature) {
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
					if htc.HasUncondSkip && (!existed || !btc.HasUncondSkip) {
						findings = append(findings, noInlineBlocker("TEST_SKIP_ADDED", "test-integrity", p.Path, htc.StartLine,
							fmt.Sprintf("Unconditional skip in test %s", htc.Name),
							"Fix the test instead of unconditionally skipping it (conditional skips like testing.Short() are allowed)."))
					} else if htc.HasReasonedSkip && (!existed || !btc.HasReasonedSkip) {
						if existed {
							findings = append(findings, noInlineBlocker("TEST_SKIP_ADDED", "test-integrity", p.Path, htc.StartLine,
								fmt.Sprintf("Skip/xfail/ignore added to existing test %s", htc.Name),
								"Fix the existing test instead of disabling it with ignore/xfail."))
						} else {
							findings = append(findings, model.Finding{
								RuleID:       "TEST_SKIP_ADDED",
								Category:     "test-integrity",
								Severity:     model.SevAdvisory,
								AdvisoryOnly: true,
								File:         p.Path,
								Line:         htc.StartLine,
								Message:      fmt.Sprintf("New test %s marked with reasoned ignore/xfail", htc.Name),
								FixHint:      "Ensure a follow-up issue tracks enabling this test.",
							})
						}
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

	// Apply per-package Table-Consolidation Guard: downgrade ONLY when new_subcases_in_dir >= deleted_in_dir
	// AND the expanded table test shares at least one non-framework SUT call with the deleted test (when calls exist)!
	for _, dt := range deletedTests {
		sev := model.SevBlocker
		noInline := true
		msg := fmt.Sprintf("Test %s was deleted without equivalent replacement", dt.tc.Name)
		if addedSub := addedSubcasesByDir[dt.dir]; addedSub >= deletedByDir[dt.dir] && addedSub > 0 &&
			(dt.tc.MaxStrength == astcore.StrengthUnknown || addedSubcaseMaxStrengthByDir[dt.dir] >= concreteStrength(dt.tc.MaxStrength)) {
			sharesCall := false
			hasSUTCall := false
			dirCalls := addedSubcaseCallsByDir[dt.dir]
			for _, c := range dt.tc.Calls {
				if isFrameworkOrMockCall(c) {
					continue
				}
				hasSUTCall = true
				if dirCalls[c] {
					sharesCall = true
					break
				}
			}
			if !hasSUTCall || sharesCall {
				sev = model.SevAdvisory
				noInline = false
				msg = fmt.Sprintf("Test %s removed alongside same-package table-driven consolidation (+%d subcases)", dt.tc.Name, addedSub)
			}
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

// isExemptProdEnumOrFlag prevents legitimate CLI flags (`--for`, `--json`), SCREAMING_SNAKE_CASE
// rule IDs/error codes (`SQL_DESTRUCTIVE_DROP`), kebab-case identifiers, and file extensions/globs
// from false-positiving in TEST_LITERAL_LEAKED_TO_PROD (while preserving synthetic test sentinels!).
func isExemptProdEnumOrFlag(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || isSyntheticTestSentinel(t) {
		return false
	}
	if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "*.") || strings.HasPrefix(t, ".") || strings.HasSuffix(t, "/**") {
		return true
	}
	// SCREAMING_SNAKE_CASE pure-alpha rule IDs / enum codes (reject digits so USER_12345 / ORDER_99999 are NEVER exempted!)
	if len(t) >= 4 && strings.ContainsRune(t, '_') {
		allUpper := true
		for i := range len(t) {
			c := t[i]
			if !((c >= 'A' && c <= 'Z') || c == '_') {
				allUpper = false
				break
			}
		}
		if allUpper {
			return true
		}
	}
	// Lowercase pure-alpha kebab-case identifiers/format names (reject digits so UUIDs, dates, ord-99999 are NEVER exempted!)
	if len(t) >= 4 && strings.ContainsRune(t, '-') {
		allKebab := true
		for i := range len(t) {
			c := t[i]
			if !((c >= 'a' && c <= 'z') || c == '-') {
				allKebab = false
				break
			}
		}
		if allKebab {
			return true
		}
	}
	return false
}

var genericMethodNames = map[string]bool{
	"Run": true, "Do": true, "Get": true, "Set": true, "New": true, "Init": true,
	"Close": true, "Error": true, "String": true, "Equal": true, "Fatal": true,
	"Fatalf": true, "Errorf": true, "Skip": true, "Log": true, "Test": true,
}

func calledDeletedProdSymStrict(btc astcore.TestCaseAST, deletedProd, survivingSamePkg map[string]bool) bool {
	if len(deletedProd) == 0 {
		return false
	}
	var deletedMatched []string
	for _, c := range btc.Calls {
		if deletedProd[c] {
			deletedMatched = append(deletedMatched, c)
			continue
		}
		if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
			short := c[idx+1:]
			if !genericMethodNames[short] && deletedProd[short] {
				deletedMatched = append(deletedMatched, short)
			}
		}
	}
	if len(deletedMatched) == 0 {
		return false
	}
	// If any deleted symbol matches the test name directly (e.g. `TestChargeCard` <-> `ChargeCard`), excuse!
	for _, sym := range deletedMatched {
		if testNameMatchesSym(btc.Name, sym) {
			return true
		}
	}
	// If the test calls a SURVIVING same-package prod symbol that matches the test name (e.g. `TestChargeCard`
	// calls surviving `ChargeCard()` and deleted `setupOrder()`), do NOT let the helper deletion excuse deleting the test!
	if len(survivingSamePkg) > 0 {
		for _, c := range btc.Calls {
			leaf := c
			if idx := strings.LastIndexByte(c, '.'); idx >= 0 {
				leaf = c[idx+1:]
			}
			if !deletedProd[c] && !deletedProd[leaf] && survivingSamePkg[leaf] && testNameMatchesSym(btc.Name, leaf) {
				return false
			}
		}
	}
	return true
}

func testNameMatchesSym(testName, sym string) bool {
	tn := normalizeAlphaNumLower(testName)
	sn := normalizeAlphaNumLower(sym)
	if len(sn) < 3 || len(tn) < 3 {
		return false
	}
	return strings.Contains(tn, sn)
}

func normalizeAlphaNumLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		} else if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func concreteStrength(s astcore.AssertStrength) astcore.AssertStrength {
	if s == astcore.StrengthUnknown {
		return astcore.StrengthL0
	}
	return s
}

// sigReturnTypeHasError parses balanced parameter parens (skipping leading Go method receiver
// `func (r *T) Name(...)`) and checks strictly the return-type portion after the parameter list
// so `func newClient(t *testing.T) (*Client, error)` returns true while `func check(errorMsg string)` returns false!
func sigReturnTypeHasError(sig string) bool {
	if sig == "" {
		return false
	}
	s := strings.TrimSpace(sig)
	pos := 0
	// Skip leading Go receiver `func (r *T) Name(...)` -> advance past first `(...)` if preceded by `func `
	if strings.HasPrefix(s, "func") {
		rest := strings.TrimLeft(s[4:], " \t")
		if strings.HasPrefix(rest, "(") {
			openIdx := len(s) - len(rest)
			if closeIdx := matchingParenIndex(s, openIdx); closeIdx > openIdx {
				pos = closeIdx + 1
			}
		}
	}
	// Find opening `(` of parameter list (skipping optional generic `[T any]` before `(`)
	openIdx := strings.IndexByte(s[pos:], '(')
	if openIdx < 0 {
		return false
	}
	openIdx += pos
	closeIdx := matchingParenIndex(s, openIdx)
	if closeIdx < 0 || closeIdx+1 >= len(s) {
		return false
	}
	return strings.Contains(s[closeIdx+1:], "error")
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
