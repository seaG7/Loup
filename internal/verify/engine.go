package verify

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// Options controls a single commit or working-tree verification run.
type Options struct {
	BaseRef     string
	HeadRef     string // empty => Working Tree (local mode)
	CI          bool
	Stage       string // "" (auto) | local | pr | merge_queue | release
	Mode        string // "" (auto/config) | fast | balanced | strict
	AllKB           bool // true => validate all repo KB notes instead of diff-scoped subset
	SkipUnusedAllow bool // true => skip UNUSED_LOUP_ALLOW (for secondary partial passes like --worktrees or PostToolUse)
	AllowOnce       string // LOUP_ALLOW_ONCE=<RULE_ID>@<COMMIT_SHA> (out-of-band CI override)
	CurrentSHA  string
	Config      config.Config
	CustomRules []model.RuleSpec
	Graph               *graph.Graph
	RepoFiles           []*astcore.FileFacts // enables cross-file TEST_LITERAL_LEAKED_TO_PROD & helper lookup!
	WorkingFiles        []string             // optional pre-listed working files (avoids redundant git ls-files!)
	KBNotes             []model.KBNote       // active/archival KB notes for KB_BROKEN_* & KB_SIGNATURE_CHANGED checks
	Mutate              bool                 // optional diff-scoped micro-mutation check (routed through finalizeFindings!)
	MutateCmd           string               // optional CLI override for --mutate test command
	MutateJobs          int                  // parallel mutation schemata workers (0 = auto, 1 = serial)
	HotspotScoreByFile  map[string]float64   // Optional analytics HotspotScore per file (passed by Layer 8)
	TrustedPolicyLoaded bool                 // true when caller already loaded Config from BaseRef (skips duplicate git show!)
	TrustedParserLoaded bool                 // true when caller already loaded parser from BaseRef (skips duplicate git ls-tree!)
}

// Report is the structured output of `loup check`.
type Report struct {
	BaseRef             string            `json:"base_ref"`
	HeadRef             string            `json:"head_ref"`
	Stage               ExecutionStage    `json:"stage,omitzero"`
	Profile             RepoProfile       `json:"profile,omitzero"`
	Risk                model.RiskSummary `json:"risk,omitzero"`
	Mutation            *MutationSummary  `json:"mutation,omitzero"`
	BaselineMatched     int               `json:"baseline_matched,omitzero"`
	FilesChecked        int               `json:"files_checked"`
	Findings            []model.Finding   `json:"findings"`
	SuppressionPressure map[string]int    `json:"suppression_pressure,omitzero"`
	BlockerCount        int               `json:"blocker_count"`
	AdvisoryCount       int               `json:"advisory_count"`
	ExitCode            int               `json:"exit_code"`
	ASTPairs            []FilePair        `json:"-"` // Reused by `loup review` to avoid double git-fetch + AST-parse!
	BaseRawByPath       map[string][]byte `json:"-"` // Reused by `loup review` for behavioral deltas!
	HeadRawByPath       map[string][]byte `json:"-"` // Reused by `loup review` for behavioral deltas!
	NumStatByFile       map[string]int    `json:"-"` // Reused by `cmdCheck`/`cmdCI`/`cmdReview` (avoids 2x git diff --numstat!)
}

// CheckPostTextSinglePass runs all text/secret/slop/SQL/lockfile checks for a single edited file
// using ONE shared LCS `diffAddedLines` pass (4x fewer DP allocations in PostToolUse!).
func CheckPostTextSinglePass(relPath string, baseBytes, headBytes []byte, sqlDialect string) ([]model.Finding, map[string]int) {
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	added := diffAddedLines(baseNorm, headNorm)
	findings, supp := checkTextFileWithAdded(relPath, headNorm, added)
	findings = append(findings, CheckLockfileIntegrity(relPath, baseBytes, headBytes)...)
	findings = append(findings, checkSilentFallbacksWithAdded(relPath, headNorm, added)...)
	findings = append(findings, checkSecretsInternalWithAdded(relPath, headNorm, added, true)...)
	findings = append(findings, checkSQLMigrationSafetyWithAdded(relPath, headNorm, added, sqlDialect, false)...)
	return findings, supp
}

// Run executes the Commit Integrity Gate on a repository diff.
func Run(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, changes []gitrepo.FileChange, opts Options) (*Report, error) {
	rep := &Report{
		BaseRef:             opts.BaseRef,
		HeadRef:             cmp.Or(opts.HeadRef, "WORKING_TREE"),
		SuppressionPressure: make(map[string]int),
	}

	// SECURITY P0-1 FIX:
	// 1. Always load policy fields (ExcludePaths, DisabledRules) from BaseRef if it exists in base,
	//    preventing an AI from disabling Loup via loup.toml in the same commit!
	policyCfg := opts.Config
	if !opts.TrustedPolicyLoaded {
		policyCfg = loadTrustedPolicyConfig(ctx, repo, opts.BaseRef, opts.Config)
	}

	// 2. Run RULE_TAMPERING_IN_CODE_COMMIT on RAW UNFILTERED changes (including OldPath for git mv!) BEFORE ExcludePaths!
	rawPaths := make([]string, 0, len(changes)*2)
	touchedLoupTOML := false
	for _, ch := range changes {
		rawPaths = append(rawPaths, ch.Path)
		if strings.EqualFold(filepath.ToSlash(ch.Path), config.DefaultFileName) {
			touchedLoupTOML = true
		}
		if ch.OldPath != "" {
			rawPaths = append(rawPaths, ch.OldPath)
			if strings.EqualFold(filepath.ToSlash(ch.OldPath), config.DefaultFileName) {
				touchedLoupTOML = true
			}
		}
	}
	var baseTOML, headTOML []byte
	if touchedLoupTOML && repo != nil {
		if opts.BaseRef != "" {
			baseTOML, _ = repo.ShowFile(ctx, opts.BaseRef, config.DefaultFileName)
		}
		if opts.HeadRef == "" {
			headTOML, _ = repo.ReadWorkingFile(config.DefaultFileName)
		} else {
			headTOML, _ = repo.ShowFile(ctx, opts.HeadRef, config.DefaultFileName)
		}
	}
	rep.Findings = append(rep.Findings, CheckRuleTamperingWithTOML(rawPaths, baseTOML, headTOML, policyCfg.Verify.BaselinePath)...)

	// Filter by trusted include/exclude paths, while STILL running RULES_FILE_BACKDOOR on excluded text files!
	filtered := make([]gitrepo.FileChange, 0, len(changes))
	changedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		excluded := (len(policyCfg.Git.IncludePaths) > 0 && !rules.MatchAnyGlob(policyCfg.Git.IncludePaths, ch.Path)) ||
			(len(policyCfg.Git.ExcludePaths) > 0 && rules.MatchAnyGlob(policyCfg.Git.ExcludePaths, ch.Path))
		if excluded {
			// SECURITY P0 FIX: Unicode backdoor & Lockfile integrity NEVER get bypassed by exclude_paths!
			if ch.Kind != gitrepo.ChangeDeleted && repo != nil {
				var hb, bb []byte
				if opts.HeadRef == "" {
					hb, _ = repo.ReadWorkingFile(ch.Path)
				} else {
					hb, _ = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
				}
				if len(hb) > 0 && !isBinary(hb) {
					if f, ok := detectUnicodeBackdoorExcluded(ch.Path, string(hb), true); ok {
						rep.Findings = append(rep.Findings, f)
					}
					if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" && repo != nil {
						bb, _ = repo.ShowFile(ctx, opts.BaseRef, cmp.Or(ch.OldPath, ch.Path))
					}
					rep.Findings = append(rep.Findings, CheckSecretsOnly(ch.Path, bb, hb)...)
					if isLockfileName(strings.ToLower(filepath.Base(ch.Path))) {
						rep.Findings = append(rep.Findings, CheckLockfileIntegrity(ch.Path, bb, hb)...)
					}
				}
			}
			continue
		}
		filtered = append(filtered, ch)
		changedPaths = append(changedPaths, ch.Path)
	}
	rep.FilesChecked = len(filtered)

	// SECURITY P0 FIX: Load custom `.loup/languages/*.{toml,scm}` strictly from BaseRef!
	if !opts.TrustedParserLoaded {
		parser = loadTrustedParser(ctx, repo, opts.BaseRef, parser)
	}

	// Batch-load all BaseRef (and HeadRef when committed) blobs in a SINGLE `git cat-file --batch -Z` call!
	var batchSpecs []string
	for _, ch := range filtered {
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			batchSpecs = append(batchSpecs, opts.BaseRef+":"+filepath.ToSlash(refPath))
		}
		if ch.Kind != gitrepo.ChangeDeleted && opts.HeadRef != "" {
			batchSpecs = append(batchSpecs, opts.HeadRef+":"+filepath.ToSlash(ch.Path))
		}
	}
	var batchBlobs map[string][]byte
	if repo != nil && len(batchSpecs) > 0 {
		var batchErr error
		batchBlobs, batchErr = repo.BatchShowFiles(ctx, batchSpecs)
		if batchErr != nil {
			batchBlobs = nil // Trigger clean ShowFile fallback instead of failing open!
		}
	}

	var astPairs []FilePair
	baseRawByPath := make(map[string][]byte, len(filtered))
	headRawByPath := make(map[string][]byte, len(filtered))
	addedLinesByPath := make(map[string]map[int]string, len(filtered))
	var headFileBytes map[string][]byte
	if opts.HeadRef != "" {
		headFileBytes = make(map[string][]byte, len(filtered))
	}
	deletedFiles := make(map[string]bool)
	liveFiles := make(map[string]bool)
	deletedExportedSyms := make(map[string]bool)
	addedExportedSyms := make(map[string]bool)
	deletedRoutes := make(map[string]bool)
	addedRoutes := make(map[string]bool)
	deletedTables := make(map[string]bool)
	addedTables := make(map[string]bool)
	deletedCLIFlags := make(map[string]bool)
	addedCLIFlags := make(map[string]bool)
	changedExports := make(map[string]bool)
	schemaChanged := make(map[string]bool)

	repoHasPostgres := detectRepoPostgres(opts.RepoFiles)
	for _, ch := range filtered {
		var baseBytes, headBytes []byte
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			spec := opts.BaseRef + ":" + filepath.ToSlash(refPath)
			if b, ok := batchBlobs[spec]; ok {
				baseBytes = b
			} else if batchBlobs == nil && repo != nil {
				if b, err := repo.ShowFile(ctx, opts.BaseRef, refPath); err == nil {
					baseBytes = b
				}
			}
		}
		if ch.Kind == gitrepo.ChangeRenamed && ch.OldPath != "" {
			deletedFiles[ch.OldPath] = true
		}
		if ch.Kind != gitrepo.ChangeDeleted {
			liveFiles[ch.Path] = true
			if opts.HeadRef == "" {
				if b, err := repo.ReadWorkingFile(ch.Path); err == nil {
					headBytes = b
				}
			} else {
				spec := opts.HeadRef + ":" + filepath.ToSlash(ch.Path)
				if b, ok := batchBlobs[spec]; ok {
					headBytes = b
					headFileBytes[ch.Path] = b
				} else if batchBlobs == nil && repo != nil {
					if b, err := repo.ShowFile(ctx, opts.HeadRef, ch.Path); err == nil {
						headBytes = b
						headFileBytes[ch.Path] = b
					}
				}
			}
		} else {
			deletedFiles[ch.Path] = true
		}

		// Text pipeline runs on ALL non-deleted text files (Makefile, .yml, .json, .md, code!)
		if len(headBytes) > 0 && !isBinary(headBytes) {
			if len(baseBytes) > 0 {
				baseRawByPath[ch.Path] = baseBytes
			}
			headRawByPath[ch.Path] = headBytes
			// Single-pass LCS diff per file shared across text security, silent-fallbacks, secrets, SQL safety, and ast-grep!
			headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
			baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
			added := diffAddedLines(baseNorm, headNorm)
			addedLinesByPath[ch.Path] = added
			tf, supp := checkTextFileWithAdded(ch.Path, headNorm, added)
			rep.Findings = append(rep.Findings, tf...)
			for k, v := range supp {
				rep.SuppressionPressure[k] += v
			}
			if genF := CheckGeneratedHandEdit(ch.Path, baseBytes, headBytes, changedPaths); genF != nil {
				rep.Findings = append(rep.Findings, *genF)
			}
			// Wave 4/14: diff-scoped silent error fallback & frontier slop detector (production code only)
			rep.Findings = append(rep.Findings, checkSilentFallbacksWithAdded(ch.Path, headNorm, added)...)
			// Loup v3: precision-gated intraprocedural taint analysis on added/modified functions
			rep.Findings = append(rep.Findings, CheckIntrafileTaint(ch.Path, baseBytes, headBytes)...)
			// Wave 4: 100% offline lockfile hash/URL integrity & package.json lifecycle script guard
			rep.Findings = append(rep.Findings, CheckLockfileIntegrity(ch.Path, baseBytes, headBytes)...)
			rep.Findings = append(rep.Findings, CheckPackageLifecycleScripts(ch.Path, baseBytes, headBytes)...)
			// Wave 8 + v3: Raw secrets (HardBlocker), suppression spike, Squawk SQL safety & OpenAPI breaking changes
			rep.Findings = append(rep.Findings, checkSecretsInternalWithAdded(ch.Path, headNorm, added, true)...)
			rep.Findings = append(rep.Findings, checkSQLMigrationSafetyWithAdded(ch.Path, headNorm, added, policyCfg.Verify.SQLDialect, repoHasPostgres)...)
			rep.Findings = append(rep.Findings, CheckOpenAPIBreakingChanges(ch.Path, baseBytes, headBytes)...)
			// Wave 4/13: opt-in slopsquatting registry 404 check honoring BaseRef `.npmrc`/`.cargo/config.toml` (strictly disabled when offline!)
			if policyCfg.Verify.PhantomPackageCheck && !policyCfg.IsOffline() {
				privReg := LoadTrustedPrivateRegistries(ctx, repo, opts.BaseRef, ch.Path)
				rep.Findings = append(rep.Findings, CheckPhantomPackagesWithPrivate(ctx, ch.Path, baseBytes, headBytes, policyCfg.IsOffline(), nil, DefaultRegistryEndpoints(), privReg)...)
			}
		}

		if isSchemaPath(ch.Path) {
			schemaChanged[ch.Path] = true
		}

		if _, ok := parser.Supports(ch.Path); ok {
			var baseFacts, headFacts *astcore.FileFacts
			if len(baseBytes) > 0 {
				baseFacts, _ = parser.ParseFile(cmp.Or(ch.OldPath, ch.Path), baseBytes)
			}
			if len(headBytes) > 0 {
				headFacts, _ = parser.ParseFile(ch.Path, headBytes)
			}
			astPairs = append(astPairs, FilePair{Path: ch.Path, Base: baseFacts, Head: headFacts})

			baseExp := make(map[string]string)
			if baseFacts != nil {
				for _, s := range baseFacts.Symbols {
					if s.Exported {
						baseExp[s.Name] = s.Signature
					}
				}
			}
			headExp := make(map[string]string)
			if headFacts != nil {
				for _, s := range headFacts.Symbols {
					if s.Exported {
						headExp[s.Name] = s.Signature
						addedExportedSyms[s.Name] = true
						if prevSig, existed := baseExp[s.Name]; !existed || prevSig != s.Signature {
							changedExports[ch.Path] = true
						}
					}
				}
			}
			for name, sig := range baseExp {
				if hSig, ok := headExp[name]; !ok {
					deletedExportedSyms[name] = true
					changedExports[ch.Path] = true
				} else if hSig != sig {
					changedExports[ch.Path] = true
				}
			}
			// Diff-delta deleted routes, SQL tables, and CLI flags for zero-FP doc drift checks!
			headRouteSet := make(map[string]bool)
			headTableSet := make(map[string]bool)
			if headFacts != nil {
				for _, rt := range headFacts.Routes {
					rl := strings.ToLower(rt.Path)
					headRouteSet[rl] = true
					addedRoutes[rl] = true
				}
				for _, tb := range headFacts.Tables {
					tl := strings.ToLower(tb.Name)
					headTableSet[tl] = true
					addedTables[tl] = true
				}
			}
			if baseFacts != nil {
				for _, rt := range baseFacts.Routes {
					rl := strings.ToLower(rt.Path)
					if !headRouteSet[rl] && len(rt.Path) >= 4 {
						deletedRoutes[rl] = true
					}
				}
				for _, tb := range baseFacts.Tables {
					tl := strings.ToLower(tb.Name)
					if !headTableSet[tl] && len(tb.Name) >= 3 {
						deletedTables[tl] = true
					}
				}
			}
			if !astcore.IsTestFile(ch.Path) {
				for fl := range collectCLIFlagsInCode(headBytes) {
					addedCLIFlags[fl] = true
				}
				for _, fl := range extractRemovedCLIFlags(baseBytes, headBytes) {
					deletedCLIFlags[fl] = true
				}
			}
		}
	}

	// Cross-file refactor subtraction: moving a file/symbol/route/table/CLI flag from file A to file B
	// in the same commit MUST NOT trigger false DOC_SYMBOL_OR_PATH_DRIFT!
	for p := range liveFiles {
		delete(deletedFiles, p)
	}
	for s := range addedExportedSyms {
		delete(deletedExportedSyms, s)
	}
	for r := range addedRoutes {
		delete(deletedRoutes, r)
	}
	for tb := range addedTables {
		delete(deletedTables, tb)
	}
	for fl := range addedCLIFlags {
		delete(deletedCLIFlags, fl)
	}

	// Commit-wide AST Integrity, New-Test Quality Gate & Prod Reward-Hacking
	rep.Findings = append(rep.Findings, CheckASTIntegrity(astPairs, opts.RepoFiles...)...)
	// Wave 4: Clone reuse hints (prints exact existing helper path:line when MinHash >= 0.80!)
	rep.Findings = append(rep.Findings, CheckCloneReuseHints(astPairs, opts.RepoFiles)...)
	// Wave 8: Algorithmic review v2 (CIRCULAR_DEP_INTRODUCED, PARTIAL_REFACTOR_BROKEN_CALLER, ORPHANED_NEW_SYMBOL, complexity/nesting, env & OpenAPI drift)
	rep.ASTPairs = astPairs
	rep.BaseRawByPath = baseRawByPath
	rep.HeadRawByPath = headRawByPath
	repoRoot := ""
	if repo != nil {
		repoRoot = repo.TopLevel
	}
	rep.Findings = append(rep.Findings, CheckAlgorithmicReviewV2AtRef(ctx, repo, repoRoot, opts.HeadRef, astPairs, opts.RepoFiles, opts.Graph)...)
	rep.Findings = append(rep.Findings, CheckEnvAndOpenAPIDrift(ctx, repo, opts.HeadRef, astPairs, opts.RepoFiles)...)
	// Wave 6/12: Active KB note link/symbol/wikilink integrity (diff-scoped on PRs unless opts.AllKB!)
	kbToCheck := opts.KBNotes
	if !opts.AllKB {
		kbToCheck = filterDiffRelevantKBNotes(opts.KBNotes, changedPaths, astPairs)
	}
	if len(kbToCheck) > 0 {
		var snapshotFiles []string
		if opts.HeadRef == "" && len(opts.WorkingFiles) > 0 {
			snapshotFiles = opts.WorkingFiles
		} else if repo != nil && opts.HeadRef == "" {
			snapshotFiles, _ = repo.ListWorkingFiles(ctx)
		} else if repo != nil && opts.HeadRef != "" {
			snapshotFiles, _ = repo.ListTreeFiles(ctx, opts.HeadRef, "")
		}
		rep.Findings = append(rep.Findings, checkKBIntegritySnapshot(ctx, repo, opts.HeadRef, parser, kbToCheck, opts.KBNotes, opts.RepoFiles, snapshotFiles, astPairs)...)
	}

	// Docs Integrity: DOC_SYMBOL_OR_PATH_DRIFT (files, exported symbols, diff-delta CLI flags, routes, SQL tables)
	if len(deletedFiles) > 0 || len(deletedExportedSyms) > 0 || len(deletedCLIFlags) > 0 || len(deletedRoutes) > 0 || len(deletedTables) > 0 {
		rep.Findings = append(rep.Findings, checkDocDrift(ctx, repo, opts.HeadRef, policyCfg.Docs.Sources, opts.Graph, astPairs, opts.RepoFiles, docDriftDelta{
			deletedFiles:  deletedFiles,
			deletedSyms:   deletedExportedSyms,
			deletedCLIs:   deletedCLIFlags,
			deletedRoutes: deletedRoutes,
			deletedTables: deletedTables,
		})...)
	}

	// Declarative custom rules (.loup/rules/*.toml) — loaded from BaseRef when present so an AI
	// cannot silently weaken or delete project rules in the same commit!
	trustedRules := loadTrustedCustomRules(ctx, repo, opts.BaseRef, opts.CustomRules)
	if len(trustedRules) > 0 {
		rep.Findings = append(rep.Findings, rules.Evaluate(trustedRules, rules.EvalContext{
			Graph:          opts.Graph,
			RepoFiles:      opts.RepoFiles,
			ChangedFiles:   changedPaths,
			ChangedExports: changedExports,
			SchemaChanged:  schemaChanged,
			RawByPath:      headRawByPath,
		})...)
	}

	rep.Findings = append(rep.Findings, checkCodeHealthRegression(astPairs, opts.HotspotScoreByFile)...)

	// Optional ast-grep structural rules (.loup/sg-rules/*.yml) — loaded from BaseRef and scanned against
	// HeadRef/working tree, strictly filtered to diff-added/modified lines so legacy files produce 0 noise!
	if repo != nil && len(changedPaths) > 0 {
		sgRules := loadTrustedAstGrepRules(ctx, repo, opts.BaseRef)
		if len(sgRules) > 0 {
			if sgFindings, sgErr := rules.RunAstGrepTrusted(ctx, repo.TopLevel, sgRules, headFileBytes, changedPaths, opts.CI); sgErr != nil {
				return nil, sgErr
			} else if len(sgFindings) > 0 {
				addedByFile := make(map[string]map[int]bool, len(addedLinesByPath))
				for rel, addedMap := range addedLinesByPath {
					lineSet := make(map[int]bool, len(addedMap))
					for ln := range addedMap {
						lineSet[ln] = true
					}
					normKey := strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(rel), `\`, "/"), "./")
					addedByFile[normKey] = lineSet
				}
				sgFindings = rules.FilterFindingsByLines(sgFindings, addedByFile)
				rep.Findings = append(rep.Findings, sgFindings...)
			}
		}
	}

	// Assign trusted BaseRef policyCfg BEFORE DetectStage so default_branch is trusted!
	opts.Config = policyCfg
	// Compute deterministic Stage, Profile, and 0..100 RiskScore BEFORE optional release mutation & finalization!
	stage := DetectStage(opts)
	profile := DetectProfile(repoRoot, opts.RepoFiles, policyCfg)
	mode := effectiveVerifyMode(policyCfg, opts.Mode)
	hasTestIntegrity := false
	for _, f := range rep.Findings {
		if f.Category == "test-integrity" && f.Severity == model.SevBlocker {
			hasTestIntegrity = true
			break
		}
	}
	var numStat map[string]int
	if repo != nil {
		numStat = repo.DiffNumStatByFile(ctx, opts.BaseRef, opts.HeadRef)
	}
	rep.NumStatByFile = numStat
	risk := graph.AssessDiffRisk(graph.RiskInput{
		Graph:                   opts.Graph,
		RepoFiles:               opts.RepoFiles,
		ChangedFiles:            changedPaths,
		ContractChangedFiles:    changedExports,
		NumStatByFile:           numStat,
		HasTestIntegrityFinding: hasTestIntegrity,
	})
	rep.Stage = stage
	rep.Profile = profile
	rep.Risk = risk

	// Optional diff-scoped micro-mutation check (explicit --mutate, opt-in verify.mutate_on_release, or opt-in verify.auto_mutate_high_risk)
	explicitMutate := opts.Mutate || (stage == StageRelease && policyCfg.Verify.MutateOnRelease)
	autoMutate := !explicitMutate && policyCfg.Verify.AutoMutateHighRisk && (risk.Tier == "high" || risk.Tier == "critical")
	if (explicitMutate || autoMutate) && repo != nil && len(filtered) > 0 {
		var overrideCmd []string
		rawCmd := cmp.Or(strings.TrimSpace(opts.MutateCmd), strings.TrimSpace(policyCfg.Verify.MutateCmd))
		if rawCmd != "" {
			overrideCmd = splitShellArgs(rawCmd)
		}
		maxMut := 8
		if autoMutate {
			maxMut = 5
		}
		mutFindings, mutSummary, mErr := RunDiffMutationsWithSummary(ctx, repo, filtered, MutateOptions{
			BaseRef:    opts.BaseRef,
			HeadRef:    opts.HeadRef,
			MaxMutants: maxMut,
			Jobs:       opts.MutateJobs,
			AutoMode:   autoMutate,
			TestCmd:    overrideCmd,
			Graph:      opts.Graph,
			RepoFiles:  opts.RepoFiles,
		})
		if mErr != nil && !autoMutate {
			return nil, mErr
		}
		rep.Mutation = mutSummary
		if len(mutFindings) > 0 {
			rep.Findings = append(rep.Findings, mutFindings...)
		}
	}

	// Apply Stage + Risk-Tiered enforcement policy, then trusted BaseRef baseline ratchet, then FinalizeFindings (+ UNUSED_LOUP_ALLOW)!
	rep.Findings = applyStageAndRiskPolicy(rep.Findings, stage, mode, profile, risk)
	if baseBL, bErr := LoadBaselineFromRef(ctx, repo, opts.BaseRef, policyCfg.Verify.BaselinePath); bErr == nil && baseBL != nil {
		lazyLoad := func(rel string) []byte {
			if repo == nil {
				return nil
			}
			if opts.HeadRef != "" {
				b, _ := repo.ShowFile(ctx, opts.HeadRef, rel)
				return b
			}
			b, _ := repo.ReadWorkingFile(rel)
			return b
		}
		factsByPath := make(map[string]*astcore.FileFacts, len(opts.RepoFiles)+len(astPairs))
		for _, rf := range opts.RepoFiles {
			if rf != nil {
				factsByPath[filepath.ToSlash(rf.Path)] = rf
			}
		}
		for _, pair := range astPairs {
			if pair.Head != nil {
				factsByPath[filepath.ToSlash(pair.Path)] = pair.Head
			}
		}
		rep.Findings, rep.BaselineMatched = ApplyBaselineWithFacts(rep.Findings, headRawByPath, factsByPath, baseBL, lazyLoad)
	}

	opts.Stage = string(stage)
	rep.Findings = finalizeFindings(rep.Findings, astPairs, opts)

	slices.SortFunc(rep.Findings, func(a, b model.Finding) int {
		// Active (non-overridden) findings ALWAYS precede waived/baselined findings so waivers never bury real blockers!
		aOver := a.OverriddenBy != ""
		bOver := b.OverriddenBy != ""
		if aOver != bOver {
			if !aOver {
				return -1
			}
			return 1
		}
		if a.Severity != b.Severity {
			if a.Severity == model.SevBlocker {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		return cmp.Compare(a.Line, b.Line)
	})

	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			continue
		}
		if f.Severity == model.SevBlocker {
			rep.BlockerCount++
		} else {
			rep.AdvisoryCount++
		}
	}
	if rep.BlockerCount > 0 {
		rep.ExitCode = model.ExitBlocker
	} else {
		rep.ExitCode = model.ExitOK
	}
	return rep, nil
}

// FinalizeFindings applies trusted policy (strict mode, scopes, disabled_rules, LOUP_ALLOW_ONCE, and +/-1 line // loup:allow).
func FinalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	return finalizeFindings(in, pairs, opts)
}

func finalizeFindings(in []model.Finding, pairs []FilePair, opts Options) []model.Finding {
	disabled := make(map[string]bool, len(opts.Config.Verify.DisabledRules))
	for _, id := range opts.Config.Verify.DisabledRules {
		disabled[strings.ToUpper(id)] = true
	}

	// Line-scoped inline // loup:allow directives (applies ONLY to same line or immediately next line!).
	type lineAllow struct {
		ruleID string
		line   int
	}
	inlineAllows := make(map[string][]lineAllow)
	for _, p := range pairs {
		if p.Head == nil {
			continue
		}
		for _, d := range p.Head.Directives {
			if d.Kind == "allow" && d.Reason != "" {
				inlineAllows[p.Path] = append(inlineAllows[p.Path], lineAllow{
					ruleID: strings.ToUpper(d.RuleID),
					line:   d.Line,
				})
			}
		}
	}

	allowOnceRule, allowOnceSHA := parseAllowOnce(cmp.Or(opts.AllowOnce, os.Getenv("LOUP_ALLOW_ONCE")))
	stage := DetectStage(opts)
	effMode := effectiveVerifyMode(opts.Config, opts.Mode)
	disallowAllInline := stage == StageRelease && opts.Config.Verify.ZeroWaiversOnRelease
	matchedAllows := make(map[inlineAllowKey]bool)

	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		// Apply strict promotion ONLY when effective mode is "strict" (never clobbering --mode fast / StageLocal!).
		if effMode == "strict" && stage != StageLocal &&
			f.Severity == model.SevAdvisory && !f.AdvisoryOnly {
			f.Severity = model.SevBlocker
		}
		// Apply monorepo [[scopes]] per-path enforcement mode ("advisory" downgrades Tier B/C rules; never Tier A HardBlocker!).
		if scopeMode := matchScopeEnforcement(opts.Config.Scopes, f.File); scopeMode == "advisory" && !f.HardBlocker {
			f.Severity = model.SevAdvisory
		}

		// SECURITY P0-1 FIX: Tier A HardBlocker rules can NEVER be silenced via disabled_rules!
		if !f.HardBlocker && disabled[strings.ToUpper(f.RuleID)] {
			continue
		}
		if allowOnceRule != "" && strings.EqualFold(allowOnceRule, f.RuleID) &&
			allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
			f.OverriddenBy = "ci-allow-once"
			out = append(out, f)
			continue
		}
		// Inline // loup:allow works ONLY for Tier C rules (NOT Tier A HardBlocker or Tier B NoInlineWaiver!)
		// AND strictly within +/-1 line (unless zero_waivers_on_release is enabled on Stage 3)!
		if !f.HardBlocker && !f.NoInlineWaiver && !disallowAllInline && f.OverriddenBy == "" {
			ruleUpper := strings.ToUpper(f.RuleID)
			for _, la := range inlineAllows[f.File] {
				if la.ruleID == ruleUpper && (la.line == f.Line || la.line == f.Line-1) {
					f.OverriddenBy = "inline-advisory"
					matchedAllows[inlineAllowKey{file: f.File, line: la.line, ruleID: la.ruleID}] = true
					break
				}
			}
		}
		out = append(out, f)
	}
	// Ruff-RUF100-style stale inline waiver detection (skip on secondary partial passes; honor scopes & LOUP_ALLOW_ONCE!).
	if !opts.SkipUnusedAllow && !disabled["UNUSED_LOUP_ALLOW"] {
		for _, uf := range detectUnusedInlineAllows(pairs, matchedAllows, stage) {
			if scopeMode := matchScopeEnforcement(opts.Config.Scopes, uf.File); scopeMode == "advisory" {
				uf.Severity = model.SevAdvisory
			}
			if allowOnceRule != "" && strings.EqualFold(allowOnceRule, uf.RuleID) &&
				allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
				uf.OverriddenBy = "ci-allow-once"
			}
			out = append(out, uf)
		}
	}
	return out
}

func matchScopeEnforcement(scopes map[string]config.ScopeConfig, relPath string) string {
	if len(scopes) == 0 || relPath == "" {
		return ""
	}
	keys := make([]string, 0, len(scopes))
	for k := range scopes {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	matched := ""
	for _, k := range keys {
		sc := scopes[k]
		if len(sc.Paths) > 0 && rules.MatchAnyGlob(sc.Paths, relPath) {
			// Deterministic & fail-safe: "blocker" ALWAYS takes precedence over "advisory"!
			if sc.Enforcement == "blocker" {
				return "blocker"
			}
			if matched == "" {
				matched = sc.Enforcement
			}
		}
	}
	return matched
}

func parseAllowOnce(v string) (ruleID, sha string) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", ""
	}
	r, s, ok := strings.Cut(v, "@")
	s = strings.TrimSpace(s)
	if !ok || len(s) < 7 || !isHexString(s) {
		return "", ""
	}
	return strings.TrimSpace(r), strings.ToLower(s)
}

func isHexString(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func isSchemaPath(p string) bool {
	l := strings.ToLower(p)
	return strings.HasSuffix(l, ".sql") || strings.HasSuffix(l, ".prisma") ||
		strings.HasSuffix(l, ".proto") || strings.HasSuffix(l, ".graphql") ||
		strings.Contains(l, "openapi.")
}

// IsBinary reports whether a byte slice contains NUL bytes within its first 8 KB.
func IsBinary(b []byte) bool {
	return isBinary(b)
}

func isBinary(b []byte) bool {
	limit := min(len(b), 8000)
	for i := range limit {
		if b[i] == 0 {
			return true
		}
	}
	return false
}
