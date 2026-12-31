package verify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

const stopBaselineCacheFile = "head-baseline.json"

type cachedStopBaseline struct {
	HeadSHA  string        `json:"head_sha"`
	Path     string        `json:"path"`
	Exists   bool          `json:"exists"`
	Baseline *BaselineFile `json:"baseline,omitempty"`
}

// RunStopDiffOnly executes strictly diff-only, O(changed_files), EFPR < 1% integrity checks
// for the interactive `loup hook stop` contour (North Star §4: ZERO full-repo indexing, ZERO CSR graph,
// ZERO heuristic complexity/health/taint/UI-slop/orphan/clone checks).
// Graph-based checks (DAG boundary_deny, broken callers, circular deps, KB drift) run in pre-commit/check/ci.
func RunStopDiffOnly(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, changes []gitrepo.FileChange, opts Options) (*Report, error) {
	rep := &Report{
		BaseRef:             cmp.Or(opts.BaseRef, "HEAD"),
		HeadRef:             "WORKING_TREE",
		SuppressionPressure: make(map[string]int),
	}
	if len(changes) == 0 || ctx.Err() != nil {
		return rep, ctx.Err()
	}

	policyCfg := opts.Config
	if !opts.TrustedPolicyLoaded {
		policyCfg = loadTrustedPolicyConfig(ctx, repo, rep.BaseRef, opts.Config)
	}

	// 1. Policy tampering on RAW unfiltered changes (before ExcludePaths!).
	rep.Findings = append(rep.Findings, CheckRuleTamperingInRepo(ctx, repo, changes, rep.BaseRef, "", false, policyCfg.Verify.BaselinePath)...)

	// 2. Filter by binary/asset skip + trusted Include/Exclude + lazy game-engine archetype excludes
	// (only invokes DiscoverWorkspace/BatchShowFiles when at least one non-binary changed path matches
	// a Unity/Godot candidate exclude glob, keeping Stop p95 fast on regular code edits!).
	var archExcludeGlobs []string
	if repo != nil && hasPotentialGameEngineExcludeCandidate(changes) {
		archExcludeGlobs = trustedArchetypeExcludeGlobs(ctx, repo, rep.BaseRef, config.DiscoverWorkspace(repo.TopLevel))
	}

	filtered := make([]gitrepo.FileChange, 0, len(changes))
	changedPaths := make([]string, 0, len(changes))
	var excludedTextChanges []gitrepo.FileChange
	var batchSpecs []string
	hasAnyDirtyTest := false
	for _, ch := range changes {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		if isNonCodeBinaryOrAssetPath(ch.Path) && (ch.OldPath == "" || isNonCodeBinaryOrAssetPath(ch.OldPath)) {
			continue
		}
		negatedByUser := rules.HasNegationMatch(policyCfg.Git.ExcludePaths, ch.Path)
		excluded := (len(policyCfg.Git.IncludePaths) > 0 && !rules.MatchAnyGlob(policyCfg.Git.IncludePaths, ch.Path)) ||
			(len(policyCfg.Git.ExcludePaths) > 0 && rules.MatchAnyGlob(policyCfg.Git.ExcludePaths, ch.Path)) ||
			(!negatedByUser && config.IsVendoredPath(ch.Path)) ||
			(!negatedByUser && len(archExcludeGlobs) > 0 && rules.MatchAnyGlob(archExcludeGlobs, ch.Path))
		if excluded {
			if ch.Kind != gitrepo.ChangeDeleted && repo != nil {
				if opts.SkipVerifiedPaths[filepath.ToSlash(ch.Path)] {
					continue
				}
				excludedTextChanges = append(excludedTextChanges, ch)
				if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
					refPath := cmp.Or(ch.OldPath, ch.Path)
					batchSpecs = append(batchSpecs, rep.BaseRef+":"+filepath.ToSlash(refPath))
				}
			}
			continue
		}
		filtered = append(filtered, ch)
		changedPaths = append(changedPaths, ch.Path)
		normP := filepath.ToSlash(ch.Path)
		if astcore.IsTestFile(normP) || astcore.IsTestHelperFile(normP) || strings.HasSuffix(strings.ToLower(normP), ".rs") {
			hasAnyDirtyTest = true
		}
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && !opts.SkipVerifiedPaths[normP] {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			batchSpecs = append(batchSpecs, rep.BaseRef+":"+filepath.ToSlash(refPath))
		}
	}
	// When any dirty test file is present, also include skipped AST files in batchSpecs (hitting head-blobs/
	// in 0 git forks) so CheckASTIntegrity gets complete cross-file astPairs via oid-cache/ with 0 re-parsing!
	if hasAnyDirtyTest && parser != nil && len(opts.SkipVerifiedPaths) > 0 {
		specSet := make(map[string]bool, len(batchSpecs))
		for _, s := range batchSpecs {
			specSet[s] = true
		}
		for _, ch := range filtered {
			normP := filepath.ToSlash(ch.Path)
			if !opts.SkipVerifiedPaths[normP] || ch.Kind == gitrepo.ChangeAdded || ch.Untracked {
				continue
			}
			if _, ok := parser.Supports(ch.Path); !ok {
				continue
			}
			refPath := cmp.Or(ch.OldPath, ch.Path)
			spec := rep.BaseRef + ":" + filepath.ToSlash(refPath)
			if !specSet[spec] {
				specSet[spec] = true
				batchSpecs = append(batchSpecs, spec)
			}
		}
	}
	rep.FilesChecked = len(filtered)
	if ctx.Err() != nil {
		return rep, ctx.Err()
	}

	// 3. Batch-load all BaseRef blobs in ONE git cat-file --batch call (for filtered files, excluded text files, and excluded toolchain configs).
	protectToolchain := policyCfg.Verify.ProtectLinterConfigs == nil || *policyCfg.Verify.ProtectLinterConfigs
	var excludedToolchain []gitrepo.FileChange
	if protectToolchain {
		filteredSet := make(map[string]bool, len(filtered))
		for _, ch := range filtered {
			filteredSet[ch.Path] = true
		}
		specSet := make(map[string]bool, len(batchSpecs))
		for _, s := range batchSpecs {
			specSet[s] = true
		}
		for _, ch := range changes {
			if !filteredSet[ch.Path] && !opts.SkipVerifiedPaths[filepath.ToSlash(ch.Path)] && IsToolchainConfigFile(ch.Path, policyCfg.Verify.ProtectedConfigs) {
				excludedToolchain = append(excludedToolchain, ch)
				if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
					refPath := cmp.Or(ch.OldPath, ch.Path)
					spec := rep.BaseRef + ":" + filepath.ToSlash(refPath)
					if !specSet[spec] {
						specSet[spec] = true
						batchSpecs = append(batchSpecs, spec)
					}
				}
			}
		}
	}

	// 3b. Load BaseRef blobs: probe `<cacheDir>/head-blobs/` first when BaseRef == HEAD && CurrentSHA != ""
	// so 2nd+ Stop turns on the same commit pay 0 `git cat-file --batch` spawns!
	var batchBlobs map[string][]byte
	if repo != nil && len(batchSpecs) > 0 {
		batchBlobs = loadStopBaseBlobsCached(ctx, repo, rep.BaseRef, opts.CurrentSHA, batchSpecs)
	}

	// Pre-load working-tree bytes ONCE (reusing PreloadedWorkingRaw from ComputeStopCleanFingerprint when available!).
	workingRaw := opts.PreloadedWorkingRaw
	if workingRaw == nil && repo != nil {
		var diskRels []string
		for _, ch := range excludedTextChanges {
			if ch.Kind != gitrepo.ChangeDeleted {
				diskRels = append(diskRels, ch.Path)
			}
		}
		for _, ch := range excludedToolchain {
			if ch.Kind != gitrepo.ChangeDeleted {
				diskRels = append(diskRels, ch.Path)
			}
		}
		for _, ch := range filtered {
			if ch.Kind != gitrepo.ChangeDeleted {
				diskRels = append(diskRels, ch.Path)
			}
		}
		workingRaw = repo.ReadWorkingFiles(diskRels, 0)
	}
	readWorking := func(rel string) []byte {
		if b, ok := workingRaw[filepath.ToSlash(rel)]; ok {
			return b
		}
		if repo == nil {
			return nil
		}
		b, _ := repo.ReadWorkingFile(rel)
		return b
	}

	for _, ch := range excludedTextChanges {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		hb := readWorking(ch.Path)
		if len(hb) == 0 || isBinaryForPath(ch.Path, hb) {
			continue
		}
		if f, ok := detectUnicodeBackdoorWithConfig(ch.Path, string(hb), true, policyCfg); ok {
			rep.Findings = append(rep.Findings, f)
		}
		var bb []byte
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			spec := rep.BaseRef + ":" + filepath.ToSlash(refPath)
			if batchBlobs != nil {
				bb = batchBlobs[spec]
			} else {
				bb, _ = repo.ShowFile(ctx, rep.BaseRef, refPath)
			}
		}
		rep.Findings = append(rep.Findings, CheckSecretsOnly(ch.Path, bb, hb)...)
		if isLockfileName(strings.ToLower(filepath.Base(ch.Path))) {
			rep.Findings = append(rep.Findings, CheckLockfileIntegrity(ch.Path, bb, hb)...)
		}
	}

	var astPairs []FilePair
	baseRawByPath := make(map[string][]byte, len(filtered)+len(excludedToolchain))
	headRawByPath := make(map[string][]byte, len(filtered)+len(excludedToolchain))

	for _, ch := range excludedToolchain {
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			spec := rep.BaseRef + ":" + filepath.ToSlash(refPath)
			if b, ok := batchBlobs[spec]; ok {
				baseRawByPath[ch.Path] = b
			} else if batchBlobs == nil && repo != nil {
				baseRawByPath[ch.Path], _ = repo.ShowFile(ctx, rep.BaseRef, refPath)
			}
		}
		if ch.Kind != gitrepo.ChangeDeleted && repo != nil {
			headRawByPath[ch.Path] = readWorking(ch.Path)
		}
	}

	// Collect all filtered file work items and execute ONE LCS + text checks + ParseFileLight in parallel!
	type stopWorkItem struct {
		ch          gitrepo.FileChange
		baseBytes   []byte
		headBytes   []byte
		isTextHead  bool
		isAST       bool
		skippedOnly bool // true => unchanged dirty file included solely for complete cross-file astPairs via oid-cache
	}
	const (
		stopMaxNonTestASTBytes = 256 * 1024
		stopMaxTestASTBytes    = 1024 * 1024
	)
	items := make([]stopWorkItem, 0, len(filtered))
	var toolchainChanges []gitrepo.FileChange
	for _, ch := range filtered {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		normPath := filepath.ToSlash(ch.Path)
		if opts.SkipVerifiedPaths[normPath] {
			// Still run O(1) path-level generated-file check so reverting a companion `.proto`/schema
			// can NEVER bypass GENERATED_FILE_HAND_EDITED on an unchanged generated file!
			// Lazily load baseBytes ONLY if the O(1) probe triggers (preserves generator version-header bump exemption!).
			var hb, bb []byte
			if ch.Kind != gitrepo.ChangeDeleted {
				hb = readWorking(ch.Path)
				if len(hb) > 0 && !isBinaryForPath(ch.Path, hb) {
					if f := CheckGeneratedHandEdit(ch.Path, nil, hb, changedPaths); f != nil {
						if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && repo != nil {
							refPath := cmp.Or(ch.OldPath, ch.Path)
							spec := rep.BaseRef + ":" + filepath.ToSlash(refPath)
							if b, ok := batchBlobs[spec]; ok {
								bb = b
							} else if loaded := loadStopBaseBlobsCached(ctx, repo, rep.BaseRef, opts.CurrentSHA, []string{spec}); loaded != nil {
								bb = loaded[spec]
							} else {
								bb, _ = repo.ShowFile(ctx, rep.BaseRef, refPath)
							}
						}
						if f2 := CheckGeneratedHandEdit(ch.Path, bb, hb, changedPaths); f2 != nil {
							rep.Findings = append(rep.Findings, *f2)
						}
					}
				}
			}
			// If any dirty test exists in the working tree, keep complete cross-file astPairs by loading
			// Base/Head FileFacts from <SharedCacheDir>/oid-cache/ (0 re-parsing on steady-state turns!).
			if hasAnyDirtyTest && parser != nil {
				if _, ok := parser.Supports(ch.Path); ok {
					if bb == nil && ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
						refPath := cmp.Or(ch.OldPath, ch.Path)
						spec := rep.BaseRef + ":" + filepath.ToSlash(refPath)
						if b, ok := batchBlobs[spec]; ok {
							bb = b
						} else if batchBlobs == nil && repo != nil {
							bb, _ = repo.ShowFile(ctx, rep.BaseRef, refPath)
						}
					}
					maxAST := stopMaxNonTestASTBytes
					if astcore.IsTestFile(normPath) || astcore.IsTestHelperFile(normPath) {
						maxAST = stopMaxTestASTBytes
					}
					if (len(bb) > 0 || len(hb) > 0) && len(bb) <= maxAST && len(hb) <= maxAST {
						items = append(items, stopWorkItem{
							ch:          ch,
							baseBytes:   bb,
							headBytes:   hb,
							isAST:       true,
							skippedOnly: true,
						})
					}
				}
			}
			continue
		}
		toolchainChanges = append(toolchainChanges, ch)
		var baseBytes, headBytes []byte
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			spec := rep.BaseRef + ":" + filepath.ToSlash(refPath)
			if b, ok := batchBlobs[spec]; ok {
				baseBytes = b
			} else if batchBlobs == nil && repo != nil {
				baseBytes, _ = repo.ShowFile(ctx, rep.BaseRef, refPath)
			}
		}
		if ch.Kind != gitrepo.ChangeDeleted && repo != nil {
			headBytes = readWorking(ch.Path)
		}
		baseRawByPath[ch.Path] = baseBytes
		headRawByPath[ch.Path] = headBytes

		if ch.Kind != gitrepo.ChangeDeleted {
			rep.Findings = append(rep.Findings, CheckPackageLifecycleScripts(ch.Path, baseBytes, headBytes)...)
		}
		isTextHead := ch.Kind != gitrepo.ChangeDeleted && len(headBytes) > 0 && !isBinaryForPath(ch.Path, headBytes)
		if !isTextHead && isLockfileName(strings.ToLower(filepath.Base(ch.Path))) {
			rep.Findings = append(rep.Findings, CheckLockfileIntegrity(ch.Path, baseBytes, headBytes)...)
		}
		isAST := false
		if parser != nil {
			if _, ok := parser.Supports(ch.Path); ok && (len(baseBytes) > 0 || len(headBytes) > 0) {
				maxAST := stopMaxNonTestASTBytes
				if astcore.IsTestFile(normPath) || astcore.IsTestHelperFile(normPath) {
					maxAST = stopMaxTestASTBytes
				}
				if len(baseBytes) <= maxAST && len(headBytes) <= maxAST {
					isAST = true
				}
			}
		}
		if isTextHead || isAST {
			items = append(items, stopWorkItem{
				ch:         ch,
				baseBytes:  baseBytes,
				headBytes:  headBytes,
				isTextHead: isTextHead,
				isAST:      isAST,
			})
		}
	}

	repoHasPostgres := detectRepoPostgres(opts.RepoFiles) || detectRepoPostgresFromRoot(repo)
	oidCacheDir := ""
	parserSpec := ""
	if repo != nil && parser != nil {
		if base := cmp.Or(repo.SharedCacheDir(), repo.CacheDir()); base != "" {
			oidCacheDir = filepath.Join(base, stopOIDFactsDirName)
			parserSpec = astcore.ParserSpecHash(parser)
		}
	}
	var oidWrites atomic.Int32
	if len(items) > 0 && ctx.Err() == nil {
		type stopWorkOut struct {
			findings []model.Finding
			supp     map[string]int
			pair     FilePair
		}
		outs := make([]stopWorkOut, len(items))
		workers := max(1, min(runtime.GOMAXPROCS(0), len(items)))
		idxCh := make(chan int, len(items))
		for i := range items {
			idxCh <- i
		}
		close(idxCh)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range idxCh {
					if ctx.Err() != nil {
						return
					}
					it := items[i]
					var o stopWorkOut
					var added map[int]string
					var removed map[int]bool
					var headNorm string
					if !it.skippedOnly && (it.isTextHead || (it.isAST && len(it.baseBytes) > 0 && len(it.headBytes) > 0)) {
						headNorm = strings.ReplaceAll(string(it.headBytes), "\r\n", "\n")
						baseNorm := strings.ReplaceAll(string(it.baseBytes), "\r\n", "\n")
						added, removed = diffAddedAndRemovedLines(baseNorm, headNorm)
					}
					if it.isTextHead && !it.skippedOnly {
						o.findings, o.supp = checkStopTextFastWithAdded(it.ch.Path, it.baseBytes, it.headBytes, headNorm, added, policyCfg.Verify.SQLDialect, repoHasPostgres)
						if f := CheckGeneratedHandEdit(it.ch.Path, it.baseBytes, it.headBytes, changedPaths); f != nil {
							o.findings = append(o.findings, *f)
						}
					}
					if it.isAST {
						var bf, hf *astcore.FileFacts
						if len(it.baseBytes) > 0 {
							bf = parseFileLightCached(ctx, parser, oidCacheDir, parserSpec, it.ch.Path, it.baseBytes, &oidWrites)
						}
						if len(it.headBytes) > 0 {
							hf = parseFileLightCached(ctx, parser, oidCacheDir, parserSpec, it.ch.Path, it.headBytes, &oidWrites)
						}
						if bf != nil || hf != nil {
							pairAdded := added
							if it.skippedOnly && pairAdded == nil {
								// Non-nil empty map signals diff-hunk filtering with 0 overlapping hunks so
								// checkTestHelperSabotage never re-fires on already-verified unchanged helpers!
								pairAdded = map[int]string{}
							}
							o.pair = FilePair{
								Path:             it.ch.Path,
								Base:             bf,
								Head:             hf,
								AddedLines:       pairAdded,
								RemovedHeadLines: removed,
							}
						}
					}
					outs[i] = o
				}
			}()
		}
		wg.Wait()
		for _, o := range outs {
			rep.Findings = append(rep.Findings, o.findings...)
			for k, v := range o.supp {
				rep.SuppressionPressure[k] += v
			}
			if o.pair.Path != "" {
				astPairs = append(astPairs, o.pair)
			}
		}
	}

	if ctx.Err() != nil {
		return rep, ctx.Err()
	}
	// Toolchain config anti-tampering on non-skipped changes (including excluded toolchain configs so exclude_paths never bypasses CI/linter protection!)
	if protectToolchain {
		tcChanges := append(toolchainChanges, excludedToolchain...)
		if len(tcChanges) > 0 {
			rep.Findings = append(rep.Findings, CheckToolchainConfigTampering(tcChanges, baseRawByPath, headRawByPath, policyCfg)...)
		}
	}
	if len(astPairs) > 0 {
		rep.Findings = append(rep.Findings, CheckASTIntegrity(astPairs)...)
	}
	if len(rep.Findings) == 0 {
		rep.Stage = StageLocal
		rep.Profile = ProfileProduct
		rep.ExitCode = model.ExitOK
		return rep, nil
	}

	// 4. Apply cached HEAD baseline (with AST enclosing-symbol facts!) + StageLocal overrides + deterministic autofix attachments
	rep.Stage = StageLocal
	rep.Profile = ProfileProduct
	rep.Findings = applyStageAndRiskPolicy(rep.Findings, StageLocal, "fast", ProfileProduct, model.RiskSummary{})
	if baseSnap := loadStopBaselineCached(ctx, repo, opts.CurrentSHA, rep.BaseRef, policyCfg.Verify.BaselinePath); baseSnap != nil {
		factsByPath := make(map[string]*astcore.FileFacts, len(astPairs))
		for _, pair := range astPairs {
			if pair.Head != nil {
				factsByPath[filepath.ToSlash(pair.Path)] = pair.Head
			}
		}
		lazyLoad := func(rel string) []byte {
			if repo == nil {
				return nil
			}
			b, _ := repo.ReadWorkingFile(rel)
			return b
		}
		rep.Findings, rep.BaselineMatched = ApplyBaselineWithFacts(rep.Findings, headRawByPath, factsByPath, baseSnap, lazyLoad)
	}
	opts.Stage = string(StageLocal)
	opts.Config = policyCfg
	opts.SkipUnusedAllow = true
	rep.Findings = finalizeFindingsWithRaw(rep.Findings, astPairs, headRawByPath, nil, opts)
	attachBuiltInFixes(rep.Findings, headRawByPath)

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

// checkStopTextFast executes ONE LCS diffAddedLines pass and only Blocker-eligible text/secret/SQL/lockfile checks.
func checkStopTextFast(relPath string, baseBytes, headBytes []byte, sqlDialect string) ([]model.Finding, map[string]int) {
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	added := diffAddedLines(baseNorm, headNorm)
	return checkStopTextFastWithAdded(relPath, baseBytes, headBytes, headNorm, added, sqlDialect, false)
}

func checkStopTextFastWithAdded(relPath string, baseBytes, headBytes []byte, headNorm string, added map[int]string, sqlDialect string, repoHasPostgres bool) ([]model.Finding, map[string]int) {
	findings, supp := checkTextFileWithAdded(relPath, headNorm, added)
	if isLockfileName(strings.ToLower(filepath.Base(relPath))) {
		findings = append(findings, CheckLockfileIntegrity(relPath, baseBytes, headBytes)...)
	}
	findings = append(findings, CheckChatbotResidue(relPath, added)...)
	findings = append(findings, checkStopProdStubsWithAdded(relPath, headNorm, added)...)
	findings = append(findings, checkSecretsInternalWithAdded(relPath, headNorm, added, true)...)
	findings = append(findings, CheckGitHubActionsSecurityWithAdded(relPath, headNorm, added)...)
	findings = append(findings, checkSQLMigrationSafetyWithAdded(relPath, headNorm, added, sqlDialect, repoHasPostgres)...)
	return findings, supp
}

func checkStopProdStubsWithAdded(relPath, headNorm string, added map[int]string) []model.Finding {
	if len(added) == 0 || astcore.IsTestFile(relPath) || astcore.IsTestHelperFile(relPath) || isSlopTestOrFixture(relPath) || isDocOrConfigPath(relPath) {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	isHash := isHashCommentExt(ext)
	isRust := ext == ".rs"
	var headLines []string
	if ext == ".py" || ext == ".pyi" {
		headLines = strings.Split(headNorm, "\n")
	}
	lineNums := make([]int, 0, len(added))
	for ln := range added {
		lineNums = append(lineNums, ln)
	}
	slices.Sort(lineNums)
	var out []model.Finding
	for _, ln := range lineNums {
		line := added[ln]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if len(headLines) > 0 && isPyAbstractNotImplemented(relPath, headLines, ln, trimmed) {
			continue
		}
		matched := false
		for _, loc := range prodStubRe.FindAllStringIndex(line, -1) {
			if !isByteInsideQuotesOrCommentForLang(line, loc[0], isHash, isRust) {
				matched = true
				break
			}
		}
		if !matched && (ext == ".kt" || ext == ".kts") {
			for _, loc := range kotlinTodoRe.FindAllStringIndex(line, -1) {
				if !isByteInsideQuotesOrCommentForLang(line, loc[0], false, false) {
					matched = true
					break
				}
			}
		}
		if matched {
			out = append(out, model.Finding{
				RuleID:   "PROD_STUB_PLACEHOLDER",
				Category: "prod-integrity",
				Severity: model.SevBlocker,
				File:     relPath,
				Line:     ln,
				Message:  fmt.Sprintf("Unimplemented stub/placeholder added in production code (%s:%d)", relPath, ln),
				FixHint:  "Implement the missing production behavior instead of leaving a NotImplementedError / panic(\"todo\") stub.",
			})
		}
	}
	return out
}

// detectRepoPostgresFromRoot performs a fast bounded (<1ms, zero git forks) check of root manifests
// so RunStopDiffOnly knows whether Postgres-specific SQL migration rules apply even without a full graph.
func detectRepoPostgresFromRoot(repo *gitrepo.Repo) bool {
	if repo == nil || repo.TopLevel == "" {
		return false
	}
	checkFile := func(rel string, needles []string) bool {
		b, err := repo.ReadWorkingFile(rel)
		if err != nil || len(b) == 0 {
			return false
		}
		if len(b) > 32*1024 {
			b = b[:32*1024]
		}
		low := strings.ToLower(string(b))
		for _, n := range needles {
			if strings.Contains(low, n) {
				return true
			}
		}
		return false
	}
	if checkFile("go.mod", []string{"github.com/jackc/pgx", "github.com/lib/pq", "gorm.io/driver/postgres"}) {
		return true
	}
	if checkFile("package.json", []string{`"pg"`, `"postgres"`, `"@neondatabase/serverless"`, `"@vercel/postgres"`, `"pg-promise"`}) {
		return true
	}
	if checkFile("pyproject.toml", []string{"psycopg", "asyncpg", "postgresql"}) ||
		checkFile("requirements.txt", []string{"psycopg", "asyncpg"}) ||
		checkFile("prisma/schema.prisma", []string{`"postgresql"`, `"postgres"`}) {
		return true
	}
	return false
}

const (
	stopHeadBlobsDirName  = "head-blobs"
	stopOIDFactsDirName   = "oid-cache"
	stopMaxCachedBlobSize = 2 * 1024 * 1024 // 2 MiB max cached HEAD blob
	stopMaxOIDWrites      = 16              // Cap inline cache writes per Stop turn (prevents Defender bursts)
)

func parseFileLightCached(ctx context.Context, parser astcore.Parser, oidDir, parserSpec, relPath string, content []byte, writes *atomic.Int32) *astcore.FileFacts {
	if parser == nil || len(content) == 0 {
		return nil
	}
	var cachePath string
	if oidDir != "" {
		h := sha256.New()
		fmt.Fprintf(h, "light-v1-s%d|", model.CacheSchemaVersion)
		h.Write([]byte(parserSpec))
		h.Write([]byte("|"))
		h.Write([]byte(filepath.ToSlash(relPath)))
		h.Write([]byte("|"))
		h.Write(content)
		cachePath = filepath.Join(oidDir, hex.EncodeToString(h.Sum(nil))[:24]+".cbor")
		if raw, err := os.ReadFile(cachePath); err == nil && len(raw) > 0 {
			var ff astcore.FileFacts
			if cbor.Unmarshal(raw, &ff) == nil && ff.Path != "" && ff.SchemaVersion == model.CacheSchemaVersion {
				return &ff
			}
		}
	}
	ff, err := astcore.ParseFileLight(parser, relPath, content)
	if err != nil || ff == nil {
		return nil
	}
	if ff.SchemaVersion == 0 {
		ff.SchemaVersion = model.CacheSchemaVersion
	}
	if cachePath != "" && ctx.Err() == nil && writes != nil && writes.Add(1) <= stopMaxOIDWrites {
		if raw, mErr := cbor.Marshal(ff); mErr == nil && len(raw) > 0 {
			_ = os.MkdirAll(oidDir, 0o700)
			_ = model.AtomicWriteFile(cachePath, raw, 0o600)
		}
	}
	return ff
}

var (
	stopBlobDecPool = sync.Pool{
		New: func() any {
			d, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(8*1024*1024), zstd.WithDecoderConcurrency(1))
			if err != nil {
				return nil
			}
			return d
		},
	}
	stopBlobEncPool = sync.Pool{
		New: func() any {
			e, err := zstd.NewWriter(nil, zstd.WithLowerEncoderMem(true), zstd.WithEncoderConcurrency(1))
			if err != nil {
				return nil
			}
			return e
		},
	}
)

// loadStopBaseBlobsCached resolves BaseRef blobs from `<cacheDir>/head-blobs/<headSHA[:12]>-<sha256(rel)>.zst`
// strictly when baseRef == "HEAD" && len(headSHA) >= 12, fetching ONLY cache misses via BatchShowFiles
// and atomically persisting hits (0 `git cat-file` forks on 2nd+ Stop turns on the same commit!).
func loadStopBaseBlobsCached(ctx context.Context, repo *gitrepo.Repo, baseRef, headSHA string, specs []string) map[string][]byte {
	if repo == nil || len(specs) == 0 {
		return nil
	}
	cacheDir := repo.CacheDir()
	canCache := baseRef == "HEAD" && len(headSHA) >= 12 && cacheDir != ""
	if !canCache {
		b, err := repo.BatchShowFiles(ctx, specs)
		if err != nil {
			return nil
		}
		return b
	}
	prefix := headSHA[:12]
	blobDir := filepath.Join(cacheDir, stopHeadBlobsDirName)
	out := make(map[string][]byte, len(specs))
	var misses []string
	var missRels []string

	for _, spec := range specs {
		rel, ok := strings.CutPrefix(spec, "HEAD:")
		if !ok || rel == "" {
			misses = append(misses, spec)
			missRels = append(missRels, "")
			continue
		}
		normRel := filepath.ToSlash(rel)
		sum := sha256.Sum256([]byte(normRel))
		key := prefix + "-" + hex.EncodeToString(sum[:])[:16]
		absentPath := filepath.Join(blobDir, key+".absent")
		if _, err := os.Stat(absentPath); err == nil {
			continue
		}
		dataPath := filepath.Join(blobDir, key+".zst")
		if comp, err := os.ReadFile(dataPath); err == nil && len(comp) > 0 {
			if dec, ok := stopBlobDecPool.Get().(*zstd.Decoder); ok && dec != nil {
				raw, decErr := dec.DecodeAll(comp, nil)
				stopBlobDecPool.Put(dec)
				if decErr == nil {
					out[spec] = raw
					continue
				}
			}
		}
		misses = append(misses, spec)
		missRels = append(missRels, normRel)
	}

	if len(misses) == 0 {
		return out
	}
	fetched, err := repo.BatchShowFiles(ctx, misses)
	if err != nil {
		// Fail-closed: NEVER return partial `out` missing `misses` (callers only fall back to ShowFile
		// when batchBlobs == nil!). Returning nil forces exact per-file ShowFile fallback or ctx abort.
		return nil
	}
	if ctx.Err() == nil {
		_ = os.MkdirAll(blobDir, 0o700)
		// Bound inline stale-SHA pruning inside Stop to <= 8 deletes per turn so Windows Defender
		// never stalls a Stop hook right after a commit!
		keepPrefix := prefix + "-"
		if entries, rErr := os.ReadDir(blobDir); rErr == nil {
			pruned := 0
			for _, e := range entries {
				if pruned >= 8 {
					break
				}
				if !e.IsDir() && !strings.HasPrefix(e.Name(), keepPrefix) {
					_ = os.Remove(filepath.Join(blobDir, e.Name()))
					pruned++
				}
			}
		}
	}
	const maxInlineBlobWritesPerStop = 8
	written := 0
	for i, spec := range misses {
		raw := fetched[spec]
		if len(raw) > 0 {
			out[spec] = raw
		}
		normRel := missRels[i]
		if normRel == "" || ctx.Err() != nil || written >= maxInlineBlobWritesPerStop {
			continue
		}
		sum := sha256.Sum256([]byte(normRel))
		key := prefix + "-" + hex.EncodeToString(sum[:])[:16]
		if len(raw) == 0 {
			if model.AtomicWriteFile(filepath.Join(blobDir, key+".absent"), []byte("0"), 0o600) == nil {
				written++
			}
		} else if len(raw) <= stopMaxCachedBlobSize {
			if enc, ok := stopBlobEncPool.Get().(*zstd.Encoder); ok && enc != nil {
				comp := enc.EncodeAll(raw, make([]byte, 0, len(raw)/3))
				stopBlobEncPool.Put(enc)
				if model.AtomicWriteFile(filepath.Join(blobDir, key+".zst"), comp, 0o600) == nil {
					written++
				}
			}
		}
	}
	return out
}

func loadStopBaselineCached(ctx context.Context, repo *gitrepo.Repo, headSHA, baseRef, baselinePath string) *BaselineFile {
	if repo == nil || baselinePath == "" {
		return nil
	}
	cacheDir := repo.CacheDir()
	cachePath := ""
	canCache := cacheDir != "" && len(headSHA) >= 8 && (baseRef == "HEAD" || baseRef == headSHA)
	if canCache {
		cachePath = filepath.Join(cacheDir, stopBaselineCacheFile)
		if raw, err := os.ReadFile(cachePath); err == nil {
			var c cachedStopBaseline
			if json.Unmarshal(raw, &c) == nil && c.HeadSHA == headSHA && c.Path == baselinePath {
				if !c.Exists {
					return nil
				}
				return c.Baseline
			}
		}
	}
	b, _ := LoadBaselineFromRef(ctx, repo, baseRef, baselinePath)
	if canCache && ctx.Err() == nil {
		_ = os.MkdirAll(cacheDir, 0o700)
		if raw, err := json.Marshal(cachedStopBaseline{
			HeadSHA:  headSHA,
			Path:     baselinePath,
			Exists:   b != nil,
			Baseline: b,
		}); err == nil {
			_ = model.AtomicWriteFile(cachePath, raw, 0o600)
		}
	}
	return b
}

// hasPotentialGameEngineExcludeCandidate reports in O(len(changes)) (0 disk / 0 git calls) whether any
// non-binary changed path looks like a Unity/Godot excluded/vendored directory so Stop skips
// DiscoverWorkspace + trustedArchetypeExcludeGlobs on normal source edits.
func hasPotentialGameEngineExcludeCandidate(changes []gitrepo.FileChange) bool {
	for _, ch := range changes {
		if isNonCodeBinaryOrAssetPath(ch.Path) {
			continue
		}
		l := "/" + strings.ToLower(filepath.ToSlash(ch.Path))
		for _, seg := range []string{
			"/library/", "/temp/", "/obj/", "/logs/", "/projectsettings/", "/usersettings/",
			"/packages/", "/assets/plugins/", "/assets/thirdparty/", "/assets/textmesh pro/",
			"/assets/streamingassets/", "/assets/addressableassetsdata/", "/.godot/", "/addons/",
		} {
			if strings.Contains(l, seg) {
				return true
			}
		}
	}
	return false
}
