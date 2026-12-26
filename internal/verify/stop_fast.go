package verify

import (
	"cmp"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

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
	rawPaths := make([]string, 0, len(changes)*2)
	touchedLoupTOML := false
	for _, ch := range changes {
		if ch.Kind == gitrepo.ChangeModified && ch.OldPath == "" && repo != nil && IsPolicyFile(ch.Path) {
			if baseB, bErr := repo.ShowFile(ctx, rep.BaseRef, ch.Path); bErr == nil && len(baseB) > 0 {
				if headB, hErr := repo.ReadWorkingFile(ch.Path); hErr == nil && string(gitrepo.NormalizeLF(baseB)) == string(gitrepo.NormalizeLF(headB)) {
					continue
				}
			}
		}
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
		baseTOML, _ = repo.ShowFile(ctx, rep.BaseRef, config.DefaultFileName)
		headTOML, _ = repo.ReadWorkingFile(config.DefaultFileName)
	}
	rep.Findings = append(rep.Findings, CheckRuleTamperingWithTOML(rawPaths, baseTOML, headTOML, policyCfg.Verify.BaselinePath)...)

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
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			batchSpecs = append(batchSpecs, rep.BaseRef+":"+filepath.ToSlash(refPath))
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
			if !filteredSet[ch.Path] && IsToolchainConfigFile(ch.Path, policyCfg.Verify.ProtectedConfigs) {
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

	var batchBlobs map[string][]byte
	if repo != nil && len(batchSpecs) > 0 {
		if b, err := repo.BatchShowFiles(ctx, batchSpecs); err == nil {
			batchBlobs = b
		}
	}

	for _, ch := range excludedTextChanges {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
		hb, err := repo.ReadWorkingFile(ch.Path)
		if err != nil || len(hb) == 0 || isBinaryForPath(ch.Path, hb) {
			continue
		}
		if f, ok := detectUnicodeBackdoorExcluded(ch.Path, string(hb), true); ok {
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
			headRawByPath[ch.Path], _ = repo.ReadWorkingFile(ch.Path)
		}
	}

	type stopASTJob struct {
		idx       int
		path      string
		baseBytes []byte
		headBytes []byte
	}
	var astJobs []stopASTJob

	for _, ch := range filtered {
		if ctx.Err() != nil {
			return rep, ctx.Err()
		}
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
			headBytes, _ = repo.ReadWorkingFile(ch.Path)
		}
		baseRawByPath[ch.Path] = baseBytes
		headRawByPath[ch.Path] = headBytes

		if ch.Kind != gitrepo.ChangeDeleted {
			rep.Findings = append(rep.Findings, CheckPackageLifecycleScripts(ch.Path, baseBytes, headBytes)...)
		}

		// Lean single-pass Stop text checks: ONE LCS diffAddedLines, zero duplicate lockfile/chatbot emissions,
		// zero unpooled CST fallback parsing or Advisory-only checks dropped by StageLocal!
		if ch.Kind != gitrepo.ChangeDeleted && len(headBytes) > 0 && !isBinaryForPath(ch.Path, headBytes) {
			textFindings, supp := checkStopTextFast(ch.Path, baseBytes, headBytes, policyCfg.Verify.SQLDialect)
			rep.Findings = append(rep.Findings, textFindings...)
			for k, v := range supp {
				rep.SuppressionPressure[k] += v
			}
			if f := CheckGeneratedHandEdit(ch.Path, baseBytes, headBytes, changedPaths); f != nil {
				rep.Findings = append(rep.Findings, *f)
			}
		} else if isLockfileName(strings.ToLower(filepath.Base(ch.Path))) {
			rep.Findings = append(rep.Findings, CheckLockfileIntegrity(ch.Path, baseBytes, headBytes)...)
		}

		// Collect AST anti-cheat parse jobs to run in parallel via lightweight ParseFileLight!
		if parser != nil {
			if _, ok := parser.Supports(ch.Path); ok && (len(baseBytes) > 0 || len(headBytes) > 0) {
				astJobs = append(astJobs, stopASTJob{
					idx:       len(astJobs),
					path:      ch.Path,
					baseBytes: baseBytes,
					headBytes: headBytes,
				})
			}
		}
	}

	if len(astJobs) > 0 && ctx.Err() == nil {
		parsedPairs := make([]FilePair, len(astJobs))
		workers := max(1, min(runtime.GOMAXPROCS(0), len(astJobs)))
		jobCh := make(chan stopASTJob, len(astJobs))
		for _, j := range astJobs {
			jobCh <- j
		}
		close(jobCh)
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobCh {
					if ctx.Err() != nil {
						return
					}
					var bf, hf *astcore.FileFacts
					if len(j.baseBytes) > 0 {
						bf, _ = astcore.ParseFileLight(parser, j.path, j.baseBytes)
					}
					if len(j.headBytes) > 0 {
						hf, _ = astcore.ParseFileLight(parser, j.path, j.headBytes)
					}
					if bf != nil || hf != nil {
						var added map[int]string
						var removed map[int]bool
						if len(j.baseBytes) > 0 && len(j.headBytes) > 0 {
							baseNorm := strings.ReplaceAll(string(j.baseBytes), "\r\n", "\n")
							headNorm := strings.ReplaceAll(string(j.headBytes), "\r\n", "\n")
							added = diffAddedLines(baseNorm, headNorm)
							removed = diffRemovedHeadLines(baseNorm, headNorm)
						}
						parsedPairs[j.idx] = FilePair{
							Path:             j.path,
							Base:             bf,
							Head:             hf,
							AddedLines:       added,
							RemovedHeadLines: removed,
						}
					}
				}
			}()
		}
		wg.Wait()
		for _, p := range parsedPairs {
			if p.Path != "" {
				astPairs = append(astPairs, p)
			}
		}
	}

	if ctx.Err() != nil {
		return rep, ctx.Err()
	}
	// Toolchain config anti-tampering on RAW unfiltered changes (so exclude_paths never bypasses CI/linter protection!)
	if protectToolchain {
		rep.Findings = append(rep.Findings, CheckToolchainConfigTampering(changes, baseRawByPath, headRawByPath, policyCfg)...)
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

// checkStopTextFast executes ONE LCS diffAddedLines pass and only Blocker-eligible text/secret/SQL/lockfile checks
// for the latency-critical Stop hook (avoiding duplicate emissions and unpooled CST fallback parsing).
func checkStopTextFast(relPath string, baseBytes, headBytes []byte, sqlDialect string) ([]model.Finding, map[string]int) {
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	added := diffAddedLines(baseNorm, headNorm)
	findings, supp := checkTextFileWithAdded(relPath, headNorm, added)
	if isLockfileName(strings.ToLower(filepath.Base(relPath))) {
		findings = append(findings, CheckLockfileIntegrity(relPath, baseBytes, headBytes)...)
	}
	findings = append(findings, CheckChatbotResidue(relPath, added)...)
	findings = append(findings, checkSecretsInternalWithAdded(relPath, headNorm, added, true)...)
	findings = append(findings, checkSQLMigrationSafetyWithAdded(relPath, headNorm, added, sqlDialect, false)...)
	return findings, supp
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
