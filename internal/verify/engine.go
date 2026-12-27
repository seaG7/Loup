package verify

import (
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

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
	HeadRef     string // empty => Working Tree (or Staged Index when StagedOnly is true)
	StagedOnly  bool   // true => read exact stage-0 Git index blobs (`:0:<path>`), never disk working tree!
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
	HotspotScoreByFile  map[string]float64   // Optional analytics HotspotScore per file (passed by Layer 8)
	TrustedPolicyLoaded bool                 // true when caller already loaded Config from BaseRef (skips duplicate git show!)
	TrustedParserLoaded bool                 // true when caller already loaded parser from BaseRef (skips duplicate git ls-tree!)
	ExternalFindings     []model.Finding                 // Optional findings ingested via --ingest / opt-in [[adapters]] (assembled in Layer 8)
	SupersededRules      map[string][]string             // Built-in rule ID -> optional scope globs (empty = repo-wide) cleanly superseded by healthy adapters
	IngestScope          string                          // "" | "diff" (default) | "file" | "repo"
	DemotedAdvisoryRules []string                        // Optional explicit auto-demoted advisory rule IDs (never suppresses blockers!)
	IsMergeCommit        bool                            // True for multi-parent merge commits (guards PR_BLOAT_EXCEEDED)
	BaseFactsLookup      func(path string, baseBytes []byte) *astcore.FileFacts // Optional cache lookup (facts.cbor.zst) to skip re-parsing unchanged Base snapshots!
	BaseBundle           *BasePolicyBundle               // Optional pre-fetched BaseRef bundle (skips duplicate ls-tree/show calls!)
	PreloadedWorkingRaw  map[string][]byte               // Optional pre-read working-tree raw bytes (avoids 2x disk reads on Stop!)
}

// Report is the structured output of `loup check`.
type Report struct {
	BaseRef             string            `json:"base_ref"`
	HeadRef             string            `json:"head_ref"`
	Stage               ExecutionStage    `json:"stage,omitzero"`
	Profile             RepoProfile       `json:"profile,omitzero"`
	Risk                model.RiskSummary `json:"risk,omitzero"`
	BaselineMatched     int               `json:"baseline_matched,omitzero"`
	FilesChecked        int               `json:"files_checked"`
	Findings            []model.Finding   `json:"findings"`
	SuppressionPressure map[string]int    `json:"suppression_pressure,omitzero"`
	BlockerCount        int               `json:"blocker_count"`
	AdvisoryCount       int               `json:"advisory_count"`
	ExitCode            int               `json:"exit_code"`
	ActivePacks         []string          `json:"active_packs,omitzero"` // Seam S6 / Spec 12: BaseRef-active anti-slop packs
	ASTPairs            []FilePair        `json:"-"`                     // Reused by `loup review` to avoid double git-fetch + AST-parse!
	BaseRawByPath       map[string][]byte         `json:"-"` // Reused by `loup review` for behavioral deltas!
	HeadRawByPath       map[string][]byte         `json:"-"` // Reused by `loup review` for behavioral deltas!
	AddedLinesByPath    map[string]map[int]bool   `json:"-"` // Reused by GitHub PR Review formatter to guarantee zero HTTP 422!
	NumStatByFile       map[string]int            `json:"-"` // Reused by `cmdCheck`/`cmdCI`/`cmdReview` (avoids 2x git diff --numstat!)
	ParsedBaseFacts     map[string]*astcore.FileFacts `json:"-"` // Newly parsed `oid:` Base FileFacts for safe post-Run delta persistence!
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
	findings = append(findings, CheckChatbotResidue(relPath, added)...)
	findings = append(findings, checkSecretsInternalWithAdded(relPath, headNorm, added, true)...)
	findings = append(findings, checkSQLMigrationSafetyWithAdded(relPath, headNorm, added, sqlDialect, false)...)
	return findings, supp
}

// targetBlobSpec returns the git object spec (`:0:<path>` for --staged, `<HeadRef>:<path>` for commits)
// and true when target bytes MUST be fetched from Git rather than the disk working tree.
func targetBlobSpec(opts Options, relPath string) (string, bool) {
	if opts.StagedOnly {
		return ":0:" + filepath.ToSlash(relPath), true
	}
	if opts.HeadRef != "" {
		return opts.HeadRef + ":" + filepath.ToSlash(relPath), true
	}
	return "", false
}

func readTargetFileBytes(ctx context.Context, repo *gitrepo.Repo, opts Options, relPath string) ([]byte, error) {
	if opts.StagedOnly {
		return repo.ShowStagedFile(ctx, relPath)
	}
	if opts.HeadRef != "" {
		return repo.ShowFile(ctx, opts.HeadRef, relPath)
	}
	return repo.ReadWorkingFile(relPath)
}

// Run executes the Commit Integrity Gate on a repository diff.
func Run(ctx context.Context, repo *gitrepo.Repo, parser astcore.Parser, changes []gitrepo.FileChange, opts Options) (*Report, error) {
	headLabel := cmp.Or(opts.HeadRef, "WORKING_TREE")
	if opts.StagedOnly && opts.HeadRef == "" {
		headLabel = "STAGED_INDEX"
	}
	rep := &Report{
		BaseRef:             opts.BaseRef,
		HeadRef:             headLabel,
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
	// Skip pure CRLF/LF line-ending-only diffs on modified policy files (0 semantic byte change on Windows).
	rawPaths := make([]string, 0, len(changes)*2)
	touchedLoupTOML := false
	for _, ch := range changes {
		if ch.Kind == gitrepo.ChangeModified && ch.OldPath == "" && repo != nil && opts.BaseRef != "" && IsPolicyFile(ch.Path) {
			if baseB, bErr := repo.ShowFile(ctx, opts.BaseRef, ch.Path); bErr == nil && len(baseB) > 0 {
				headB, hErr := readTargetFileBytes(ctx, repo, opts, ch.Path)
				if hErr == nil && string(gitrepo.NormalizeLF(baseB)) == string(gitrepo.NormalizeLF(headB)) {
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
		if opts.BaseRef != "" {
			baseTOML, _ = repo.ShowFile(ctx, opts.BaseRef, config.DefaultFileName)
		}
		headTOML, _ = readTargetFileBytes(ctx, repo, opts, config.DefaultFileName)
	}
	rep.Findings = append(rep.Findings, CheckRuleTamperingWithTOML(rawPaths, baseTOML, headTOML, policyCfg.Verify.BaselinePath)...)

	// Filter by trusted include/exclude paths, vendored third-party paths, and archetype excludes,
	// while STILL running RULES_FILE_BACKDOOR, secrets & lockfile checks on excluded text files!
	// Skip binary/media/Unity serialized assets BEFORE git show / LCS so 1,000-file asset commits finish in <100ms!
	repoRoot := ""
	if repo != nil {
		repoRoot = repo.TopLevel
	}
	topo := config.DiscoverWorkspace(repoRoot)
	archKind := topo.Kind
	// SECURITY P0: Derive archetype exclude/vendored globs strictly from BaseRef markers (never untrusted working tree!).
	archExcludeGlobs := trustedArchetypeExcludeGlobs(ctx, repo, opts.BaseRef, topo)

	filtered := make([]gitrepo.FileChange, 0, len(changes))
	changedPaths := make([]string, 0, len(changes))
	var excludedTextChanges []gitrepo.FileChange
	for _, ch := range changes {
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
			}
			continue
		}
		filtered = append(filtered, ch)
		changedPaths = append(changedPaths, ch.Path)
	}
	// SECURITY P0 FIX: Unicode backdoor, secrets & Lockfile integrity NEVER get bypassed by exclude_paths,
	// batched in a single `git cat-file --batch` instead of N sequential `git show` forks!
	if len(excludedTextChanges) > 0 && repo != nil {
		var exSpecs []string
		for _, ch := range excludedTextChanges {
			if spec, ok := targetBlobSpec(opts, ch.Path); ok {
				exSpecs = append(exSpecs, spec)
			}
			if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
				exSpecs = append(exSpecs, opts.BaseRef+":"+filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path)))
			}
		}
		var exBlobs map[string][]byte
		if len(exSpecs) > 0 {
			exBlobs, _ = repo.BatchShowFiles(ctx, exSpecs)
		}
		for _, ch := range excludedTextChanges {
			var hb, bb []byte
			if spec, ok := targetBlobSpec(opts, ch.Path); ok {
				if exBlobs != nil {
					hb = exBlobs[spec]
				} else if opts.StagedOnly {
					hb, _ = repo.ShowStagedFile(ctx, ch.Path)
				} else {
					hb, _ = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
				}
			} else {
				hb, _ = repo.ReadWorkingFile(ch.Path)
			}
			if len(hb) == 0 || isBinaryForPath(ch.Path, hb) {
				continue
			}
			if f, ok := detectUnicodeBackdoorExcluded(ch.Path, string(hb), true); ok {
				rep.Findings = append(rep.Findings, f)
			}
			if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
				refPath := filepath.ToSlash(cmp.Or(ch.OldPath, ch.Path))
				if exBlobs != nil {
					bb = exBlobs[opts.BaseRef+":"+refPath]
				} else {
					bb, _ = repo.ShowFile(ctx, opts.BaseRef, refPath)
				}
			}
			rep.Findings = append(rep.Findings, CheckSecretsOnly(ch.Path, bb, hb)...)
			if isLockfileName(strings.ToLower(filepath.Base(ch.Path))) {
				rep.Findings = append(rep.Findings, CheckLockfileIntegrity(ch.Path, bb, hb)...)
			}
		}
	}
	rep.FilesChecked = len(filtered)

	// SECURITY P0 FIX: Load custom `.loup/languages/*.{toml,scm}` strictly from BaseRef!
	if !opts.TrustedParserLoaded {
		parser = loadTrustedParser(ctx, repo, opts.BaseRef, parser)
	}

	// Batch-load all BaseRef (and HeadRef / staged index `:0` when committed/staged) blobs in a SINGLE `git cat-file --batch -Z` call!
	var batchSpecs []string
	for _, ch := range filtered {
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			refPath := cmp.Or(ch.OldPath, ch.Path)
			batchSpecs = append(batchSpecs, opts.BaseRef+":"+filepath.ToSlash(refPath))
		}
		if ch.Kind != gitrepo.ChangeDeleted {
			if spec, ok := targetBlobSpec(opts, ch.Path); ok {
				batchSpecs = append(batchSpecs, spec)
			}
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
	removedLinesByPath := make(map[string]map[int]bool, len(filtered))
	var headFileBytes map[string][]byte
	if opts.HeadRef != "" || opts.StagedOnly {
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
	breakingExports := make(map[string]bool)
	schemaChanged := make(map[string]bool)

	type loadedChange struct {
		ch        gitrepo.FileChange
		baseBytes []byte
		headBytes []byte
		headNorm  string
	}
	loaded := make([]loadedChange, 0, len(filtered))

	// Phase 1: Batch-load working-tree files with ONE shared os.OpenRoot handle when reading live disk files.
	var workingRaw map[string][]byte
	if repo != nil && opts.HeadRef == "" && !opts.StagedOnly {
		var diskRels []string
		for _, ch := range filtered {
			if ch.Kind != gitrepo.ChangeDeleted {
				diskRels = append(diskRels, ch.Path)
			}
		}
		workingRaw = repo.ReadWorkingFiles(diskRels, 0)
	}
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
			if spec, ok := targetBlobSpec(opts, ch.Path); ok {
				if b, hit := batchBlobs[spec]; hit {
					headBytes = b
					headFileBytes[ch.Path] = b
				} else if batchBlobs == nil && repo != nil {
					var b []byte
					var err error
					if opts.StagedOnly {
						b, err = repo.ShowStagedFile(ctx, ch.Path)
					} else {
						b, err = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
					}
					if err == nil {
						headBytes = b
						headFileBytes[ch.Path] = b
					}
				}
			} else if b, hit := workingRaw[filepath.ToSlash(ch.Path)]; hit {
				headBytes = b
			} else if repo != nil {
				if b, err := repo.ReadWorkingFile(ch.Path); err == nil {
					headBytes = b
				}
			}
		} else {
			deletedFiles[ch.Path] = true
			if len(baseBytes) > 0 && !isBinaryForPath(ch.Path, baseBytes) {
				baseRawByPath[filepath.ToSlash(ch.Path)] = baseBytes
			}
		}

		headNorm := ""
		if len(headBytes) > 0 && !isBinaryForPath(ch.Path, headBytes) {
			normPath := filepath.ToSlash(ch.Path)
			if len(baseBytes) > 0 {
				baseRawByPath[normPath] = baseBytes
			}
			headRawByPath[normPath] = headBytes
			headNorm = strings.ReplaceAll(string(headBytes), "\r\n", "\n")
		}
		loaded = append(loaded, loadedChange{ch: ch, baseBytes: baseBytes, headBytes: headBytes, headNorm: headNorm})
	}

	// Parallel Phase 1b: compute LCS line diffs, changed CSTs, and Base/Head FileFacts misses across GOMAXPROCS!
	// FactsCache lookup (`opts.BaseFactsLookup`) is strictly read-only during parallel execution; newly parsed
	// Base entries are collected per-index and merged into `rep.ParsedBaseFacts` AFTER wg.Wait() (zero race!).
	repoFileByPath := make(map[string]*astcore.FileFacts, len(opts.RepoFiles))
	if opts.TrustedParserLoaded && !opts.StagedOnly && opts.HeadRef == "" {
		for _, rf := range opts.RepoFiles {
			if rf != nil {
				repoFileByPath[filepath.ToSlash(rf.Path)] = rf
			}
		}
	}
	type parFileOut struct {
		added         map[int]string
		removed       map[int]bool
		supported     bool
		baseFacts     *astcore.FileFacts
		headFacts     *astcore.FileFacts
		newBaseOIDKey string
	}
	parOuts := make([]parFileOut, len(loaded))
	var cstByPath map[string]*astcore.ParsedCST
	{
		var outerWG sync.WaitGroup
		outerWG.Add(1)
		go func() {
			defer outerWG.Done()
			cstByPath = parseChangedCSTs(headRawByPath)
		}()
		if len(loaded) > 0 {
			workers := max(1, min(runtime.GOMAXPROCS(0), len(loaded)))
			idxCh := make(chan int, len(loaded))
			for i := range loaded {
				idxCh <- i
			}
			close(idxCh)
			var wg sync.WaitGroup
			for range workers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range idxCh {
						lc := loaded[i]
						var po parFileOut
						if len(lc.headBytes) > 0 && lc.headNorm != "" {
							baseNorm := strings.ReplaceAll(string(lc.baseBytes), "\r\n", "\n")
							po.added, po.removed = diffAddedAndRemovedLines(baseNorm, lc.headNorm)
						}
						if _, ok := parser.Supports(lc.ch.Path); ok {
							po.supported = true
							if len(lc.baseBytes) > 0 {
								oldP := cmp.Or(lc.ch.OldPath, lc.ch.Path)
								if opts.TrustedParserLoaded && opts.BaseFactsLookup != nil {
									po.baseFacts = opts.BaseFactsLookup(oldP, lc.baseBytes)
								}
								if po.baseFacts == nil {
									if bf, pErr := parser.ParseFile(oldP, lc.baseBytes); pErr == nil && bf != nil {
										po.baseFacts = bf
										if opts.TrustedParserLoaded && len(lc.baseBytes) <= 2*1024*1024 {
											oid := gitBlobOIDVerify(lc.baseBytes)
											bf.BlobOID = oid
											po.newBaseOIDKey = graph.BlobCacheKey(oldP, oid)
										}
									}
								}
							}
							if len(lc.headBytes) > 0 {
								headLineCount := strings.Count(lc.headNorm, "\n") + 1
								if cachedHead := repoFileByPath[filepath.ToSlash(lc.ch.Path)]; cachedHead != nil && cachedHead.LineCount == headLineCount && (cachedHead.BlobOID != "" || len(cachedHead.ErrorSpans) == 0) {
									po.headFacts = cachedHead
								} else {
									po.headFacts, _ = parser.ParseFile(lc.ch.Path, lc.headBytes)
								}
							}
						}
						parOuts[i] = po
					}
				}()
			}
			wg.Wait()
		}
		outerWG.Wait()
	}
	defer releaseCSTMap(cstByPath)

	for i, lc := range loaded {
		po := parOuts[i]
		if po.added != nil {
			addedLinesByPath[lc.ch.Path] = po.added
		}
		if len(po.removed) > 0 {
			removedLinesByPath[lc.ch.Path] = po.removed
		}
		if po.newBaseOIDKey != "" && po.baseFacts != nil {
			if rep.ParsedBaseFacts == nil {
				rep.ParsedBaseFacts = make(map[string]*astcore.FileFacts)
			}
			rep.ParsedBaseFacts[po.newBaseOIDKey] = po.baseFacts
		}
	}

	// Phase 2: Run per-file checks reusing pre-parsed parallel CSTs & FileFacts!
	repoHasPostgres := detectRepoPostgres(opts.RepoFiles)
	for i, lc := range loaded {
		ch := lc.ch
		baseBytes := lc.baseBytes
		headBytes := lc.headBytes
		if len(headBytes) > 0 && !isBinaryForPath(ch.Path, headBytes) {
			headNorm := lc.headNorm
			added := addedLinesByPath[ch.Path]
			removed := removedLinesByPath[ch.Path]
			sharedCST := cstByPath[filepath.ToSlash(ch.Path)]
			tf, supp := checkTextFileWithAdded(ch.Path, headNorm, added)
			rep.Findings = append(rep.Findings, tf...)
			for k, v := range supp {
				rep.SuppressionPressure[k] += v
			}
			if genF := CheckGeneratedHandEdit(ch.Path, baseBytes, headBytes, changedPaths); genF != nil {
				rep.Findings = append(rep.Findings, *genF)
			}
			// Wave 4/14/19/24/26: diff-scoped silent error fallback (sink-weighted + Base-vs-Head gutted detection)
			baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
			rep.Findings = append(rep.Findings, checkSilentFallbacksWithContext(ch.Path, baseNorm, headNorm, added, removed, sharedCST)...)
			// Wave 24/26: high-signal deterministic AST precision checks (Go, Python, TS/JS, C#/Unity)
			rep.Findings = append(rep.Findings, checkGoASTPrecisionChecks(ch.Path, headNorm, added)...)
			rep.Findings = append(rep.Findings, checkPyAsyncHazards(ch.Path, headNorm, added, sharedCST)...)
			rep.Findings = append(rep.Findings, checkPyASTPrecisionChecks(ch.Path, headNorm, added, sharedCST)...)
			rep.Findings = append(rep.Findings, checkTSAndUnityPrecisionChecks(ch.Path, headNorm, added, sharedCST)...)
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

		if parOuts[i].supported {
			baseFacts := parOuts[i].baseFacts
			headFacts := parOuts[i].headFacts
			astPairs = append(astPairs, FilePair{
				Path:             ch.Path,
				Base:             baseFacts,
				Head:             headFacts,
				AddedLines:       addedLinesByPath[ch.Path],
				RemovedHeadLines: removedLinesByPath[ch.Path],
			})

			baseExp := make(map[string]astcore.SymbolDecl)
			if baseFacts != nil {
				for _, s := range baseFacts.Symbols {
					if s.Exported {
						baseExp[s.Kind+":"+s.ParentSym+":"+s.Name] = s
					}
				}
			}
			headExp := make(map[string]astcore.SymbolDecl)
			if headFacts != nil {
				for _, s := range headFacts.Symbols {
					if s.Exported {
						k := s.Kind + ":" + s.ParentSym + ":" + s.Name
						headExp[k] = s
						addedExportedSyms[s.Name] = true
						if prev, existed := baseExp[k]; !existed || prev.Signature != s.Signature {
							changedExports[ch.Path] = true
						}
					}
				}
			}
			for k, bs := range baseExp {
				if hs, ok := headExp[k]; !ok {
					deletedExportedSyms[bs.Name] = true
					changedExports[ch.Path] = true
					if !astcore.IsTestFile(ch.Path) {
						breakingExports[ch.Path] = true
					}
				} else if hs.Signature != bs.Signature {
					changedExports[ch.Path] = true
					// Exempt ONLY pure struct declarations (`Kind == "struct"`, e.g. adding fields);
					// interfaces, defined types, functions (even `func(<-chan struct{})`), methods, and classes remain breaking!
					if !astcore.IsTestFile(ch.Path) && bs.Kind != "struct" {
						breakingExports[ch.Path] = true
					}
				}
			}
			// Diff-delta deleted routes, SQL tables, and CLI flags for zero-FP doc drift checks!
			headRouteSet := make(map[string]bool)
			headRouteCanon := make(map[string]bool)
			headTableSet := make(map[string]bool)
			if headFacts != nil {
				for _, rt := range headFacts.Routes {
					rl := strings.ToLower(rt.Path)
					cl := canonicalizeRoutePath(rt.Path)
					headRouteSet[rl] = true
					headRouteCanon[cl] = true
					addedRoutes[rl] = true
					addedRoutes[cl] = true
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
					cl := canonicalizeRoutePath(rt.Path)
					if !headRouteSet[rl] && !headRouteCanon[cl] && len(rt.Path) >= 4 {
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
	for r := range deletedRoutes {
		if addedRoutes[r] || addedRoutes[canonicalizeRoutePath(r)] {
			delete(deletedRoutes, r)
		}
	}
	for tb := range addedTables {
		delete(deletedTables, tb)
	}
	for fl := range addedCLIFlags {
		delete(deletedCLIFlags, fl)
	}

	// Commit-wide AST Integrity, New-Test Quality Gate & Prod Reward-Hacking
	rep.Findings = append(rep.Findings, CheckASTIntegrity(astPairs, opts.RepoFiles...)...)
	// Wave 24: Signature drift vs paired test monkeypatch/mock arity
	rep.Findings = append(rep.Findings, CheckSignatureDriftVsTestMocks(repoRoot, astPairs, opts.RepoFiles, headRawByPath)...)
	// Wave 8: Algorithmic review v2 (CIRCULAR_DEP_INTRODUCED, PARTIAL_REFACTOR_BROKEN_CALLER, DEPRECATED_SYMBOL_USED, env & OpenAPI drift)
	rep.ASTPairs = astPairs
	rep.BaseRawByPath = baseRawByPath
	rep.HeadRawByPath = headRawByPath
	if len(addedLinesByPath) > 0 {
		rep.AddedLinesByPath = make(map[string]map[int]bool, len(addedLinesByPath))
		for rel, am := range addedLinesByPath {
			ls := make(map[int]bool, len(am))
			for ln := range am {
				ls[ln] = true
			}
			rep.AddedLinesByPath[filepath.ToSlash(rel)] = ls
		}
	}
	// In --ci / A..B commit-range / --staged mode, overlay target-ref changed files onto Graph so disk edits never leak!
	targetRef := opts.HeadRef
	if opts.StagedOnly && targetRef == "" {
		targetRef = ":0"
	}
	evalGraph := buildHeadRefOverlayGraph(repoRoot, targetRef, opts.Graph, astPairs)
	// Assign trusted BaseRef policyCfg and compute ExecutionStage BEFORE full-stack/PR checks so
	// StageLocal cleanly skips frontend scans (<150ms budget) and StageDraftPR downgrades accurately!
	opts.Config = policyCfg
	stage := DetectStage(opts)
	rep.Stage = stage
	// Gutted SILENT_ERROR_FALLBACK promotes to Blocker strictly on StagePR+ (keep Advisory on StageLocal/StageDraftPR).
	if stage == StageLocal || stage == StageDraftPR {
		for i := range rep.Findings {
			if rep.Findings[i].RuleID == "SILENT_ERROR_FALLBACK" && rep.Findings[i].Severity == model.SevBlocker {
				rep.Findings[i].Severity = model.SevAdvisory
			}
		}
	}
	rep.Findings = append(rep.Findings, CheckAlgorithmicReviewV2AtRef(ctx, repo, repoRoot, targetRef, astPairs, opts.RepoFiles, evalGraph)...)
	rep.Findings = append(rep.Findings, CheckEnvAndOpenAPIDrift(ctx, repo, targetRef, astPairs, opts.RepoFiles)...)
	rep.Findings = append(rep.Findings, CheckLockfileManifestDesync(ctx, repo, opts.BaseRef, changes, filtered, baseRawByPath, headRawByPath, opts.WorkingFiles)...)
	// Spec 13D: Cross-route authz middleware consistency & full-stack frontend/backend route contract drift
	rep.Findings = append(rep.Findings, CheckRouteMissingAuthz(astPairs, headRawByPath)...)
	if len(deletedRoutes) > 0 {
		rep.Findings = append(rep.Findings, CheckFullStackRouteDriftWithStaged(ctx, repo, opts.HeadRef, opts.StagedOnly, stage, deletedRoutes, astPairs, opts.RepoFiles, opts.WorkingFiles, headRawByPath)...)
	}
	// Wave 6/12: Active KB note link/symbol/wikilink integrity (diff-scoped on PRs unless opts.AllKB!)
	kbToCheck := opts.KBNotes
	if !opts.AllKB {
		kbToCheck = filterDiffRelevantKBNotes(opts.KBNotes, changedPaths, astPairs)
	}
	if len(kbToCheck) > 0 {
		var snapshotFiles []string
		if opts.StagedOnly && repo != nil {
			snapshotFiles, _ = repo.ListIndexFiles(ctx)
		} else if opts.HeadRef == "" && len(opts.WorkingFiles) > 0 {
			snapshotFiles = opts.WorkingFiles
		} else if repo != nil && opts.HeadRef == "" {
			snapshotFiles, _ = repo.ListWorkingFiles(ctx)
		} else if repo != nil && opts.HeadRef != "" {
			snapshotFiles, _ = repo.ListTreeFiles(ctx, opts.HeadRef, "")
		}
		kbRef := opts.HeadRef
		if opts.StagedOnly {
			kbRef = ":0"
		}
		rep.Findings = append(rep.Findings, checkKBIntegritySnapshot(ctx, repo, kbRef, parser, kbToCheck, opts.KBNotes, opts.RepoFiles, snapshotFiles, astPairs)...)
	}

	// Docs Integrity: DOC_SYMBOL_OR_PATH_DRIFT (files, exported symbols, diff-delta CLI flags, routes, SQL tables)
	if len(deletedFiles) > 0 || len(deletedExportedSyms) > 0 || len(deletedCLIFlags) > 0 || len(deletedRoutes) > 0 || len(deletedTables) > 0 {
		rep.Findings = append(rep.Findings, checkDocDrift(ctx, repo, targetRef, policyCfg.Docs.Sources, evalGraph, astPairs, opts.RepoFiles, opts.WorkingFiles, docDriftDelta{
			deletedFiles:  deletedFiles,
			deletedSyms:   deletedExportedSyms,
			deletedCLIs:   deletedCLIFlags,
			deletedRoutes: deletedRoutes,
			deletedTables: deletedTables,
		})...)
	}

	// Spec 12 Layers 2 & 3: Anti-AI-Slop universal code mechanics + opt-in UI/design-token checks (60d Kill Switch)!
	hasStrictCodeSlop := strings.EqualFold(strings.TrimSpace(policyCfg.Verify.Profile), "platform")
	for _, pk := range policyCfg.Verify.Packs {
		low := strings.ToLower(strings.TrimSpace(pk))
		if low == "code-slop-strict" {
			hasStrictCodeSlop = true
		}
	}
	rep.ActivePacks = slices.Clone(policyCfg.Verify.Packs)

	rep.Findings = append(rep.Findings, CheckCodeSlop(astPairs, headRawByPath, addedLinesByPath, cstByPath, hasStrictCodeSlop)...)

	// Declarative custom rules (.loup/rules/*.toml) + BaseRef opt-in Anti-AI-Slop packs (verify.packs):
	// loaded strictly from BaseRef; ejected user rules with matching canonical IDs override built-in pack rules!
	var trustedRules []model.RuleSpec
	if opts.BaseBundle != nil && opts.BaseBundle.Loaded && opts.BaseBundle.BaseRef == opts.BaseRef {
		trustedRules = opts.BaseBundle.CustomRules
	} else {
		trustedRules = loadTrustedCustomRules(ctx, repo, opts.BaseRef, opts.CustomRules)
	}
	effectiveRules := rules.ResolveActiveRulesWithPacks(policyCfg.Verify.Packs, trustedRules)
	if len(effectiveRules) > 0 {
		rep.Findings = append(rep.Findings, rules.Evaluate(effectiveRules, rules.EvalContext{
			Graph:            evalGraph,
			RepoFiles:        opts.RepoFiles,
			ChangedFiles:     changedPaths,
			ChangedExports:   changedExports,
			SchemaChanged:    schemaChanged,
			RawByPath:        headRawByPath,
			CSTByPath:        cstByPath,
			AddedLinesByPath: rep.AddedLinesByPath,
		})...)
	}

	// Spec 10 A5 + Wave 24: Diff-scoped AST-anchored memory staleness check (signature + semantic body hash!)
	rep.Findings = append(rep.Findings, CheckMemoryAnchorStalenessWithRaw(ctx, repo, targetRef, changedPaths, opts.RepoFiles, astPairs, headRawByPath)...)
	// Spec 10 C2: Diff-aware toolchain/CI config anti-tampering runs on RAW `changes` (never bypassed by exclude_paths!)
	// Populate base/head raw bytes for any excluded toolchain config file so CheckToolchainConfigTampering sees them.
	if repo != nil {
		for _, ch := range changes {
			p := filepath.ToSlash(ch.Path)
			if !IsToolchainConfigFile(p, policyCfg.Verify.ProtectedConfigs) {
				continue
			}
			if _, ok := baseRawByPath[p]; !ok && ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
				if b, err := repo.ShowFile(ctx, opts.BaseRef, cmp.Or(ch.OldPath, ch.Path)); err == nil && len(b) > 0 {
					baseRawByPath[p] = b
				}
			}
			if _, ok := headRawByPath[p]; !ok && ch.Kind != gitrepo.ChangeDeleted {
				hb, _ := readTargetFileBytes(ctx, repo, opts, ch.Path)
				if len(hb) > 0 {
					headRawByPath[p] = hb
				}
			}
		}
	}
	rep.Findings = append(rep.Findings, CheckToolchainConfigTampering(changes, baseRawByPath, headRawByPath, policyCfg)...)

	// Optional ast-grep structural rules (.loup/sg-rules/*.yml) — loaded from BaseRef and scanned against
	// HeadRef/working tree, strictly filtered to diff-added/modified lines so legacy files produce 0 noise!
	if repo != nil && len(changedPaths) > 0 {
		var sgRules map[string][]byte
		if opts.BaseBundle != nil && opts.BaseBundle.Loaded && opts.BaseBundle.BaseRef == opts.BaseRef {
			sgRules = opts.BaseBundle.AstGrepRules
		} else {
			sgRules = loadTrustedAstGrepRules(ctx, repo, opts.BaseRef)
		}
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

	// Compute deterministic Profile and 0..100 RiskScore BEFORE optional release mutation & finalization!
	var profile RepoProfile
	if opts.CI && opts.BaseRef != "" && repo != nil {
		profile = DetectProfileAtRef(ctx, repo, opts.BaseRef, repoRoot, opts.RepoFiles, policyCfg)
	} else {
		profile = DetectProfile(repoRoot, opts.RepoFiles, policyCfg)
	}
	mode := effectiveVerifyMode(policyCfg, opts.Mode)
	hasTestIntegrity := false
	for _, f := range rep.Findings {
		if f.Category == "test-integrity" && f.Severity == model.SevBlocker {
			hasTestIntegrity = true
			break
		}
	}
	var numStat map[string]int
	if repo != nil && stage != StageLocal {
		var knownUntracked []string
		for _, ch := range changes {
			if ch.Untracked {
				knownUntracked = append(knownUntracked, ch.Path)
			}
		}
		numStat = repo.DiffNumStatByFileWithUntracked(ctx, opts.BaseRef, targetRef, knownUntracked)
	}
	rep.NumStatByFile = numStat
	risk := graph.AssessDiffRisk(graph.RiskInput{
		Graph:                   evalGraph,
		RepoFiles:               opts.RepoFiles,
		ChangedFiles:            changedPaths,
		ContractChangedFiles:    breakingExports,
		NumStatByFile:           numStat,
		HasTestIntegrityFinding: hasTestIntegrity,
		Archetype:               archKind,
	})
	rep.Stage = stage
	rep.Profile = profile
	rep.Risk = risk
	prCfg := policyCfg
	inPREvent := os.Getenv("GITHUB_BASE_REF") != "" || os.Getenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME") != ""
	if prCfg.Verify.MaxBehavioralLOC > 0 && (opts.IsMergeCommit || (!inPREvent && opts.HeadRef != "" && repo != nil && repo.IsMergeCommit(ctx, opts.HeadRef))) {
		prCfg.Verify.MaxBehavioralLOC = 0
	}
	rep.Findings = append(rep.Findings, CheckPRHygiene(stage, prCfg, risk, evalGraph, astPairs, addedLinesByPath, numStat)...)

	// Spec 10 C1: Merge external Control Plane findings (--ingest / opt-in [[adapters]]) with diff-hunk filtering,
	// scope-aware crash-safe rule superseding, and severity-safe semantic dedup BEFORE stage/risk/baseline/finalization!
	if len(opts.ExternalFindings) > 0 || len(opts.SupersededRules) > 0 {
		rep.Findings = mergeExternalFindings(rep.Findings, opts.ExternalFindings, opts.SupersededRules, opts.IngestScope, rep.AddedLinesByPath, removedLinesByPath, changedPaths)
	}

	// Apply auto-demoted noisy advisories BEFORE Stage/Risk policy so:
	//   1. Original SevBlocker rules (including workflow-hygiene blockers downgraded on StageLocal) can NEVER be demoted!
	//   2. Auto-demoted advisories cannot be re-promoted to SevBlocker on StageMergeQueue/StageRelease!
	//   3. CI runs (opts.CI) never read local untracked .git/loup/advisory-demoted.json!
	var activeDemoted map[string]bool
	rep.Findings, activeDemoted = applyDemotedAdvisories(repo, opts.CI, opts.DemotedAdvisoryRules, rep.Findings)
	if len(activeDemoted) > 0 && len(opts.DemotedAdvisoryRules) == 0 {
		for id := range activeDemoted {
			opts.DemotedAdvisoryRules = append(opts.DemotedAdvisoryRules, id)
		}
		slices.Sort(opts.DemotedAdvisoryRules)
	}
	rep.Findings = applyStageAndRiskPolicy(rep.Findings, stage, mode, profile, risk)
	var baseBL *BaselineFile
	if opts.BaseBundle != nil && opts.BaseBundle.Loaded && opts.BaseBundle.BaseRef == opts.BaseRef {
		if opts.BaseBundle.BaselineFound {
			baseBL, _ = parseBaselineJSON(opts.BaseBundle.BaselineBytes)
		}
	} else {
		baseBL, _ = LoadBaselineFromRef(ctx, repo, opts.BaseRef, policyCfg.Verify.BaselinePath)
	}
	if baseBL != nil {
		lazyLoad := func(rel string) []byte {
			if repo == nil {
				return nil
			}
			b, _ := readTargetFileBytes(ctx, repo, opts, rel)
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
	rep.Findings = finalizeFindingsWithRaw(rep.Findings, astPairs, headRawByPath, addedLinesByPath, opts)
	attachBuiltInFixes(rep.Findings, headRawByPath)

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

// applyDemotedAdvisories suppresses locally auto-demoted noisy advisory rules (North Star §7).
// SECURITY INVARIANT: Runs BEFORE Stage/Risk downgrades, skips disk read in CI mode, and NEVER suppresses
// any SevBlocker, HardBlocker, NoInlineWaiver, External, Core Integrity, or Workflow-Hygiene Blocker rule!
func applyDemotedAdvisories(repo *gitrepo.Repo, ciMode bool, explicit []string, findings []model.Finding) ([]model.Finding, map[string]bool) {
	if len(findings) == 0 {
		return findings, nil
	}
	demoted := make(map[string]bool, len(explicit))
	for _, id := range explicit {
		if id != "" {
			demoted[id] = true
		}
	}
	if len(demoted) == 0 && !ciMode && repo != nil {
		for _, dir := range []string{
			repo.SharedCacheDir(),
			repo.CacheDir(),
		} {
			if dir == "" || dir == "loup" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, model.DemotedAdvisoriesFileName))
			if err != nil || len(raw) == 0 {
				continue
			}
			var doc model.DemotedAdvisories
			if json.Unmarshal(raw, &doc) == nil {
				for _, id := range doc.Rules {
					if id != "" {
						demoted[id] = true
					}
				}
				break
			}
		}
	}
	if len(demoted) == 0 {
		return findings, nil
	}
	kept := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Severity != model.SevAdvisory || f.HardBlocker || f.NoInlineWaiver || f.External ||
			isCoreIntegrityBlocker(f) || isWorkflowHygieneBlocker(f.RuleID) {
			kept = append(kept, f)
			continue
		}
		if demoted[f.RuleID] {
			continue
		}
		kept = append(kept, f)
	}
	return kept, demoted
}

// trustedArchetypeExcludeGlobs returns unit-scoped ExcludeGlobs/VendoredGlobs ONLY for game-engine
// units whose canonical project marker file already existed in BaseRef (preventing untrusted working-tree
// injection of `project.godot` or `ProjectSettings/ProjectVersion.txt` from disabling verification).
func trustedArchetypeExcludeGlobs(ctx context.Context, repo *gitrepo.Repo, baseRef string, arch config.WorkspaceTopology) []string {
	if repo == nil || baseRef == "" || len(arch.Units) == 0 {
		return nil
	}
	type unitCheck struct {
		unit    config.WorkspaceUnit
		markers []string
	}
	var checks []unitCheck
	var specs []string
	for _, u := range arch.Units {
		if len(u.ExcludeGlobs) == 0 && len(u.VendoredGlobs) == 0 {
			continue
		}
		var ms []string
		pfx := ""
		if u.Root != "" {
			pfx = u.Root + "/"
		}
		switch u.Kind {
		case config.ArchetypeUnity:
			ms = []string{pfx + "ProjectSettings/ProjectVersion.txt", pfx + "Packages/manifest.json"}
		case config.ArchetypeGodot:
			ms = []string{pfx + "project.godot"}
		default:
			continue
		}
		checks = append(checks, unitCheck{unit: u, markers: ms})
		for _, m := range ms {
			specs = append(specs, baseRef+":"+m)
		}
	}
	if len(specs) == 0 {
		return nil
	}
	blobs, err := repo.BatchShowFiles(ctx, specs)
	if err != nil {
		return nil
	}
	var out []string
	for _, uc := range checks {
		trusted := false
		for _, m := range uc.markers {
			if len(blobs[baseRef+":"+m]) > 0 {
				trusted = true
				break
			}
		}
		if trusted {
			out = append(out, uc.unit.ExcludeGlobs...)
			out = append(out, uc.unit.VendoredGlobs...)
		}
	}
	return out
}

// isNonCodeBinaryOrAssetPath returns true for binary media, compiled artifacts, and Unity serialized
// asset files (.meta, .prefab, .unity, .asset, .mat, etc.) that cannot contain source code, SQL, or lockfiles.
// Skipping them before git show / LCS prevents multi-minute stalls on 1,000-file Unity scene/asset commits.
func isNonCodeBinaryOrAssetPath(relPath string) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".meta", ".prefab", ".unity", ".asset", ".mat", ".anim", ".controller", ".overridecontroller",
		".rendertexture", ".lighting", ".cubemap", ".physicmaterial", ".physicsmaterial2d", ".flare",
		".fontsettings", ".guiskin", ".mixer", ".terrainlayer", ".terrain", ".brush", ".mask", ".playable",
		".signal", ".spriteatlas", ".shadervariants", ".mesh", ".raw", ".r16", ".dds", ".ktx", ".ktx2", ".astc",
		".bank", ".fsb", ".bytes",
		".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tga", ".psd", ".tif", ".tiff", ".webp", ".ico", ".exr", ".hdr",
		".mp3", ".wav", ".ogg", ".flac", ".aif", ".aiff", ".mp4", ".mov", ".avi", ".webm",
		".fbx", ".obj", ".blend", ".dae", ".3ds", ".glb", ".gltf",
		".ttf", ".otf", ".woff", ".woff2", ".eot",
		".zip", ".gz", ".tar", ".tgz", ".7z", ".rar", ".bz2", ".xz", ".pdf",
		".dll", ".so", ".dylib", ".exe", ".a", ".lib", ".bin", ".dat", ".pak", ".bundle", ".pyc", ".pyo", ".class", ".jar", ".wasm",
		".sqlite", ".sqlite3", ".db", ".parquet", ".arrow", ".npy", ".npz", ".pkl", ".pt", ".onnx":
		return true
	}
	return false
}

func gitBlobOIDVerify(raw []byte) string {
	h := sha1.New()
	_, _ = h.Write([]byte("blob "))
	_, _ = h.Write([]byte(strconv.Itoa(len(raw))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
