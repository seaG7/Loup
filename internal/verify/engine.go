package verify

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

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
	AllowOnce   string // LOUP_ALLOW_ONCE=<RULE_ID>@<COMMIT_SHA> (out-of-band CI override)
	CurrentSHA  string
	Config      config.Config
	CustomRules []model.RuleSpec
	Graph       *graph.Graph
	RepoFiles   []*astcore.FileFacts // enables cross-file TEST_LITERAL_LEAKED_TO_PROD & helper lookup!
	KBNotes     []model.KBNote       // active/archival KB notes for KB_BROKEN_* & KB_SIGNATURE_CHANGED checks
	Mutate      bool                 // optional diff-scoped micro-mutation check (routed through finalizeFindings!)
	MutateCmd   string               // optional CLI override for --mutate test command
}

// Report is the structured output of `loup check`.
type Report struct {
	BaseRef             string          `json:"base_ref"`
	HeadRef             string          `json:"head_ref"`
	FilesChecked        int             `json:"files_checked"`
	Findings            []model.Finding `json:"findings"`
	SuppressionPressure map[string]int  `json:"suppression_pressure,omitzero"`
	BlockerCount        int             `json:"blocker_count"`
	AdvisoryCount       int             `json:"advisory_count"`
	ExitCode            int             `json:"exit_code"`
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
	policyCfg := loadTrustedPolicyConfig(ctx, repo, opts.BaseRef, opts.Config)

	// 2. Run RULE_TAMPERING_IN_CODE_COMMIT on RAW UNFILTERED changes (including OldPath for git mv!) BEFORE ExcludePaths!
	rawPaths := make([]string, 0, len(changes)*2)
	for _, ch := range changes {
		rawPaths = append(rawPaths, ch.Path)
		if ch.OldPath != "" {
			rawPaths = append(rawPaths, ch.OldPath)
		}
	}
	rep.Findings = append(rep.Findings, CheckRuleTampering(rawPaths)...)

	// Filter by trusted include/exclude paths, while STILL running RULES_FILE_BACKDOOR on excluded text files!
	filtered := make([]gitrepo.FileChange, 0, len(changes))
	changedPaths := make([]string, 0, len(changes))
	for _, ch := range changes {
		excluded := (len(policyCfg.Git.IncludePaths) > 0 && !rules.MatchAnyGlob(policyCfg.Git.IncludePaths, ch.Path)) ||
			(len(policyCfg.Git.ExcludePaths) > 0 && rules.MatchAnyGlob(policyCfg.Git.ExcludePaths, ch.Path))
		if excluded {
			// SECURITY P0 FIX: Unicode backdoor & Lockfile integrity NEVER get bypassed by exclude_paths!
			if ch.Kind != gitrepo.ChangeDeleted {
				var hb, bb []byte
				if opts.HeadRef == "" {
					hb, _ = repo.ReadWorkingFile(ch.Path)
				} else {
					hb, _ = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
				}
				if len(hb) > 0 && !isBinary(hb) {
					if f, ok := detectUnicodeBackdoor(ch.Path, string(hb)); ok {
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
	parser = loadTrustedParser(ctx, repo, opts.BaseRef, parser)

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
			tf, supp := CheckTextFile(ch.Path, baseBytes, headBytes)
			rep.Findings = append(rep.Findings, tf...)
			for k, v := range supp {
				rep.SuppressionPressure[k] += v
			}
			if genF := CheckGeneratedHandEdit(ch.Path, baseBytes, headBytes, changedPaths); genF != nil {
				rep.Findings = append(rep.Findings, *genF)
			}
			// Wave 4: diff-scoped silent error fallback detector (production code only)
			rep.Findings = append(rep.Findings, CheckSilentFallbacks(ch.Path, baseBytes, headBytes)...)
			// Wave 4: 100% offline lockfile hash/URL integrity guard
			rep.Findings = append(rep.Findings, CheckLockfileIntegrity(ch.Path, baseBytes, headBytes)...)
			// Wave 8: Raw secrets (HardBlocker), suppression spike, and SQL migration safety
			rep.Findings = append(rep.Findings, CheckSecretsAndSuppressionSpike(ch.Path, baseBytes, headBytes)...)
			rep.Findings = append(rep.Findings, CheckSQLMigrationSafety(ch.Path, baseBytes, headBytes, policyCfg.Verify.SQLDialect, repoHasPostgres)...)
			// Wave 4: opt-in slopsquatting registry 404 check (strictly disabled when offline / LOUP_OFFLINE=1!)
			if policyCfg.Verify.PhantomPackageCheck && !policyCfg.IsOffline() {
				rep.Findings = append(rep.Findings, CheckPhantomPackages(ctx, ch.Path, baseBytes, headBytes, policyCfg.IsOffline(), nil, DefaultRegistryEndpoints())...)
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
	repoRoot := ""
	if repo != nil {
		repoRoot = repo.TopLevel
	}
	rep.Findings = append(rep.Findings, CheckAlgorithmicReviewV2(repoRoot, astPairs, opts.RepoFiles, opts.Graph)...)
	rep.Findings = append(rep.Findings, CheckEnvAndOpenAPIDrift(ctx, repo, opts.HeadRef, astPairs, opts.RepoFiles)...)
	// Wave 6: Active KB note link/symbol/wikilink integrity & signature-change advisories (snapshot-accurate!)
	if len(opts.KBNotes) > 0 {
		var snapshotFiles []string
		if repo != nil && opts.HeadRef == "" {
			snapshotFiles, _ = repo.ListWorkingFiles(ctx)
		} else if repo != nil && opts.HeadRef != "" {
			snapshotFiles, _ = repo.ListTreeFiles(ctx, opts.HeadRef, "")
		}
		rep.Findings = append(rep.Findings, checkKBIntegritySnapshot(ctx, repo, opts.HeadRef, parser, opts.KBNotes, opts.RepoFiles, snapshotFiles, astPairs)...)
	}

	// Docs Integrity: DOC_SYMBOL_OR_PATH_DRIFT (files, exported symbols, diff-delta CLI flags, routes, SQL tables)
	if len(deletedFiles) > 0 || len(deletedExportedSyms) > 0 || len(deletedCLIFlags) > 0 || len(deletedRoutes) > 0 || len(deletedTables) > 0 {
		rep.Findings = append(rep.Findings, checkDocDrift(ctx, repo, opts.HeadRef, policyCfg.Docs.Sources, opts.Graph, docDriftDelta{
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
			ChangedFiles:   changedPaths,
			ChangedExports: changedExports,
			SchemaChanged:  schemaChanged,
		})...)
	}

	// Optional ast-grep structural rules (.loup/sg-rules/*.yml) — loaded from BaseRef and scanned against HeadRef/working tree!
	if repo != nil && len(changedPaths) > 0 {
		sgRules := loadTrustedAstGrepRules(ctx, repo, opts.BaseRef)
		if len(sgRules) > 0 {
			if sgFindings, sgErr := rules.RunAstGrepTrusted(ctx, repo.TopLevel, sgRules, headFileBytes, changedPaths, opts.CI); sgErr != nil {
				return nil, sgErr
			} else if len(sgFindings) > 0 {
				rep.Findings = append(rep.Findings, sgFindings...)
			}
		}
	}

	// Optional diff-scoped micro-mutation check — runs BEFORE finalizeFindings so trusted BaseRef config,
	// `strict` mode, `scopes`, `disabled_rules`, `// loup:allow`, and `LOUP_ALLOW_ONCE` all apply uniformly!
	if opts.Mutate && repo != nil && len(filtered) > 0 {
		var overrideCmd []string
		rawCmd := cmp.Or(strings.TrimSpace(opts.MutateCmd), strings.TrimSpace(policyCfg.Verify.MutateCmd))
		if rawCmd != "" {
			overrideCmd = splitShellArgs(rawCmd)
		}
		mutFindings, mErr := RunDiffMutations(ctx, repo, filtered, MutateOptions{
			BaseRef: opts.BaseRef,
			HeadRef: opts.HeadRef,
			TestCmd: overrideCmd,
		})
		if mErr != nil {
			return nil, mErr
		}
		if len(mutFindings) > 0 {
			rep.Findings = append(rep.Findings, mutFindings...)
		}
	}

	opts.Config = policyCfg
	rep.Findings = finalizeFindings(rep.Findings, astPairs, opts)

	slices.SortFunc(rep.Findings, func(a, b model.Finding) int {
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

// loadTrustedPolicyConfig reads loup.toml from BaseRef so an AI commit cannot self-disable Loup!
// SECURITY P0 FIX: When BaseRef has NO loup.toml (zero-config repo), return safe config.Default() — NEVER untrusted HEAD loup.toml!
func loadTrustedPolicyConfig(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback config.Config) config.Config {
	if repo == nil || baseRef == "" {
		return fallback
	}
	raw, err := repo.ShowFile(ctx, baseRef, config.DefaultFileName)
	if err != nil || len(raw) == 0 {
		def := config.Default()
		config.NormalizeAndApplyEnv(&def)
		return def
	}
	baseCfg := config.Default()
	if err := toml.Unmarshal(raw, &baseCfg); err != nil {
		def := config.Default()
		config.NormalizeAndApplyEnv(&def)
		return def
	}
	config.NormalizeAndApplyEnv(&baseCfg)
	return baseCfg
}

// loadTrustedParser loads `.loup/languages/*.{toml,scm}` strictly from BaseRef so an AI commit
// cannot inject or modify a language spec to blind `verify.Run`!
func loadTrustedParser(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback astcore.Parser) astcore.Parser {
	if repo == nil || baseRef == "" {
		return fallback
	}
	treeFiles, err := repo.ListTreeFiles(ctx, baseRef, astcore.CustomLangsDir)
	if err != nil || len(treeFiles) == 0 {
		return astcore.NewParser()
	}
	var specs []string
	for _, rel := range treeFiles {
		l := strings.ToLower(rel)
		if strings.HasSuffix(l, ".toml") || strings.HasSuffix(l, ".scm") {
			specs = append(specs, baseRef+":"+rel)
		}
	}
	blobs, bErr := repo.BatchShowFiles(ctx, specs)
	tomlBlobs := make(map[string][]byte)
	scmBlobs := make(map[string][]byte)
	for _, rel := range treeFiles {
		l := strings.ToLower(rel)
		if !strings.HasSuffix(l, ".toml") && !strings.HasSuffix(l, ".scm") {
			continue
		}
		var raw []byte
		if bErr == nil && blobs != nil {
			raw = blobs[baseRef+":"+rel]
		} else {
			raw, _ = repo.ShowFile(ctx, baseRef, rel)
		}
		if len(raw) == 0 {
			continue
		}
		if strings.HasSuffix(l, ".toml") {
			tomlBlobs[rel] = raw
		} else {
			scmBlobs[rel] = raw
		}
	}
	return astcore.NewParserFromBlobs(tomlBlobs, scmBlobs)
}

// loadTrustedAstGrepRules reads .loup/sg-rules/*.yml from BaseRef (never untrusted HEAD!).
func loadTrustedAstGrepRules(ctx context.Context, repo *gitrepo.Repo, baseRef string) map[string][]byte {
	if repo == nil || baseRef == "" {
		return nil
	}
	treeFiles, err := repo.ListTreeFiles(ctx, baseRef, rules.AstGrepDir)
	if err != nil || len(treeFiles) == 0 {
		return nil
	}
	var specs []string
	var ymls []string
	for _, rel := range treeFiles {
		l := strings.ToLower(rel)
		if strings.HasSuffix(l, ".yml") || strings.HasSuffix(l, ".yaml") {
			ymls = append(ymls, rel)
			specs = append(specs, baseRef+":"+rel)
		}
	}
	blobs, bErr := repo.BatchShowFiles(ctx, specs)
	out := make(map[string][]byte, len(ymls))
	for _, rel := range ymls {
		var raw []byte
		if bErr == nil && blobs != nil {
			raw = blobs[baseRef+":"+rel]
		} else {
			raw, _ = repo.ShowFile(ctx, baseRef, rel)
		}
		if len(raw) > 0 {
			out[rel] = raw
		}
	}
	return out
}

// loadTrustedCustomRules loads .loup/rules/*.toml from BaseRef when present so an AI cannot delete/weaken
// custom architectural rules inside the same commit that violates them.
func loadTrustedCustomRules(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback []model.RuleSpec) []model.RuleSpec {
	if repo == nil || baseRef == "" {
		return fallback
	}
	treeFiles, err := repo.ListTreeFiles(ctx, baseRef, rules.RulesDir)
	if err != nil || len(treeFiles) == 0 {
		return fallback
	}
	var specs []string
	var tomls []string
	for _, rel := range treeFiles {
		if strings.HasSuffix(strings.ToLower(rel), ".toml") {
			tomls = append(tomls, rel)
			specs = append(specs, baseRef+":"+rel)
		}
	}
	blobs, bErr := repo.BatchShowFiles(ctx, specs)
	var loaded []model.RuleSpec
	for _, rel := range tomls {
		var raw []byte
		if bErr == nil && blobs != nil {
			raw = blobs[baseRef+":"+rel]
		} else {
			raw, _ = repo.ShowFile(ctx, baseRef, rel)
		}
		if len(raw) == 0 {
			continue
		}
		if parsed, pErr := rules.ParseBytes(rel, raw); pErr == nil {
			loaded = append(loaded, parsed...)
		}
	}
	if len(loaded) == 0 {
		return fallback
	}
	return loaded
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

	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		// Apply verify.blockers = "strict": promote non-overridden advisory findings to blocker
		// UNLESS marked AdvisoryOnly (e.g. KB_SIGNATURE_CHANGED, cognitive complexity).
		if opts.Config.Verify.Blockers == "strict" && f.Severity == model.SevAdvisory && !f.AdvisoryOnly {
			f.Severity = model.SevBlocker
		}
		// Apply monorepo [[scopes]] per-path enforcement mode ("advisory" downgrades non-HardBlocker rules).
		if scopeMode := matchScopeEnforcement(opts.Config.Scopes, f.File); scopeMode == "advisory" && !f.HardBlocker {
			f.Severity = model.SevAdvisory
		}

		// SECURITY P0-1 FIX: HardBlocker rules can NEVER be silenced via disabled_rules!
		if !f.HardBlocker && disabled[strings.ToUpper(f.RuleID)] {
			continue
		}
		if allowOnceRule != "" && strings.EqualFold(allowOnceRule, f.RuleID) &&
			allowOnceSHA != "" && opts.CurrentSHA != "" && strings.HasPrefix(opts.CurrentSHA, allowOnceSHA) {
			f.OverriddenBy = "ci-allow-once"
			out = append(out, f)
			continue
		}
		// Inline // loup:allow works ONLY for non-HardBlocker rules AND strictly within +/-1 line!
		if !f.HardBlocker {
			ruleUpper := strings.ToUpper(f.RuleID)
			for _, la := range inlineAllows[f.File] {
				if la.ruleID == ruleUpper && (la.line == f.Line || la.line == f.Line-1) {
					f.OverriddenBy = "inline-advisory"
					break
				}
			}
		}
		out = append(out, f)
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
