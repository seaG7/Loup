package verify

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// LoadTrustedPolicyConfig reads loup.toml from BaseRef so callers finalizing post-check findings
// (e.g. --worktrees) enforce the exact same BaseRef trust boundary as verify.Run.
func LoadTrustedPolicyConfig(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback config.Config) config.Config {
	return loadTrustedPolicyConfig(ctx, repo, baseRef, fallback)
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

// LoadTrustedParser loads `.loup/languages/*.{toml,scm}` strictly from BaseRef so callers (hooks, MCP, CLI)
// share one canonical BaseRef parser loader with zero code duplication!
func LoadTrustedParser(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback astcore.Parser) astcore.Parser {
	return loadTrustedParser(ctx, repo, baseRef, fallback)
}

const headLangsCacheFile = "head-langs.json"

type cachedHeadLangs struct {
	HeadSHA string            `json:"head_sha"`
	Toml    map[string][]byte `json:"toml,omitempty"`
	Scm     map[string][]byte `json:"scm,omitempty"`
}

// BasePolicyBundle consolidates BaseRef `loup.toml`, `.loup/languages/*`, `.loup/rules/*`,
// `.loup/sg-rules/*`, and `.loup/baseline.json` discovery into ONE `git ls-tree -r -- .loup` +
// ONE `git cat-file --batch` call (strictly allowlisted — NEVER slurps `.loup/index.scip`!).
type BasePolicyBundle struct {
	BaseRef       string
	Config        config.Config
	Parser        astcore.Parser
	CustomRules   []model.RuleSpec
	AstGrepRules  map[string][]byte
	BaselineBytes []byte
	BaselineFound bool
	Loaded        bool
}

// LoadTrustedBaseBundle fetches all trusted BaseRef policy/parser/rules/sg-rules/baseline blobs
// in at most 2 git spawns (instead of 6 sequential ls-tree/show calls), strictly filtering `.loup/`
// to config/rule/language extensions so committed `.scip` files are never loaded into RAM.
func LoadTrustedBaseBundle(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallbackCfg config.Config, fallbackParser astcore.Parser) BasePolicyBundle {
	if repo == nil || baseRef == "" {
		return BasePolicyBundle{
			BaseRef: baseRef,
			Config:  fallbackCfg,
			Parser:  fallbackParser,
		}
	}
	// Run `git show <base>:loup.toml` and `git ls-tree -r <base> -- .loup` in parallel (2 -> 1 RTT!).
	var (
		tomlRaw   []byte
		tomlErr   error
		loupFiles []string
		loupErr   error
		wg        sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		tomlRaw, tomlErr = repo.ShowFile(ctx, baseRef, config.DefaultFileName)
	}()
	go func() {
		defer wg.Done()
		loupFiles, loupErr = repo.ListTreeFiles(ctx, baseRef, ".loup")
	}()
	wg.Wait()

	cfg := config.Default()
	if tomlErr == nil && len(tomlRaw) > 0 {
		if uErr := toml.Unmarshal(tomlRaw, &cfg); uErr != nil {
			// Reset cleanly on malformed BaseRef:loup.toml (matches loadTrustedPolicyConfig!).
			cfg = config.Default()
		}
	}
	config.NormalizeAndApplyEnv(&cfg)

	if ctx.Err() != nil || loupErr != nil {
		// Fail-closed: do NOT mark bundle Loaded when context cancelled or `.loup` listing failed!
		return BasePolicyBundle{
			BaseRef: baseRef,
			Config:  cfg,
			Parser:  fallbackParser,
			Loaded:  false,
		}
	}

	blPath := filepath.ToSlash(strings.TrimSpace(cfg.Verify.BaselinePath))
	if blPath == "" {
		blPath = DefaultBaselineFile
	}

	langPrefix := astcore.CustomLangsDir + "/"
	rulesPrefix := rules.RulesDir + "/"
	sgPrefix := rules.AstGrepDir + "/"
	var langFiles, ruleFiles, sgFiles []string
	var batchSpecs []string
	seenSpec := make(map[string]bool)
	addSpec := func(rel string) {
		spec := baseRef + ":" + rel
		if !seenSpec[spec] {
			seenSpec[spec] = true
			batchSpecs = append(batchSpecs, spec)
		}
	}
	blInLoup := false
	for _, rel := range loupFiles {
		norm := filepath.ToSlash(rel)
		low := strings.ToLower(norm)
		switch {
		case strings.HasPrefix(norm, langPrefix) && (strings.HasSuffix(low, ".toml") || strings.HasSuffix(low, ".scm")):
			langFiles = append(langFiles, norm)
			addSpec(norm)
		case strings.HasPrefix(norm, rulesPrefix) && strings.HasSuffix(low, ".toml"):
			ruleFiles = append(ruleFiles, norm)
			addSpec(norm)
		case strings.HasPrefix(norm, sgPrefix) && (strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml")):
			sgFiles = append(sgFiles, norm)
			addSpec(norm)
		case norm == blPath:
			blInLoup = true
			addSpec(norm)
		}
	}
	// If custom baseline_path lives outside `.loup/`, include it in the exact same batch call!
	if !blInLoup && !strings.HasPrefix(blPath, ".loup/") {
		addSpec(blPath)
	}

	var blobs map[string][]byte
	var batchErr error
	if len(batchSpecs) > 0 {
		blobs, batchErr = repo.BatchShowFiles(ctx, batchSpecs)
	}
	fetchBlob := func(rel string) []byte {
		if batchErr == nil && blobs != nil {
			return blobs[baseRef+":"+rel]
		}
		if ctx.Err() != nil {
			return nil
		}
		raw, _ := repo.ShowFile(ctx, baseRef, rel)
		return raw
	}

	tomlBlobs := make(map[string][]byte, len(langFiles))
	scmBlobs := make(map[string][]byte, len(langFiles))
	for _, rel := range langFiles {
		raw := fetchBlob(rel)
		if len(raw) == 0 {
			continue
		}
		if strings.HasSuffix(strings.ToLower(rel), ".toml") {
			tomlBlobs[rel] = raw
		} else {
			scmBlobs[rel] = raw
		}
	}
	parser := astcore.NewParserFromBlobsForRepo(repo.TopLevel, tomlBlobs, scmBlobs)

	var customRules []model.RuleSpec
	for _, rel := range ruleFiles {
		if raw := fetchBlob(rel); len(raw) > 0 {
			if parsed, pErr := rules.ParseBytes(rel, raw); pErr == nil {
				customRules = append(customRules, parsed...)
			}
		}
	}

	var sgRules map[string][]byte
	if len(sgFiles) > 0 {
		sgRules = make(map[string][]byte, len(sgFiles))
		for _, rel := range sgFiles {
			if raw := fetchBlob(rel); len(raw) > 0 {
				sgRules[rel] = raw
			}
		}
	}

	blRaw := fetchBlob(blPath)
	return BasePolicyBundle{
		BaseRef:       baseRef,
		Config:        cfg,
		Parser:        parser,
		CustomRules:   customRules,
		AstGrepRules:  sgRules,
		BaselineBytes: blRaw,
		BaselineFound: len(blRaw) > 0,
		Loaded:        ctx.Err() == nil,
	}
}

// LoadTrustedParserCached loads `.loup/languages/*.{toml,scm}` strictly from HEAD with a
// single-file negative-cached `<cacheDir>/head-langs.json` keyed by headSHA (ZERO `git ls-tree`
// spawns on steady-state Stop/PostToolUse/SubagentStop hooks!).
func LoadTrustedParserCached(ctx context.Context, repo *gitrepo.Repo, headSHA string, fallback astcore.Parser) astcore.Parser {
	return LoadTrustedParserCachedWithUnity(ctx, repo, headSHA, fallback, true)
}

// LoadTrustedParserCachedWithUnity skips `hasUnityProjectMarker` directory scans when checkUnity == false
// (e.g. `loup hook stop` when no `.uxml`/`.uss` files changed!).
func LoadTrustedParserCachedWithUnity(ctx context.Context, repo *gitrepo.Repo, headSHA string, fallback astcore.Parser, checkUnity bool) astcore.Parser {
	if repo == nil || headSHA == "" {
		return astcore.NewParser()
	}
	repoRootForUnity := ""
	if checkUnity {
		repoRootForUnity = repo.TopLevel
	}
	cacheDir := repo.CacheDir()
	cachePath := ""
	if cacheDir != "" {
		cachePath = filepath.Join(cacheDir, headLangsCacheFile)
		if raw, err := os.ReadFile(cachePath); err == nil {
			var c cachedHeadLangs
			if json.Unmarshal(raw, &c) == nil && c.HeadSHA == headSHA {
				return astcore.NewParserFromBlobsForRepo(repoRootForUnity, c.Toml, c.Scm)
			}
		}
	}
	treeFiles, err := repo.ListTreeFiles(ctx, "HEAD", astcore.CustomLangsDir)
	if err != nil || ctx.Err() != nil {
		return astcore.NewParser()
	}
	tomlBlobs := make(map[string][]byte)
	scmBlobs := make(map[string][]byte)
	if len(treeFiles) > 0 {
		var specs []string
		for _, rel := range treeFiles {
			l := strings.ToLower(rel)
			if strings.HasSuffix(l, ".toml") || strings.HasSuffix(l, ".scm") {
				specs = append(specs, "HEAD:"+rel)
			}
		}
		blobs, bErr := repo.BatchShowFiles(ctx, specs)
		if ctx.Err() != nil {
			return astcore.NewParser()
		}
		for _, rel := range treeFiles {
			l := strings.ToLower(rel)
			if !strings.HasSuffix(l, ".toml") && !strings.HasSuffix(l, ".scm") {
				continue
			}
			var raw []byte
			if bErr == nil && blobs != nil {
				raw = blobs["HEAD:"+rel]
			} else {
				raw, _ = repo.ShowFile(ctx, "HEAD", rel)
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
	}
	if cachePath != "" && ctx.Err() == nil {
		_ = os.MkdirAll(cacheDir, 0o700)
		if enc, mErr := json.Marshal(cachedHeadLangs{
			HeadSHA: headSHA,
			Toml:    tomlBlobs,
			Scm:     scmBlobs,
		}); mErr == nil {
			_ = model.AtomicWriteFile(cachePath, enc, 0o600)
		}
	}
	return astcore.NewParserFromBlobsForRepo(repoRootForUnity, tomlBlobs, scmBlobs)
}

// loadTrustedParser loads `.loup/languages/*.{toml,scm}` strictly from BaseRef so an AI commit
// cannot inject or modify a language spec to blind `verify.Run`!
func loadTrustedParser(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback astcore.Parser) astcore.Parser {
	if repo == nil || baseRef == "" {
		return fallback
	}
	treeFiles, err := repo.ListTreeFiles(ctx, baseRef, astcore.CustomLangsDir)
	if err != nil || len(treeFiles) == 0 {
		return astcore.NewParserFromBlobsForRepo(repo.TopLevel, nil, nil)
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
	return astcore.NewParserFromBlobsForRepo(repo.TopLevel, tomlBlobs, scmBlobs)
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

// LoadTrustedCustomRules loads .loup/rules/*.toml STRICTLY from BaseRef whenever repo != nil && baseRef != "".
func LoadTrustedCustomRules(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback []model.RuleSpec) []model.RuleSpec {
	return loadTrustedCustomRules(ctx, repo, baseRef, fallback)
}

// loadTrustedCustomRules loads .loup/rules/*.toml STRICTLY from BaseRef whenever repo != nil && baseRef != ""
// (NEVER falls back to untrusted working-tree rules — closing PR rule-injection / autofix bypass!).
func loadTrustedCustomRules(ctx context.Context, repo *gitrepo.Repo, baseRef string, fallback []model.RuleSpec) []model.RuleSpec {
	if repo == nil || baseRef == "" {
		return fallback
	}
	treeFiles, err := repo.ListTreeFiles(ctx, baseRef, rules.RulesDir)
	if err != nil || len(treeFiles) == 0 {
		return nil
	}
	var specs []string
	var tomls []string
	for _, rel := range treeFiles {
		if strings.HasSuffix(strings.ToLower(rel), ".toml") {
			tomls = append(tomls, rel)
			specs = append(specs, baseRef+":"+rel)
		}
	}
	if len(tomls) == 0 {
		return nil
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
	return loaded
}
