package verify

import (
	"context"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/design"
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

// loadSplitTrustDesignProfile enforces Spec 12's split trust model:
//   - Governance (DESIGN.md strict_tokens, brand_colors, anti_patterns) comes strictly from BaseRef (or HEAD when baseRef == "")
//   - Effective CSSVars are the union of BaseRef + HeadRef/working-tree so defining & using a new CSS var in one PR never FPs!
func loadSplitTrustDesignProfile(
	ctx context.Context,
	repo *gitrepo.Repo,
	baseRef, headRef string,
	cfg config.Config,
	workingFiles []string,
	headRawByPath map[string][]byte,
) model.DesignProfile {
	if repo == nil {
		return design.Discover(headRawByPath, workingFiles, cfg.Verify.DesignSystemPath)
	}
	loadRef := func(ref string) model.DesignProfile {
		if ref == "" {
			var allCands []string
			for _, rel := range workingFiles {
				if design.IsDesignCandidatePath(rel, cfg.Verify.DesignSystemPath) {
					allCands = append(allCands, rel)
				}
			}
			sorted := design.SortDesignCandidates(allCands, cfg.Verify.DesignSystemPath)
			if len(sorted) > design.MaxCSSFiles+8 {
				sorted = sorted[:design.MaxCSSFiles+8]
			}
			blobs := make(map[string][]byte, len(sorted))
			for _, rel := range sorted {
				if raw, ok := headRawByPath[rel]; ok && len(raw) > 0 {
					blobs[rel] = raw
				} else if b, err := repo.ReadWorkingFile(rel); err == nil && len(b) > 0 {
					blobs[rel] = b
				}
			}
			for rel, raw := range headRawByPath {
				if design.IsDesignCandidatePath(rel, cfg.Verify.DesignSystemPath) && len(raw) > 0 {
					blobs[rel] = raw
				}
			}
			return design.Discover(blobs, workingFiles, cfg.Verify.DesignSystemPath)
		}
		treeFiles, err := repo.ListTreeFiles(ctx, ref, "")
		if err != nil {
			return model.DesignProfile{}
		}
		var allCands []string
		for _, rel := range treeFiles {
			if design.IsDesignCandidatePath(rel, cfg.Verify.DesignSystemPath) {
				allCands = append(allCands, rel)
			}
		}
		cands := design.SortDesignCandidates(allCands, cfg.Verify.DesignSystemPath)
		if len(cands) > design.MaxCSSFiles+8 {
			cands = cands[:design.MaxCSSFiles+8]
		}
		specs := make([]string, 0, len(cands))
		for _, rel := range cands {
			specs = append(specs, ref+":"+rel)
		}
		blobs := make(map[string][]byte, len(cands))
		if len(specs) > 0 {
			if rawMap, bErr := repo.BatchShowFiles(ctx, specs); bErr == nil {
				for _, rel := range cands {
					if b := rawMap[ref+":"+rel]; len(b) > 0 {
						blobs[rel] = b
					}
				}
			}
		}
		return design.Discover(blobs, treeFiles, cfg.Verify.DesignSystemPath)
	}

	trustedRef := baseRef
	if trustedRef == "" {
		trustedRef = "HEAD"
	}
	baseProf := loadRef(trustedRef)
	headProf := loadRef(headRef)
	return design.MergeForVerify(baseProf, headProf)
}
