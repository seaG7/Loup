package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const DefaultFileName = "loup.toml"

// Config represents the declarative Loup configuration (v1 schema).
type Config struct {
	Version   int                    `toml:"version"`
	Offline   bool                   `toml:"offline"`
	Git       GitConfig              `toml:"git"`
	Docs      DocsConfig             `toml:"docs"`
	Verify    VerifyConfig           `toml:"verify"`
	View      ViewConfig             `toml:"view"`
	Analytics AnalyticsConfig        `toml:"analytics"`
	Hooks     HooksConfig            `toml:"hooks"`
	Adapters  []AdapterSpec          `toml:"adapters,omitempty"`
	Scopes    map[string]ScopeConfig `toml:"scopes,omitempty"`
	Domains   map[string]DomainMeta  `toml:"domains,omitempty"`
	Search    SearchConfig           `toml:"-"` // SECURITY: strictly loaded from <cacheDir>/local.toml or LOUP_EMBED_* env vars, NEVER repo loup.toml!
}

// AdapterSpec configures an opt-in external linter/scanner integrated into Loup's Verification Control Plane.
// SECURITY: Loaded strictly from BaseRef and executed ONLY when explicitly enabled via `--adapters` or `LOUP_ALLOW_ADAPTERS=1`.
type AdapterSpec struct {
	Name            string   `toml:"name"`
	Format          string   `toml:"format"`                     // auto | sarif | gitleaks | trufflehog | squawk | oasdiff | biome | ast-grep
	Command         []string `toml:"command"`                    // bare allowlisted binary + flags (no interpreters, no paths, no mutating flags)
	FilesArg        string   `toml:"files_arg,omitempty"`        // "" | "append" (appends "--" + matching changed files)
	Scope           []string `toml:"scope,omitempty"`            // optional glob filter for changed files
	Supersedes      []string `toml:"supersedes,omitempty"`       // built-in Loup rule IDs cleanly suppressed ONLY when adapter runs & parses cleanly
	Domain          string   `toml:"domain,omitempty"`           // canonical dedup domain: secret | sql | openapi | sast | lint
	TimeoutSec      int      `toml:"timeout_sec,omitempty"`      // default 30, max 300
	Optional        bool     `toml:"optional,omitempty"`         // true => missing binary emits AdvisoryOnly ADAPTER_SKIPPED instead of Blocker
	PromoteWarnings bool     `toml:"promote_warnings,omitempty"` // default false: warnings stay AdvisoryOnly so strict stage never surprise-blocks
}

// SearchConfig holds local-only opt-in semantic embedding settings (NEVER parsed from repo-committed loup.toml!).
type SearchConfig struct {
	EmbedURL       string `toml:"embed_url,omitempty"`
	EmbedModel     string `toml:"embed_model,omitempty"`
	EmbedTimeoutMs int    `toml:"embed_timeout_ms,omitempty"`
}

type GitConfig struct {
	DefaultBranch string   `toml:"default_branch"`
	IncludePaths  []string `toml:"include_paths"`
	ExcludePaths  []string `toml:"exclude_paths"`
}

type DocsConfig struct {
	Sources            []string `toml:"sources"`
	KBDirs             []string `toml:"kb_dirs"`
	OutputMode         string   `toml:"output_mode,omitempty"` // "" (auto/migrate) | ephemeral | committed | ci-artifact
	StartupTokenBudget int      `toml:"startup_token_budget"`
	SyncAgentRules     string   `toml:"sync_agent_rules,omitempty"` // legacy v1 field (accepted silently)
	Tier2DocsMode      string   `toml:"tier2_docs_mode,omitempty"`  // legacy v1 field (accepted silently)
}

type VerifyConfig struct {
	Mode                 string   `toml:"mode,omitempty"`                    // auto | fast | balanced | strict
	Profile              string   `toml:"profile,omitempty"`                 // auto | prototype | product | platform
	Blockers             string   `toml:"blockers"`                          // legacy alias: default | strict
	BaselinePath         string   `toml:"baseline_path,omitempty"`           // default: .loup/baseline.json
	MutateOnRelease      bool     `toml:"mutate_on_release,omitempty"`       // opt-in diff-scoped --mutate on Stage 3 tags
	AutoMutateHighRisk   bool     `toml:"auto_mutate_high_risk,omitempty"`   // opt-in budgeted (<=5 mutants, 20s) mutation on High-Risk diffs
	ZeroWaiversOnRelease bool     `toml:"zero_waivers_on_release,omitempty"` // opt-in reject inline waivers on Stage 3 tags
	PhantomPackageCheck  bool     `toml:"phantom_package_check"`
	DisabledRules        []string `toml:"disabled_rules"`
	SQLDialect           string   `toml:"sql_dialect,omitempty"`           // "" | "postgres" | "mysql" | "sqlite"
	MutateCmd            string   `toml:"mutate_cmd,omitempty"`            // Optional custom test runner command for --mutate
	ProtectLinterConfigs *bool    `toml:"protect_linter_configs,omitempty"` // default true: diff-aware anti-tampering on linter/CI configs
	ProtectedConfigs     []string `toml:"protected_configs,omitempty"`      // optional additional repo-relative linter/CI config globs to protect
	MaxBehavioralLOC     int      `toml:"max_behavioral_loc,omitempty"`     // 0 => default 600 (Advisory); >0 => explicit threshold (Blocker on StagePR+); <0 => disabled
	MaxDomainsPerPR      int      `toml:"max_domains_per_pr,omitempty"`     // 0 => default 4 (Advisory); >0 => custom threshold; <0 => disabled
	MaxWaiversPerPR      *int     `toml:"max_waivers_per_pr,omitempty"`     // nil => default 5; 0 => disabled; <0 => invalid
	Packs                []string `toml:"packs,omitempty"`                  // Opt-in anti-slop packs: ui-slop | copy-slop | code-slop-strict (Seam S1 / Spec 12)
	DesignSystemPath     string   `toml:"design_system_path,omitempty"`     // Optional repo-relative DESIGN.md path (Seam S1 / Spec 12)
}

type ViewConfig struct {
	OutputDir string `toml:"output_dir"`
	MaxNodes  int    `toml:"max_nodes"`
	MaxEdges  int    `toml:"max_edges"`
}

type AnalyticsConfig struct {
	Enabled bool   `toml:"enabled"`
	Storage string `toml:"storage"` // local | artifact
}

type HooksConfig struct {
	Profile          string `toml:"profile,omitempty"`            // minimal | standard | full (default minimal for loup init)
	AutoWrap         bool   `toml:"auto_wrap"`                    // Opt-in PreToolUse wrapping of noisy test/build commands in `loup wrap -- ...`
	AutoWrapAllow    bool   `toml:"auto_wrap_allow,omitempty"`    // Opt-in trusted-repo zero-prompt allow for wrapped test commands on Claude Code
	JITContext       bool   `toml:"jit_context"`                  // Explicit-only PreToolUse additionalContext injection when KB notes/rules/invariants match
	JITHeuristics    bool   `toml:"jit_heuristics,omitempty"`     // Opt-in (default false): emit [hub]/[health]/[co-change] heuristic hints in PreToolUse
	StopTimeoutMs    int    `toml:"stop_timeout_ms,omitempty"`    // Fail-open budget for diff-only Stop hook (0 => 250ms, adaptive 450ms for >15 files, max 5000ms)
	JITDesignCapsule *bool  `toml:"jit_design_capsule,omitempty"` // Opt-in (default false): inject Design System Capsule on UI edits when pre-warmed cache matches
}

// ScopeConfig supports partial monorepo adoption with per-path enforcement.
type ScopeConfig struct {
	Paths       []string `toml:"paths"`
	Enforcement string   `toml:"enforcement"` // blocker | advisory
}

// DomainMeta provides optional human business metadata for OVERVIEW.md.
type DomainMeta struct {
	Summary string `toml:"summary"`
	Owner   string `toml:"owner"`
}

// Default returns safe, zero-egress, branch-agnostic defaults.
func Default() Config {
	return Config{
		Version: 1,
		Offline: false,
		Git: GitConfig{
			DefaultBranch: "auto",
		},
		Docs: DocsConfig{
			Sources:            []string{"AGENTS.md", "CLAUDE.md", "README.md", "docs/**/*.md"},
			KBDirs:             []string{"docs/kb", "docs/adr"},
			OutputMode:         "",
			StartupTokenBudget: 600,
			SyncAgentRules:     "none",
			Tier2DocsMode:      "check-only",
		},
		Verify: VerifyConfig{
			Mode:                "auto",
			Profile:             "auto",
			Blockers:            "default",
			BaselinePath:        ".loup/baseline.json",
			PhantomPackageCheck: false,
		},
		View: ViewConfig{
			OutputDir: "docs/loup",
			MaxNodes:  15,
			MaxEdges:  28,
		},
		Analytics: AnalyticsConfig{
			Enabled: true,
			Storage: "local",
		},
		Hooks: HooksConfig{
			AutoWrap:      false,
			AutoWrapAllow: false,
			JITContext:    true,
		},
	}
}

// Load reads loup.toml from repoRoot if present, otherwise returns Default().
// Enforces DisallowUnknownFields() with "did you mean" typo hints and preserves explicit empty slices.
// Respects LOUP_OFFLINE=1 environment kill-switch.
func Load(repoRoot string) (Config, error) {
	cfg := Default()
	path := filepath.Join(repoRoot, DefaultFileName)

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			applyEnvOverrides(&cfg)
			return cfg, nil
		}
		return cfg, fmt.Errorf("read %s: %w", DefaultFileName, err)
	}

	// Nil out defaultable slices BEFORE decoding so omitted keys stay nil (filled by normalizeDefaults)
	// while explicit `sources = []` / `kb_dirs = []` decode into non-nil empty slices and are preserved!
	cfg.Docs.Sources = nil
	cfg.Docs.KBDirs = nil
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", DefaultFileName, enrichStrictTOMLError(err, knownConfigKeys))
	}

	NormalizeAndApplyEnv(&cfg)

	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid %s: %w", DefaultFileName, err)
	}
	return cfg, nil
}

// NormalizeAndApplyEnv fills zero fields with defaults and applies LOUP_OFFLINE env kill-switch.
func NormalizeAndApplyEnv(cfg *Config) {
	normalizeDefaults(cfg)
	applyEnvOverrides(cfg)
}

func normalizeDefaults(cfg *Config) {
	def := Default()
	cfg.Version = cmp.Or(cfg.Version, def.Version)
	cfg.Git.DefaultBranch = cmp.Or(cfg.Git.DefaultBranch, def.Git.DefaultBranch)
	if cfg.Docs.Sources == nil {
		cfg.Docs.Sources = def.Docs.Sources
	}
	if cfg.Docs.KBDirs == nil {
		cfg.Docs.KBDirs = def.Docs.KBDirs
	}
	cfg.Docs.StartupTokenBudget = cmp.Or(cfg.Docs.StartupTokenBudget, def.Docs.StartupTokenBudget)
	cfg.Docs.SyncAgentRules = cmp.Or(cfg.Docs.SyncAgentRules, def.Docs.SyncAgentRules)
	cfg.Docs.Tier2DocsMode = cmp.Or(cfg.Docs.Tier2DocsMode, def.Docs.Tier2DocsMode)
	cfg.Verify.Mode = cmp.Or(cfg.Verify.Mode, def.Verify.Mode)
	cfg.Verify.Profile = cmp.Or(cfg.Verify.Profile, def.Verify.Profile)
	cfg.Verify.Blockers = cmp.Or(cfg.Verify.Blockers, def.Verify.Blockers)
	cfg.Verify.BaselinePath = cmp.Or(cfg.Verify.BaselinePath, def.Verify.BaselinePath)
	cfg.View.OutputDir = cmp.Or(cfg.View.OutputDir, def.View.OutputDir)
	cfg.View.MaxNodes = cmp.Or(cfg.View.MaxNodes, def.View.MaxNodes)
	cfg.View.MaxEdges = cmp.Or(cfg.View.MaxEdges, def.View.MaxEdges)
	cfg.Analytics.Storage = cmp.Or(cfg.Analytics.Storage, def.Analytics.Storage)
}

func applyEnvOverrides(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("LOUP_OFFLINE")); v == "1" || strings.EqualFold(v, "true") {
		cfg.Offline = true
	}
	if u := strings.TrimSpace(os.Getenv("LOUP_EMBED_URL")); u != "" {
		cfg.Search.EmbedURL = u
	}
	if m := strings.TrimSpace(os.Getenv("LOUP_EMBED_MODEL")); m != "" {
		cfg.Search.EmbedModel = m
	}
	if cfg.Offline {
		cfg.Verify.PhantomPackageCheck = false
		cfg.Search.EmbedURL = ""
	}
}

// Validate enforces strict schema invariants.
func (c Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d (expected 1)", c.Version)
	}
	switch c.Docs.SyncAgentRules {
	case "none", "claude", "cursor", "copilot", "all":
	default:
		return fmt.Errorf("invalid docs.sync_agent_rules %q", c.Docs.SyncAgentRules)
	}
	switch c.Docs.Tier2DocsMode {
	case "check-only", "pr":
	default:
		return fmt.Errorf("invalid docs.tier2_docs_mode %q", c.Docs.Tier2DocsMode)
	}
	switch c.Analytics.Storage {
	case "local", "artifact":
	default:
		return fmt.Errorf("invalid analytics.storage %q (expected local | artifact)", c.Analytics.Storage)
	}
	switch c.Docs.OutputMode {
	case "", "ephemeral", "committed", "ci-artifact":
	default:
		return fmt.Errorf("invalid docs.output_mode %q (expected ephemeral | committed | ci-artifact)", c.Docs.OutputMode)
	}
	switch c.Verify.Mode {
	case "", "auto", "fast", "balanced", "strict":
	default:
		return fmt.Errorf("invalid verify.mode %q (expected auto | fast | balanced | strict)", c.Verify.Mode)
	}
	switch c.Verify.Profile {
	case "", "auto", "prototype", "product", "platform":
	default:
		return fmt.Errorf("invalid verify.profile %q (expected auto | prototype | product | platform)", c.Verify.Profile)
	}
	switch c.Verify.Blockers {
	case "default", "strict":
	default:
		return fmt.Errorf("invalid verify.blockers %q (expected default | strict)", c.Verify.Blockers)
	}
	switch strings.ToLower(strings.TrimSpace(c.Verify.SQLDialect)) {
	case "", "postgres", "mysql", "sqlite":
	default:
		return fmt.Errorf("invalid verify.sql_dialect %q (expected postgres | mysql | sqlite)", c.Verify.SQLDialect)
	}
	switch strings.ToLower(strings.TrimSpace(c.Hooks.Profile)) {
	case "", "minimal", "standard", "full":
	default:
		return fmt.Errorf("invalid hooks.profile %q (expected minimal | standard | full)", c.Hooks.Profile)
	}
	if c.Hooks.StopTimeoutMs < 0 || c.Hooks.StopTimeoutMs > 5000 {
		return fmt.Errorf("hooks.stop_timeout_ms must be in [0, 5000], got %d", c.Hooks.StopTimeoutMs)
	}
	if c.Verify.MaxWaiversPerPR != nil && *c.Verify.MaxWaiversPerPR < 0 {
		return fmt.Errorf("verify.max_waivers_per_pr must be >= 0, got %d", *c.Verify.MaxWaiversPerPR)
	}
	for _, pk := range c.Verify.Packs {
		switch strings.ToLower(strings.TrimSpace(pk)) {
		case "ui-slop", "copy-slop", "code-slop-strict":
		default:
			return fmt.Errorf("invalid verify.packs entry %q (expected ui-slop | copy-slop | code-slop-strict)", pk)
		}
	}
	if err := validateRepoRelDir("verify.design_system_path", c.Verify.DesignSystemPath); err != nil {
		return err
	}
	seenAdapters := make(map[string]bool, len(c.Adapters))
	for i, ad := range c.Adapters {
		name := strings.TrimSpace(ad.Name)
		if name == "" {
			return fmt.Errorf("adapters[%d].name is required", i)
		}
		lowName := strings.ToLower(name)
		if seenAdapters[lowName] {
			return fmt.Errorf("duplicate adapter name %q", name)
		}
		seenAdapters[lowName] = true
		switch strings.ToLower(strings.TrimSpace(ad.Format)) {
		case "", "auto", "sarif", "gitleaks", "trufflehog", "squawk", "oasdiff", "biome", "ast-grep", "trivy":
		default:
			return fmt.Errorf("adapters[%d] (%s): invalid format %q", i, name, ad.Format)
		}
		if len(ad.Command) == 0 || strings.TrimSpace(ad.Command[0]) == "" {
			return fmt.Errorf("adapters[%d] (%s): command must be non-empty", i, name)
		}
		switch strings.ToLower(strings.TrimSpace(ad.FilesArg)) {
		case "", "append":
		default:
			return fmt.Errorf("adapters[%d] (%s): invalid files_arg %q (expected \"\" | append)", i, name, ad.FilesArg)
		}
		switch strings.ToLower(strings.TrimSpace(ad.Domain)) {
		case "", "secret", "sql", "openapi", "sast", "lint":
		default:
			return fmt.Errorf("adapters[%d] (%s): invalid domain %q (expected secret | sql | openapi | sast | lint)", i, name, ad.Domain)
		}
		if ad.TimeoutSec < 0 || ad.TimeoutSec > 300 {
			return fmt.Errorf("adapters[%d] (%s): timeout_sec must be in [0, 300], got %d", i, name, ad.TimeoutSec)
		}
	}
	if err := validateRepoRelDir("verify.baseline_path", c.Verify.BaselinePath); err != nil {
		return err
	}
	for name, sc := range c.Scopes {
		switch sc.Enforcement {
		case "", "blocker", "advisory":
		default:
			return fmt.Errorf("invalid scope %q enforcement %q (expected blocker | advisory)", name, sc.Enforcement)
		}
	}
	if c.View.MaxNodes < 3 || c.View.MaxNodes > 50 {
		return fmt.Errorf("view.max_nodes must be in [3, 50], got %d", c.View.MaxNodes)
	}
	if c.View.MaxEdges < 3 || c.View.MaxEdges > 150 {
		return fmt.Errorf("view.max_edges must be in [3, 150], got %d", c.View.MaxEdges)
	}
	if err := validateRepoRelDir("view.output_dir", c.View.OutputDir); err != nil {
		return err
	}
	for _, kd := range c.Docs.KBDirs {
		if err := validateRepoRelDir("docs.kb_dirs", kd); err != nil {
			return err
		}
	}
	return nil
}

// validateRepoRelDir rejects absolute paths, Windows volume prefixes, NUL bytes, and `..` traversal segments.
func validateRepoRelDir(field, raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.ContainsRune(s, 0) {
		return fmt.Errorf("%s contains NUL byte", field)
	}
	norm := strings.ReplaceAll(s, `\`, "/")
	if strings.HasPrefix(norm, "/") || filepath.IsAbs(s) || (len(norm) >= 2 && norm[1] == ':') {
		return fmt.Errorf("%s path %q must be repository-relative (not absolute)", field, raw)
	}
	for seg := range strings.SplitSeq(norm, "/") {
		if seg == ".." {
			return fmt.Errorf("%s path %q must not contain parent traversal '..'", field, raw)
		}
	}
	return nil
}

// IsOffline reports whether network egress is disabled.
func (c Config) IsOffline() bool {
	return c.Offline
}

// ApplyLocalOverrides merges strict UX-only local preferences from `<cacheDir>/local.toml`
// (written by `loup init --local`). Security/policy fields (`offline`, `git.*`, `verify.*`,
// `scopes.*`, `hooks.auto_wrap_allow`, `docs.kb_dirs`/`sources`) are strictly ignored!
// localOverridesSchema is the strict UX-only schema permitted in `<git-dir>/loup/local.toml`.
// Security-critical sections (`[verify]`, `hooks.auto_wrap_allow`, `[[adapters]]`, `[git]`) are intentionally excluded.
type localOverridesSchema struct {
	Docs struct {
		OutputMode string `toml:"output_mode"`
	} `toml:"docs"`
	View struct {
		MaxNodes int `toml:"max_nodes"`
		MaxEdges int `toml:"max_edges"`
	} `toml:"view"`
	Analytics struct {
		Enabled *bool `toml:"enabled"`
	} `toml:"analytics"`
	Hooks struct {
		Profile          string `toml:"profile"`
		AutoWrap         *bool  `toml:"auto_wrap"`
		JITContext       *bool  `toml:"jit_context"`
		JITHeuristics    *bool  `toml:"jit_heuristics"`
		StopTimeoutMs    int    `toml:"stop_timeout_ms"`
		JITDesignCapsule *bool  `toml:"jit_design_capsule"`
	} `toml:"hooks"`
	Search  SearchConfig          `toml:"search"`
	Domains map[string]DomainMeta `toml:"domains"`
}

func ApplyLocalOverrides(cfg *Config, cacheDir string) {
	if cfg == nil || cacheDir == "" {
		return
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, "local.toml"))
	if err != nil || len(raw) == 0 {
		return
	}
	var local localOverridesSchema
	if toml.Unmarshal(raw, &local) != nil {
		return
	}
	if local.Docs.OutputMode == "ephemeral" || local.Docs.OutputMode == "committed" {
		cfg.Docs.OutputMode = local.Docs.OutputMode
	}
	if local.View.MaxNodes > 0 {
		cfg.View.MaxNodes = min(50, max(3, local.View.MaxNodes))
	}
	if local.View.MaxEdges > 0 {
		cfg.View.MaxEdges = min(150, max(3, local.View.MaxEdges))
	}
	if local.Analytics.Enabled != nil {
		cfg.Analytics.Enabled = *local.Analytics.Enabled
	}
	if local.Hooks.Profile == "minimal" || local.Hooks.Profile == "standard" || local.Hooks.Profile == "full" {
		// Monotonic non-downgrade: local.toml may upgrade hook depth (or set it when uncommitted),
		// but can NEVER weaken a committed team loup.toml profile (e.g. full -> minimal)!
		if cfg.Hooks.Profile == "" || hookProfileRank(local.Hooks.Profile) >= hookProfileRank(cfg.Hooks.Profile) {
			cfg.Hooks.Profile = local.Hooks.Profile
		}
	}
	if local.Hooks.AutoWrap != nil {
		cfg.Hooks.AutoWrap = *local.Hooks.AutoWrap
	}
	if local.Hooks.JITContext != nil {
		cfg.Hooks.JITContext = *local.Hooks.JITContext
	}
	if local.Hooks.JITHeuristics != nil {
		cfg.Hooks.JITHeuristics = *local.Hooks.JITHeuristics
	}
	if local.Hooks.StopTimeoutMs > 0 {
		clamped := min(5000, max(50, local.Hooks.StopTimeoutMs))
		// Never lower a committed team stop_timeout_ms budget (prevents fail-open starvation)!
		if clamped > cfg.Hooks.StopTimeoutMs {
			cfg.Hooks.StopTimeoutMs = clamped
		}
	}
	if local.Hooks.JITDesignCapsule != nil {
		v := *local.Hooks.JITDesignCapsule
		cfg.Hooks.JITDesignCapsule = &v
	}
	if !cfg.Offline {
		if cfg.Search.EmbedURL == "" && strings.TrimSpace(local.Search.EmbedURL) != "" {
			cfg.Search.EmbedURL = strings.TrimSpace(local.Search.EmbedURL)
		}
		if cfg.Search.EmbedModel == "" && strings.TrimSpace(local.Search.EmbedModel) != "" {
			cfg.Search.EmbedModel = strings.TrimSpace(local.Search.EmbedModel)
		}
		if cfg.Search.EmbedTimeoutMs == 0 && local.Search.EmbedTimeoutMs > 0 {
			cfg.Search.EmbedTimeoutMs = local.Search.EmbedTimeoutMs
		}
	}
	if len(local.Domains) > 0 {
		if cfg.Domains == nil {
			cfg.Domains = make(map[string]DomainMeta, len(local.Domains))
		}
		for k, v := range local.Domains {
			if _, exists := cfg.Domains[k]; !exists {
				cfg.Domains[k] = v
			}
		}
	}
}

func hookProfileRank(p string) int {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "full":
		return 3
	case "standard":
		return 2
	case "minimal":
		return 1
	default:
		return 0
	}
}

// ValidateLocalOverrides checks `<cacheDir>/local.toml` strictly against localOverridesSchema
// so typos or disallowed security keys (`[verify]`, `auto_wrap_allow`) surface cleanly in `loup doctor`.
func ValidateLocalOverrides(cacheDir string) error {
	if cacheDir == "" {
		return nil
	}
	p := filepath.Join(cacheDir, "local.toml")
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var probe localOverridesSchema
	dec := toml.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&probe); err != nil {
		return fmt.Errorf("invalid %s: %w", p, err)
	}
	return nil
}

var knownConfigKeys = map[string][]string{
	"":          {"version", "offline", "git", "docs", "verify", "view", "analytics", "hooks", "adapters", "scopes", "domains"},
	"git":       {"default_branch", "include_paths", "exclude_paths"},
	"docs":      {"sources", "kb_dirs", "output_mode", "startup_token_budget", "sync_agent_rules", "tier2_docs_mode"},
	"verify":    {"mode", "profile", "blockers", "baseline_path", "mutate_on_release", "auto_mutate_high_risk", "zero_waivers_on_release", "phantom_package_check", "disabled_rules", "sql_dialect", "mutate_cmd", "protect_linter_configs", "protected_configs", "max_behavioral_loc", "max_domains_per_pr", "max_waivers_per_pr", "packs", "design_system_path"},
	"view":      {"output_dir", "max_nodes", "max_edges"},
	"analytics": {"enabled", "storage"},
	"hooks":     {"profile", "auto_wrap", "auto_wrap_allow", "jit_context", "jit_heuristics", "stop_timeout_ms", "jit_design_capsule"},
	"adapters":  {"name", "format", "command", "files_arg", "scope", "supersedes", "domain", "timeout_sec", "optional", "promote_warnings"},
}

func enrichStrictTOMLError(err error, candidatesBySection map[string][]string) error {
	var strictErr *toml.StrictMissingError
	if !errors.As(err, &strictErr) || len(strictErr.Errors) == 0 {
		return err
	}
	var parts []string
	for _, e := range strictErr.Errors {
		keyPath := strings.Join(e.Key(), ".")
		if keyPath == "search" || strings.HasPrefix(keyPath, "search.") {
			parts = append(parts, fmt.Sprintf("unknown field %q ([search] belongs in <git-dir>/loup/local.toml or LOUP_EMBED_URL env var, not committed loup.toml)", keyPath))
			continue
		}
		sec := ""
		leaf := keyPath
		if len(e.Key()) >= 2 {
			sec = e.Key()[0]
			leaf = e.Key()[len(e.Key())-1]
		}
		cands := candidatesBySection[sec]
		if len(cands) == 0 {
			cands = candidatesBySection[""]
		}
		if suggestion := closestKey(leaf, cands); suggestion != "" {
			if sec != "" {
				suggestion = sec + "." + suggestion
			}
			parts = append(parts, fmt.Sprintf("unknown field %q (did you mean %q?)", keyPath, suggestion))
		} else {
			parts = append(parts, fmt.Sprintf("unknown field %q", keyPath))
		}
	}
	return fmt.Errorf("%s", strings.Join(parts, "; "))
}

func closestKey(got string, candidates []string) string {
	got = strings.ToLower(strings.TrimSpace(got))
	if got == "" || len(candidates) == 0 {
		return ""
	}
	best := ""
	bestDist := 4 // Suggest only if Levenshtein distance <= 3
	for _, cand := range candidates {
		d := levenshteinDist(got, strings.ToLower(cand))
		if d < bestDist {
			bestDist = d
			best = cand
		}
	}
	return best
}

func levenshteinDist(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, min(cur[j-1]+1, prev[j-1]+cost))
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}
