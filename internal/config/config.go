package config

import (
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
	Scopes    map[string]ScopeConfig `toml:"scopes,omitempty"`
	Domains   map[string]DomainMeta  `toml:"domains,omitempty"`
}

type GitConfig struct {
	DefaultBranch string   `toml:"default_branch"`
	IncludePaths  []string `toml:"include_paths"`
	ExcludePaths  []string `toml:"exclude_paths"`
}

type DocsConfig struct {
	Sources            []string `toml:"sources"`
	KBDirs             []string `toml:"kb_dirs"`
	StartupTokenBudget int      `toml:"startup_token_budget"`
	SyncAgentRules     string   `toml:"sync_agent_rules"` // none | claude | cursor | copilot | all
	Tier2DocsMode      string   `toml:"tier2_docs_mode"`  // check-only | pr
}

type VerifyConfig struct {
	Blockers            string   `toml:"blockers"` // default | strict
	PhantomPackageCheck bool     `toml:"phantom_package_check"`
	DisabledRules       []string `toml:"disabled_rules"`
	SQLDialect          string   `toml:"sql_dialect,omitempty"` // "" | "postgres" | "mysql" | "sqlite"
	MutateCmd           string   `toml:"mutate_cmd,omitempty"`  // Optional custom test runner command for --mutate
}

type ViewConfig struct {
	OutputDir string `toml:"output_dir"`
	MaxNodes  int    `toml:"max_nodes"`
	MaxEdges  int    `toml:"max_edges"`
}

type AnalyticsConfig struct {
	Enabled bool   `toml:"enabled"`
	Storage string `toml:"storage"` // local | artifact | orphan-branch
}

type HooksConfig struct {
	AutoWrap   bool `toml:"auto_wrap"`   // Transparent PreToolUse wrapping of noisy test/build commands in `loup wrap -- ...`
	JITContext bool `toml:"jit_context"` // Just-in-time PreToolUse/PostToolUse additionalContext injection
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
			StartupTokenBudget: 1800,
			SyncAgentRules:     "none",
			Tier2DocsMode:      "check-only",
		},
		Verify: VerifyConfig{
			Blockers:            "default",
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
			AutoWrap:   true,
			JITContext: true,
		},
	}
}

// Load reads loup.toml from repoRoot if present, otherwise returns Default().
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

	if err := toml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", DefaultFileName, err)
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
	if len(cfg.Docs.Sources) == 0 {
		cfg.Docs.Sources = def.Docs.Sources
	}
	if len(cfg.Docs.KBDirs) == 0 {
		cfg.Docs.KBDirs = def.Docs.KBDirs
	}
	cfg.Docs.StartupTokenBudget = cmp.Or(cfg.Docs.StartupTokenBudget, def.Docs.StartupTokenBudget)
	cfg.Docs.SyncAgentRules = cmp.Or(cfg.Docs.SyncAgentRules, def.Docs.SyncAgentRules)
	cfg.Docs.Tier2DocsMode = cmp.Or(cfg.Docs.Tier2DocsMode, def.Docs.Tier2DocsMode)
	cfg.Verify.Blockers = cmp.Or(cfg.Verify.Blockers, def.Verify.Blockers)
	cfg.View.OutputDir = cmp.Or(cfg.View.OutputDir, def.View.OutputDir)
	cfg.View.MaxNodes = cmp.Or(cfg.View.MaxNodes, def.View.MaxNodes)
	cfg.View.MaxEdges = cmp.Or(cfg.View.MaxEdges, def.View.MaxEdges)
	cfg.Analytics.Storage = cmp.Or(cfg.Analytics.Storage, def.Analytics.Storage)
}

func applyEnvOverrides(cfg *Config) {
	if v := strings.TrimSpace(os.Getenv("LOUP_OFFLINE")); v == "1" || strings.EqualFold(v, "true") {
		cfg.Offline = true
	}
	if cfg.Offline {
		cfg.Verify.PhantomPackageCheck = false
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
	case "local", "artifact", "orphan-branch":
	default:
		return fmt.Errorf("invalid analytics.storage %q", c.Analytics.Storage)
	}
	switch c.Verify.Blockers {
	case "default", "strict":
	default:
		return fmt.Errorf("invalid verify.blockers %q (expected default | strict)", c.Verify.Blockers)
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
