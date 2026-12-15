package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMissingReturnsSafeDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Git.DefaultBranch != "auto" {
		t.Errorf("DefaultBranch = %q, want auto", cfg.Git.DefaultBranch)
	}
	if cfg.Docs.SyncAgentRules != "none" {
		t.Errorf("SyncAgentRules = %q, want none", cfg.Docs.SyncAgentRules)
	}
	if cfg.Verify.PhantomPackageCheck {
		t.Errorf("PhantomPackageCheck should default to false")
	}
	if cfg.Analytics.Storage != "local" {
		t.Errorf("Analytics.Storage = %q, want local", cfg.Analytics.Storage)
	}
}

func TestLoadOfflineEnvKillSwitch(t *testing.T) {
	dir := t.TempDir()
	raw := `
version = 1
[verify]
phantom_package_check = true
`
	if err := os.WriteFile(filepath.Join(dir, DefaultFileName), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOUP_OFFLINE", "1")

	cfg, err := Load(dir)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if !cfg.IsOffline() {
		t.Fatalf("expected cfg.IsOffline() == true")
	}
	if cfg.Verify.PhantomPackageCheck {
		t.Fatalf("LOUP_OFFLINE=1 must disable phantom_package_check")
	}
}

func TestLoadRejectsInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	raw := `
version = 1
[docs]
sync_agent_rules = "invalid-vendor"
`
	if err := os.WriteFile(filepath.Join(dir, DefaultFileName), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatalf("expected validation error for invalid sync_agent_rules")
	}
}

func TestValidateRejectsPathTraversalInKBDirsAndViewOutput(t *testing.T) {
	for _, bad := range []string{"../outside", "docs/../../etc", "/etc/kb", `C:\Windows\Temp`} {
		cfg := Default()
		cfg.Docs.KBDirs = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected Validate() to reject unsafe kb_dirs %q", bad)
		}
		cfg2 := Default()
		cfg2.View.OutputDir = bad
		if err := cfg2.Validate(); err == nil {
			t.Errorf("expected Validate() to reject unsafe view.output_dir %q", bad)
		}
	}
}

func TestSpec13A_ApplyLocalOverridesCannotDowngradePolicy(t *testing.T) {
	cacheDir := t.TempDir()
	// Attempt to downgrade team full -> minimal and cut stop_timeout_ms from 3000 -> 100
	local := `
[hooks]
profile = "minimal"
stop_timeout_ms = 100
`
	if err := os.WriteFile(filepath.Join(cacheDir, "local.toml"), []byte(local), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.Hooks.Profile = "full"
	cfg.Hooks.StopTimeoutMs = 3000
	ApplyLocalOverrides(&cfg, cacheDir)
	if cfg.Hooks.Profile != "full" {
		t.Fatalf("local.toml downgraded hooks.profile to %q", cfg.Hooks.Profile)
	}
	if cfg.Hooks.StopTimeoutMs != 3000 {
		t.Fatalf("local.toml lowered stop_timeout_ms to %d", cfg.Hooks.StopTimeoutMs)
	}

	// Upgrading standard -> full IS allowed
	localUp := `
[hooks]
profile = "full"
stop_timeout_ms = 4000
`
	if err := os.WriteFile(filepath.Join(cacheDir, "local.toml"), []byte(localUp), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg2 := Default()
	cfg2.Hooks.Profile = "standard"
	cfg2.Hooks.StopTimeoutMs = 2000
	ApplyLocalOverrides(&cfg2, cacheDir)
	if cfg2.Hooks.Profile != "full" || cfg2.Hooks.StopTimeoutMs != 4000 {
		t.Fatalf("expected upgrade to full/4000, got profile=%q timeout=%d", cfg2.Hooks.Profile, cfg2.Hooks.StopTimeoutMs)
	}
}

func TestSpec13C_StrictUnknownFieldsEmptySlicesAndLocalValidation(t *testing.T) {
	// 1. Typo in verify key emits "did you mean" hint
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, DefaultFileName), []byte("version = 1\n[verify]\nbloockers = \"strict\"\n"), 0o644)
	_, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "did you mean") || !strings.Contains(err.Error(), "verify.blockers") {
		t.Fatalf("expected did-you-mean error for bloockers, got: %v", err)
	}

	// 2. [search] in committed loup.toml gets dedicated local.toml hint
	dirSearch := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirSearch, DefaultFileName), []byte("version = 1\n[search]\nembed_url = \"http://127.0.0.1:11434\"\n"), 0o644)
	_, err = Load(dirSearch)
	if err == nil || !strings.Contains(err.Error(), "local.toml") {
		t.Fatalf("expected local.toml hint for [search] in loup.toml, got: %v", err)
	}

	// 3. Explicit empty slices (`sources = []`, `kb_dirs = []`) are preserved (NOT overwritten by defaults!)
	dirEmpty := t.TempDir()
	_ = os.WriteFile(filepath.Join(dirEmpty, DefaultFileName), []byte("version = 1\n[docs]\nsources = []\nkb_dirs = []\n"), 0o644)
	cfg, err := Load(dirEmpty)
	if err != nil {
		t.Fatalf("unexpected error on explicit empty slices: %v", err)
	}
	if len(cfg.Docs.Sources) != 0 || len(cfg.Docs.KBDirs) != 0 {
		t.Fatalf("explicit empty slices were overwritten by defaults: sources=%v kb_dirs=%v", cfg.Docs.Sources, cfg.Docs.KBDirs)
	}
	if !cfg.Analytics.Enabled || !cfg.Hooks.JITContext {
		t.Fatalf("omitted default-true booleans were lost: analytics=%t jit=%t", cfg.Analytics.Enabled, cfg.Hooks.JITContext)
	}

	// 4. Malformed local.toml is surfaced by ValidateLocalOverrides
	badCache := t.TempDir()
	_ = os.WriteFile(filepath.Join(badCache, "local.toml"), []byte("[hooks\nprofile = \"full\"\n"), 0o644)
	if err := ValidateLocalOverrides(badCache); err == nil {
		t.Fatal("expected ValidateLocalOverrides to flag malformed local.toml")
	}
}
