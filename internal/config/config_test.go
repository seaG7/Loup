package config

import (
	"os"
	"path/filepath"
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
