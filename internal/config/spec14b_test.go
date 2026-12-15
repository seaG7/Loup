package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSpec14B_ValidateLocalOverridesRejectsUnknownAndSecurityKeys(t *testing.T) {
	dir := t.TempDir()
	// Valid UX-only override passes
	if err := os.WriteFile(filepath.Join(dir, "local.toml"), []byte("[hooks]\nauto_wrap = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLocalOverrides(dir); err != nil {
		t.Fatalf("expected valid local.toml to pass, got %v", err)
	}

	// Disallowed security key auto_wrap_allow MUST fail!
	if err := os.WriteFile(filepath.Join(dir, "local.toml"), []byte("[hooks]\nauto_wrap_allow = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLocalOverrides(dir); err == nil {
		t.Fatalf("expected ValidateLocalOverrides to reject hooks.auto_wrap_allow")
	}

	// Disallowed [verify] section MUST fail!
	if err := os.WriteFile(filepath.Join(dir, "local.toml"), []byte("[verify]\nmode = \"fast\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLocalOverrides(dir); err == nil {
		t.Fatalf("expected ValidateLocalOverrides to reject [verify] in local.toml")
	}
}
