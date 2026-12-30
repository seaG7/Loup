package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave41LocalTomlDeprecatedKeysAndMinifiedJS(t *testing.T) {
	cacheDir := t.TempDir()
	// Legacy local.toml with removed docs.output_mode must validate cleanly on upgrade.
	legacy := "[docs]\noutput_mode = \"ephemeral\"\n[hooks]\nprofile = \"minimal\"\nauto_wrap = true\n"
	if err := os.WriteFile(filepath.Join(cacheDir, "local.toml"), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLocalOverrides(cacheDir); err != nil {
		t.Fatalf("expected legacy local.toml with docs.output_mode to pass, got %v", err)
	}

	// Disallowed security keys in local.toml (including [docs].kb_dirs and [verify]) must STILL fail ValidateLocalOverrides!
	for _, tampered := range []string{
		"[verify]\ndisabled_rules = [\"TEST_DELETED\"]\n",
		"[docs]\nkb_dirs = [\"evil\"]\n",
		"[docs]\ntypo_key = true\n",
	} {
		if err := os.WriteFile(filepath.Join(cacheDir, "local.toml"), []byte(tampered), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := ValidateLocalOverrides(cacheDir); err == nil {
			t.Fatalf("expected disallowed local.toml %q to fail ValidateLocalOverrides", tampered)
		}
	}

	// Minified JS detection vs unminified first-party service worker under public/
	minified := []byte(strings.Repeat("var a=function(x){return x+1};", 200))
	if !IsMinifiedJSContent("apps/miniapp/public/sdk.js", minified) {
		t.Fatalf("expected minified JS blob to be detected")
	}
	normalSW := []byte(strings.Repeat("self.addEventListener('fetch', (e) => {\n  console.log(e.request.url);\n});\n", 80))
	if IsMinifiedJSContent("apps/miniapp/public/sw.js", normalSW) {
		t.Fatalf("expected unminified first-party public/sw.js NOT to be skipped as minified")
	}
}
