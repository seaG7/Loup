package setup

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"
)

const (
	localConfigFileName = "local.toml"
	cacheManifestFile   = "manifest.json"
)

// LocalManifest records every Loup setup/hook/skill artifact written during `loup init` or `loup init --local`.
type LocalManifest struct {
	UpdatedAt time.Time `json:"updated_at"`
	Mode      string    `json:"mode"` // local | repo
	Files     []string  `json:"files"`
}

// InitLocal sets up Loup with ZERO tracked repository files using the default minimal hook profile.
func InitLocal(cacheDir string, dryRun bool) ([]string, error) {
	return InitLocalWithProfile(cacheDir, "minimal", dryRun)
}

// InitLocalWithProfile sets up Loup with ZERO tracked repository files:
//   - `<cacheDir>/local.toml` (strict UX-only settings allowlist: ephemeral docs & hook profile)
//   - `<cacheDir>/manifest.json` (audit trail of installed local files)
// Never touches `loup.toml`, `.github/`, `.gitattributes`, or `AGENTS.md`, and preserves existing `local.toml` on re-runs!
func InitLocalWithProfile(cacheDir, hookProfile string, dryRun bool) ([]string, error) {
	return InitLocalWithOptions(cacheDir, hookProfile, false, dryRun)
}

// InitLocalWithOptions creates `<cacheDir>/local.toml` if absent (preserving existing user overrides on re-run).
func InitLocalWithOptions(cacheDir, hookProfile string, autoWrapDefault, dryRun bool) ([]string, error) {
	if cacheDir == "" {
		return nil, nil
	}
	if hookProfile != "minimal" && hookProfile != "standard" && hookProfile != "full" {
		hookProfile = "minimal"
	}
	autoWrapStr := "false"
	if autoWrapDefault {
		autoWrapStr = "true"
	}
	localToml := `# Loup local-only UX overrides (zero tracked repository footprint).
# Security/policy gates ALWAYS remain governed by committed HEAD loup.toml.
[docs]
output_mode = "ephemeral"

[hooks]
profile = "` + hookProfile + `"
auto_wrap = ` + autoWrapStr + `
jit_context = true
`
	localPath := filepath.Join(cacheDir, localConfigFileName)
	relList := []string{localPath}
	if !dryRun {
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return nil, err
		}
		if _, err := os.Stat(localPath); os.IsNotExist(err) {
			if err := os.WriteFile(localPath, []byte(localToml), 0o644); err != nil {
				return nil, err
			}
		}
	}
	return relList, nil
}

// WriteCacheManifest writes `<cacheDir>/manifest.json` tracking installed Loup artifacts.
func WriteCacheManifest(cacheDir, mode string, files []string) error {
	if cacheDir == "" {
		return nil
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	m := LocalManifest{
		UpdatedAt: time.Now().UTC(),
		Mode:      mode,
		Files:     files,
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(cacheDir, cacheManifestFile), append(raw, '\n'), 0o644)
}

// DetectGlobalAgents detects hook-capable AI coding agents installed on the developer's machine
// via home directories (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `~/.gemini`,
// `~/.gemini/antigravity-cli`, `~/.codeium/windsurf`, `~/.grok`) OR executables on `PATH`.
// Skill-only CLIs (kimi, aider, etc.) are intentionally excluded here so callers can pass results directly to `hooks.Install*`.
func DetectGlobalAgents() []string {
	found := make(map[string]bool)
	if home, err := os.UserHomeDir(); err == nil {
		checks := []struct {
			agent string
			dir   string
		}{
			{"claude", filepath.Join(home, ".claude")},
			{"codex", filepath.Join(home, ".codex")},
			{"cursor", filepath.Join(home, ".cursor")},
			{"opencode", filepath.Join(home, ".config", "opencode")},
			{"gemini", filepath.Join(home, ".gemini")},
			{"antigravity", filepath.Join(home, ".gemini", "antigravity-cli")},
			{"windsurf", filepath.Join(home, ".codeium", "windsurf")},
			{"grok", filepath.Join(home, ".grok")},
		}
		for _, c := range checks {
			if dirExists(c.dir) {
				found[c.agent] = true
			}
		}
		if fileExists(filepath.Join(home, ".gemini", "config", "hooks.json")) {
			found["antigravity"] = true
		}
	}
	binMap := map[string]string{
		"claude":   "claude",
		"codex":    "codex",
		"cursor":   "cursor",
		"opencode": "opencode",
		"gemini":   "gemini",
		"agy":      "antigravity",
		"windsurf": "windsurf",
		"grok":     "grok",
	}
	for bin, agent := range binMap {
		if _, err := exec.LookPath(bin); err == nil {
			found[agent] = true
		}
	}
	out := make([]string, 0, len(found))
	for a := range found {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}
