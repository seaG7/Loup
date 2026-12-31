package setup

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	localConfigFileName = "local.toml"
	cacheManifestFile   = "manifest.json"
)

// CurrentUpgradeSchemaVersion increments whenever `loup init --upgrade` adds new migration rules.
const CurrentUpgradeSchemaVersion = 2

// LocalManifest records every Loup setup/hook/skill artifact written during `loup init` or `loup init --local`.
type LocalManifest struct {
	UpdatedAt     time.Time `json:"updated_at"`
	LoupVersion   string    `json:"loup_version,omitempty"`
	SchemaVersion int       `json:"schema_version,omitempty"`
	Mode          string    `json:"mode"` // local | repo | team
	Files         []string  `json:"files"`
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
	return WriteCacheManifestWithVersion(cacheDir, mode, "", files)
}

// UpdateCacheManifestVersion updates `<cacheDir>/manifest.json` with the current Loup binary and
// upgrade schema version while preserving any existing `Files` list recorded during `loup init`.
// Skips writing when `forceWrite` is false and the manifest already carries the same version & schema.
func UpdateCacheManifestVersion(cacheDir, mode, loupVersion string, forceWrite bool) error {
	if cacheDir == "" {
		return nil
	}
	manifestPath := filepath.Join(cacheDir, cacheManifestFile)
	if info, err := os.Lstat(manifestPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	var m LocalManifest
	if raw, err := os.ReadFile(manifestPath); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	ver := strings.TrimSpace(loupVersion)
	if !forceWrite && m.SchemaVersion == CurrentUpgradeSchemaVersion && m.LoupVersion == ver && m.Mode != "" {
		return nil
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	m.UpdatedAt = time.Now().UTC()
	m.LoupVersion = ver
	m.SchemaVersion = CurrentUpgradeSchemaVersion
	if mode != "" {
		m.Mode = mode
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(manifestPath, append(raw, '\n'), 0o644)
}

// DetectGlobalAgents detects Tier-1 native-hook AI coding agents installed on the developer's machine
// (`claude`, `codex`, `cursor`, `antigravity`). All other agents (Cline, OpenCode, Gemini CLI, Windsurf,
// Grok, Aider, etc.) use the open `.agents/skills/loup/SKILL.md` + CLI + git pre-commit contour.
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
			{"antigravity", filepath.Join(home, ".gemini", "antigravity-cli")},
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
		"claude": "claude",
		"codex":  "codex",
		"cursor": "cursor",
		"agy":    "antigravity",
	}
	for bin, agent := range binMap {
		if found[agent] {
			continue
		}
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
