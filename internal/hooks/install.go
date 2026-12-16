package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/gitrepo"
)

// SkippedHook describes an agent hook target skipped during local install (e.g. tracked team file).
type SkippedHook struct {
	Agent        string
	Path         string
	Reason       string
	SuggestedCmd string
}

// InstallResult lists agent hook configuration files created, updated, or removed.
type InstallResult struct {
	Files   []string
	Skipped []SkippedHook
}

// Install merges idempotent Loup native hook entries into the chosen agent config(s)
// (`claude`, `cursor`, `codex`, `opencode`, or `all`) at repo scope (backwards-compatible default).
func Install(repoRoot, agent string, dryRun bool) (*InstallResult, error) {
	return InstallWithProfile(repoRoot, agent, "repo", "full", dryRun)
}

// InstallWithScope installs native Loup hooks at `scope` (`local`, `repo`, or `global`) with the full profile.
func InstallWithScope(repoRoot, agent, scope string, dryRun bool) (*InstallResult, error) {
	return InstallWithProfile(repoRoot, agent, scope, "full", dryRun)
}

// InstallWithProfile installs native Loup hooks at `scope` (`local` | `repo` | `global`)
// and `profile` (`minimal` | `standard` | `full`):
//   - "minimal": PreToolUse (fast guard) + Stop (diff gate) only
//   - "standard": adds PostToolUse + SubagentStop
//   - "full": adds PreCompact + SessionStart(matcher:"compact")
//
// In "local" scope, non-Claude agents (`codex`, `cursor`, `opencode`) install locally into untracked files
// excluded via `<repo.CommonDir>/info/exclude` (worktree-safe!), or report an explicit skip hint if already tracked.
func InstallWithProfile(repoRoot, agent, scope, profile string, dryRun bool) (*InstallResult, error) {
	targets, err := resolveAgents(agent)
	if err != nil {
		return nil, err
	}
	sc := strings.ToLower(strings.TrimSpace(scope))
	if sc == "" {
		sc = "local"
	}
	switch sc {
	case "local", "repo", "global":
	default:
		return nil, fmt.Errorf("unsupported scope %q (expected local | repo | global)", scope)
	}
	prof := strings.ToLower(strings.TrimSpace(profile))
	switch prof {
	case "", "full":
		prof = "full"
	case "minimal", "standard":
	default:
		return nil, fmt.Errorf("unsupported hook profile %q (expected minimal | standard | full)", profile)
	}
	baseDir := repoRoot
	if sc == "global" {
		home, hErr := os.UserHomeDir()
		if hErr != nil {
			return nil, fmt.Errorf("resolve home dir for --scope global: %w", hErr)
		}
		baseDir = home
	}

	// One batched git ls-files check + worktree-safe CommonDir lookup for local scope (gracefully degrades on non-git dirs!)
	trackedLocal := map[string]bool{}
	commonGitDir := ""
	if sc == "local" && repoRoot != "" {
		if r, _, oErr := gitrepo.OpenFast(context.Background(), repoRoot); oErr == nil && r != nil {
			commonGitDir = r.CommonDir
			trackedLocal = batchGitTracked(repoRoot,
				".claude/settings.local.json", ".codex/hooks.json", ".cursor/hooks.json", ".opencode/plugins/loup-hook.js",
				".gemini/settings.json", ".agents/hooks.json", ".windsurf/hooks.json", ".grok/hooks/loup.json",
			)
		}
	}

	binCmd, rawBin := ResolveHookBinary(sc)
	res := &InstallResult{}
	var localExcludes []string
	for _, a := range targets {
		switch a {
		case "claude":
			rel := ".claude/settings.json"
			if sc == "local" {
				rel = ".claude/settings.local.json"
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if err := mergeClaudeOrCodexHooks(full, "claude", binCmd, prof, dryRun); err != nil {
				return nil, err
			}
			if sc == "global" {
				res.Files = append(res.Files, full)
			} else {
				res.Files = append(res.Files, rel)
				if sc == "local" && !trackedLocal[rel] {
					localExcludes = append(localExcludes, rel)
				}
			}
		case "codex":
			rel := ".codex/hooks.json"
			if sc == "local" && trackedLocal[rel] {
				res.Skipped = append(res.Skipped, SkippedHook{
					Agent:        "codex",
					Path:         rel,
					Reason:       "tracked team file (not overwritten in --local mode)",
					SuggestedCmd: "loup hook install --agent codex --scope global",
				})
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if err := mergeClaudeOrCodexHooks(full, "codex", binCmd, prof, dryRun); err != nil {
				return nil, err
			}
			if sc == "global" {
				res.Files = append(res.Files, full)
			} else {
				res.Files = append(res.Files, rel)
				if sc == "local" {
					localExcludes = append(localExcludes, rel)
				}
			}
		case "cursor":
			rel := ".cursor/hooks.json"
			if sc == "local" && trackedLocal[rel] {
				res.Skipped = append(res.Skipped, SkippedHook{
					Agent:        "cursor",
					Path:         rel,
					Reason:       "tracked team file (not overwritten in --local mode)",
					SuggestedCmd: "loup hook install --agent cursor --scope global",
				})
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if err := mergeCursorHooks(full, binCmd, prof, dryRun); err != nil {
				return nil, err
			}
			if sc == "global" {
				res.Files = append(res.Files, full)
			} else {
				res.Files = append(res.Files, rel)
				if sc == "local" {
					localExcludes = append(localExcludes, rel)
				}
			}
		case "opencode":
			rel := ".opencode/plugins/loup-hook.js"
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				rel = filepath.Join(baseDir, ".config", "opencode", "plugins", "loup-hook.js")
				full = rel
			} else if sc == "local" && trackedLocal[rel] {
				res.Skipped = append(res.Skipped, SkippedHook{
					Agent:        "opencode",
					Path:         rel,
					Reason:       "tracked team file (not overwritten in --local mode)",
					SuggestedCmd: "loup hook install --agent opencode --scope global",
				})
				continue
			}
			if !dryRun {
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(full, []byte(renderOpenCodePluginJS(rawBin, prof)), 0o644); err != nil {
					return nil, err
				}
			}
			res.Files = append(res.Files, rel)
			if sc == "local" {
				localExcludes = append(localExcludes, rel)
			}
		case "gemini":
			rel := ".gemini/settings.json"
			if sc == "local" && trackedLocal[rel] {
				res.Skipped = append(res.Skipped, SkippedHook{Agent: "gemini", Path: rel, Reason: "tracked team file", SuggestedCmd: "loup hook install --agent gemini --scope global"})
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if err := mergeGeminiHooks(full, binCmd, prof, dryRun); err != nil {
				return nil, err
			}
			if sc == "global" {
				res.Files = append(res.Files, full)
			} else {
				res.Files = append(res.Files, rel)
				if sc == "local" {
					localExcludes = append(localExcludes, rel)
				}
			}
		case "antigravity":
			rel := ".agents/hooks.json"
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				rel = filepath.Join(baseDir, ".gemini", "config", "hooks.json")
				full = rel
			} else if sc == "local" && trackedLocal[rel] {
				res.Skipped = append(res.Skipped, SkippedHook{Agent: "antigravity", Path: rel, Reason: "tracked team file", SuggestedCmd: "loup hook install --agent antigravity --scope global"})
				continue
			}
			if err := mergeAntigravityHooks(full, binCmd, prof, dryRun); err != nil {
				return nil, err
			}
			res.Files = append(res.Files, rel)
			if sc == "local" {
				localExcludes = append(localExcludes, rel)
			}
		case "windsurf":
			rel := ".windsurf/hooks.json"
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				rel = filepath.Join(baseDir, ".codeium", "windsurf", "hooks.json")
				full = rel
			} else if sc == "local" && trackedLocal[rel] {
				res.Skipped = append(res.Skipped, SkippedHook{Agent: "windsurf", Path: rel, Reason: "tracked team file", SuggestedCmd: "loup hook install --agent windsurf --scope global"})
				continue
			}
			if err := mergeWindsurfHooks(full, binCmd, prof, dryRun); err != nil {
				return nil, err
			}
			res.Files = append(res.Files, rel)
			if sc == "local" {
				localExcludes = append(localExcludes, rel)
			}
		case "grok":
			rel := ".grok/hooks/loup.json"
			if sc == "local" && trackedLocal[rel] {
				res.Skipped = append(res.Skipped, SkippedHook{Agent: "grok", Path: rel, Reason: "tracked team file", SuggestedCmd: "loup hook install --agent grok --scope global"})
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if err := mergeGrokHooks(full, binCmd, prof, dryRun); err != nil {
				return nil, err
			}
			if sc == "global" {
				res.Files = append(res.Files, full)
			} else {
				res.Files = append(res.Files, rel)
				if sc == "local" {
					localExcludes = append(localExcludes, rel)
				}
			}
		}
	}
	if !dryRun && sc == "local" && commonGitDir != "" && len(localExcludes) > 0 {
		_ = addLocalHookExcludes(commonGitDir, localExcludes)
	}
	return res, nil
}

// Uninstall removes ONLY Loup hook entries from agent config files (preserving ALL sibling user hooks!).
func Uninstall(repoRoot, agent string) (*InstallResult, error) {
	return UninstallWithScope(repoRoot, agent, "repo")
}

// UninstallWithScope removes Loup hook entries for the given scope (`local`, `repo`, or `global`).
func UninstallWithScope(repoRoot, agent, scope string) (*InstallResult, error) {
	targets, err := resolveAgents(agent)
	if err != nil {
		return nil, err
	}
	sc := strings.ToLower(strings.TrimSpace(scope))
	if sc == "" {
		sc = "local"
	}
	switch sc {
	case "local", "repo", "global":
	default:
		return nil, fmt.Errorf("unsupported scope %q (expected local | repo | global)", scope)
	}
	baseDir := repoRoot
	if sc == "global" {
		home, hErr := os.UserHomeDir()
		if hErr != nil {
			return nil, hErr
		}
		baseDir = home
	}
	res := &InstallResult{}
	for _, a := range targets {
		switch a {
		case "claude":
			rels := []string{".claude/settings.json"}
			if sc == "local" {
				rels = []string{".claude/settings.local.json"}
			}
			for _, rel := range rels {
				if changed, err := stripLoupHooksJSON(filepath.Join(baseDir, filepath.FromSlash(rel))); err != nil {
					return nil, err
				} else if changed {
					res.Files = append(res.Files, rel)
				}
			}
		case "codex":
			rel := ".codex/hooks.json"
			if changed, err := stripLoupHooksJSON(filepath.Join(baseDir, filepath.FromSlash(rel))); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "cursor":
			rel := ".cursor/hooks.json"
			if changed, err := stripLoupHooksJSON(filepath.Join(baseDir, filepath.FromSlash(rel))); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "opencode":
			rel := ".opencode/plugins/loup-hook.js"
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				full = filepath.Join(baseDir, ".config", "opencode", "plugins", "loup-hook.js")
				rel = full
			}
			if err := os.Remove(full); err == nil {
				removeDirIfEmpty(filepath.Dir(full))
				removeDirIfEmpty(filepath.Dir(filepath.Dir(full)))
				res.Files = append(res.Files, rel)
			}
		case "gemini":
			rel := ".gemini/settings.json"
			if changed, err := stripLoupHooksJSON(filepath.Join(baseDir, filepath.FromSlash(rel))); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "antigravity":
			rel := ".agents/hooks.json"
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				full = filepath.Join(baseDir, ".gemini", "config", "hooks.json")
				rel = full
			}
			if changed, err := stripAntigravityHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "windsurf":
			rel := ".windsurf/hooks.json"
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				full = filepath.Join(baseDir, ".codeium", "windsurf", "hooks.json")
				rel = full
			}
			if changed, err := stripLoupHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "grok":
			rel := ".grok/hooks/loup.json"
			if changed, err := stripLoupHooksJSON(filepath.Join(baseDir, filepath.FromSlash(rel))); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		}
	}
	if sc == "local" && repoRoot != "" {
		if r, _, oErr := gitrepo.OpenFast(context.Background(), repoRoot); oErr == nil && r != nil && r.CommonDir != "" {
			_ = clearLocalHookExcludes(r.CommonDir)
		}
	}
	return res, nil
}

// InstallGitHook installs an optional idempotent `pre-commit` git hook in `<git-common-dir>/hooks/pre-commit`.
func InstallGitHook(commonGitDir string, dryRun bool) (string, error) {
	if commonGitDir == "" {
		return "", fmt.Errorf("missing git common directory")
	}
	hookPath := filepath.Join(commonGitDir, "hooks", "pre-commit")
	const markerStart = "# --- LOUP-PRE-COMMIT-START ---"
	const markerEnd = "# --- LOUP-PRE-COMMIT-END ---"
	snippet := markerStart + "\nif command -v loup >/dev/null 2>&1; then\n  loup check --mode fast --uncommitted || exit $?\nfi\n" + markerEnd + "\n"

	existing := ""
	if raw, err := os.ReadFile(hookPath); err == nil {
		existing = string(raw)
	}
	if strings.Contains(existing, markerStart) {
		return hookPath, nil
	}
	var next string
	if strings.TrimSpace(existing) == "" {
		next = "#!/bin/sh\n" + snippet
	} else {
		if !strings.HasSuffix(existing, "\n") {
			existing += "\n"
		}
		next = existing + "\n" + snippet
	}
	if !dryRun {
		if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(hookPath, []byte(next), 0o755); err != nil {
			return "", err
		}
	}
	return hookPath, nil
}

func resolveAgents(agent string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "", "all":
		return []string{"claude", "codex", "cursor", "opencode"}, nil
	case "every":
		return []string{"claude", "codex", "cursor", "opencode", "gemini", "antigravity", "windsurf", "grok"}, nil
	case "claude", "codex", "cursor", "opencode", "gemini", "antigravity", "windsurf", "grok":
		return []string{strings.ToLower(strings.TrimSpace(agent))}, nil
	case "agy":
		return []string{"antigravity"}, nil
	default:
		return nil, fmt.Errorf("unsupported agent %q (expected claude | codex | cursor | opencode | gemini | antigravity | windsurf | grok | all)", agent)
	}
}

func mergeClaudeOrCodexHooks(filePath, agentName, binCmd, profile string, dryRun bool) error {
	doc, err := readJSONObject(filePath)
	if err != nil {
		return err
	}
	hooksObj, _ := doc["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}

	desired := map[string]map[string]any{
		"PreToolUse": {
			"matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|shell|shell_command|exec_command|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook pre --agent " + agentName, "timeout": 15}},
		},
		"Stop": {
			"hooks": []any{map[string]any{"type": "command", "command": binCmd + " hook stop --agent " + agentName, "timeout": 30}},
		},
	}
	if profile == "standard" || profile == "full" {
		desired["PostToolUse"] = map[string]any{
			"matcher": "Edit|Write|MultiEdit|NotebookEdit|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook post --agent " + agentName, "timeout": 15}},
		}
		desired["SubagentStop"] = map[string]any{
			"hooks": []any{map[string]any{"type": "command", "command": binCmd + " hook subagent-stop --agent " + agentName, "timeout": 30}},
		}
	}
	// Spec 15C.3: Compaction continuity fires ONLY at compaction (0ms on hot path!) — enabled by default for Claude!
	if agentName != "codex" {
		desired["PreCompact"] = map[string]any{
			"hooks": []any{map[string]any{"type": "command", "command": binCmd + " hook pre-compact --agent " + agentName, "timeout": 15}},
		}
		desired["SessionStart"] = map[string]any{
			"matcher": "compact",
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook session-start --agent " + agentName, "timeout": 15}},
		}
	}

	for _, eventName := range []string{"PreToolUse", "PostToolUse", "Stop", "SubagentStop", "PreCompact", "SessionStart"} {
		existing, _ := hooksObj[eventName].([]any)
		filtered, _ := filterOutLoupHooks(existing)
		if entry, ok := desired[eventName]; ok {
			filtered = append(filtered, entry)
			hooksObj[eventName] = filtered
		} else if len(filtered) == 0 {
			delete(hooksObj, eventName)
		} else {
			hooksObj[eventName] = filtered
		}
	}
	doc["hooks"] = hooksObj

	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

func mergeCursorHooks(filePath, binCmd, profile string, dryRun bool) error {
	doc, err := readJSONObject(filePath)
	if err != nil {
		return err
	}
	if _, ok := doc["version"]; !ok {
		doc["version"] = 1
	}
	hooksObj, _ := doc["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}
	desired := map[string]map[string]any{
		"beforeShellExecution": {"command": binCmd + " hook pre --agent cursor", "timeout": 15},
		"preToolUse":           {"matcher": "Shell|Bash|Terminal|Write|Edit|MultiEdit|StrReplace|Delete", "command": binCmd + " hook pre --agent cursor", "timeout": 15},
		"stop":                 {"command": binCmd + " hook stop --agent cursor", "timeout": 30},
	}
	if profile == "standard" || profile == "full" {
		desired["afterFileEdit"] = map[string]any{"command": binCmd + " hook post --agent cursor", "timeout": 15}
	}
	for _, eventName := range []string{"beforeShellExecution", "preToolUse", "afterFileEdit", "stop"} {
		existing, _ := hooksObj[eventName].([]any)
		filtered, _ := filterOutLoupHooks(existing)
		if entry, ok := desired[eventName]; ok {
			filtered = append(filtered, entry)
			hooksObj[eventName] = filtered
		} else if len(filtered) == 0 {
			delete(hooksObj, eventName)
		} else {
			hooksObj[eventName] = filtered
		}
	}
	doc["hooks"] = hooksObj
	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

func batchGitTracked(repoRoot string, relPaths ...string) map[string]bool {
	out := make(map[string]bool, len(relPaths))
	if len(relPaths) == 0 {
		return out
	}
	args := append([]string{"-C", repoRoot, "ls-files", "--"}, relPaths...)
	raw, err := exec.Command("git", args...).Output()
	if err != nil {
		return out
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if t := filepath.ToSlash(strings.TrimSpace(line)); t != "" {
			out[t] = true
		}
	}
	return out
}

const (
	localExcludeStart = "# --- LOUP-LOCAL-HOOKS-START ---"
	localExcludeEnd   = "# --- LOUP-LOCAL-HOOKS-END ---"
)

func addLocalHookExcludes(commonGitDir string, relPaths []string) error {
	excludePath := filepath.Join(commonGitDir, "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(excludePath), 0o755); err != nil {
		return err
	}
	raw, _ := os.ReadFile(excludePath)
	base := stripLocalExcludeBlock(string(raw))
	seen := make(map[string]bool, len(relPaths))
	var block strings.Builder
	block.WriteString(localExcludeStart + "\n")
	for _, p := range relPaths {
		np := filepath.ToSlash(strings.TrimSpace(p))
		if np != "" && !seen[np] {
			seen[np] = true
			block.WriteString(np + "\n")
		}
	}
	block.WriteString(localExcludeEnd + "\n")
	if base != "" && !strings.HasSuffix(base, "\n") {
		base += "\n"
	}
	return os.WriteFile(excludePath, []byte(base+block.String()), 0o644)
}

func clearLocalHookExcludes(commonGitDir string) error {
	excludePath := filepath.Join(commonGitDir, "info", "exclude")
	raw, err := os.ReadFile(excludePath)
	if err != nil {
		return nil
	}
	orig := string(raw)
	next := stripLocalExcludeBlock(orig)
	if next == orig {
		return nil
	}
	return os.WriteFile(excludePath, []byte(next), 0o644)
}

func stripLocalExcludeBlock(src string) string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	sIdx := strings.Index(norm, localExcludeStart)
	if sIdx < 0 {
		return norm
	}
	eIdx := strings.Index(norm[sIdx:], localExcludeEnd)
	if eIdx < 0 {
		return norm
	}
	end := sIdx + eIdx + len(localExcludeEnd)
	if end < len(norm) && norm[end] == '\n' {
		end++
	}
	return norm[:sIdx] + norm[end:]
}

func stripLoupHooksJSON(filePath string) (bool, error) {
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		return false, nil
	}
	doc, err := readJSONObject(filePath)
	if err != nil {
		return false, err
	}
	hooksObj, _ := doc["hooks"].(map[string]any)
	if hooksObj == nil {
		return false, nil
	}
	changed := false
	for eventName, rawList := range hooksObj {
		list, ok := rawList.([]any)
		if !ok {
			continue
		}
		kept, removed := filterOutLoupHooks(list)
		if removed {
			changed = true
		}
		if len(kept) == 0 {
			delete(hooksObj, eventName)
		} else {
			hooksObj[eventName] = kept
		}
	}
	if !changed {
		return false, nil
	}
	if len(hooksObj) == 0 {
		delete(doc, "hooks")
	} else {
		doc["hooks"] = hooksObj
	}
	// Clean local uninstall: delete file when only empty `{}` or Cursor's `{"version": 1}` remains!
	if len(doc) == 0 || (len(doc) == 1 && doc["version"] != nil) {
		_ = os.Remove(filePath)
		removeDirIfEmpty(filepath.Dir(filePath))
		return true, nil
	}
	return true, writeJSONObject(filePath, doc)
}

// filterOutLoupHooks removes ONLY exact Loup command objects (never sibling user hooks inside the same matcher!).
func filterOutLoupHooks(list []any) ([]any, bool) {
	kept := make([]any, 0, len(list))
	removedAny := false
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		// Flat Cursor-style entry: {"command": "loup hook pre"}
		if cmd, ok := m["command"].(string); ok && isExactLoupHookCmd(cmd) {
			removedAny = true
			continue
		}
		// Nested Claude/Codex matcher entry: {"matcher": "...", "hooks": [{"type":"command","command":"..."}, ...]}
		if inner, ok := m["hooks"].([]any); ok {
			keptInner := make([]any, 0, len(inner))
			removedInner := false
			for _, sub := range inner {
				if sm, ok := sub.(map[string]any); ok {
					if cmd, ok := sm["command"].(string); ok && isExactLoupHookCmd(cmd) {
						removedInner = true
						removedAny = true
						continue
					}
				}
				keptInner = append(keptInner, sub)
			}
			if removedInner {
				if len(keptInner) == 0 {
					continue // Drop matcher group only if Loup was its sole hook!
				}
				clone := make(map[string]any, len(m))
				for k, v := range m {
					clone[k] = v
				}
				clone["hooks"] = keptInner
				kept = append(kept, clone)
				continue
			}
		}
		kept = append(kept, item)
	}
	return kept, removedAny
}

func isExactLoupHookCmd(cmd string) bool {
	fields := splitHookCommandTokens(cmd)
	if len(fields) < 3 || !isLoupBinaryToken(fields[0]) || fields[1] != "hook" {
		return false
	}
	switch fields[2] {
	case "pre", "post", "stop", "pre-compact", "session-start", "subagent-stop":
	default:
		return false
	}
	// Matches `<loup> hook pre` OR `<loup> hook pre --agent <name>` (never user custom wrappers!)
	if len(fields) == 3 {
		return true
	}
	return len(fields) == 5 && fields[3] == "--agent"
}

func readJSONObject(filePath string) (map[string]any, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]any), nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return make(map[string]any), nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filePath, err)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	return doc, nil
}

func writeJSONObject(filePath string, doc map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filePath, append(raw, '\n'), 0o644)
}
