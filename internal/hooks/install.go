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
			trackedLocal = batchGitTracked(repoRoot, ".codex/hooks.json", ".cursor/hooks.json", ".opencode/plugins/loup-hook.js")
		}
	}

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
			if err := mergeClaudeOrCodexHooks(full, "claude", prof, dryRun); err != nil {
				return nil, err
			}
			if sc == "global" {
				res.Files = append(res.Files, full)
			} else {
				res.Files = append(res.Files, rel)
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
			if err := mergeClaudeOrCodexHooks(full, "codex", prof, dryRun); err != nil {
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
			if err := mergeCursorHooks(full, prof, dryRun); err != nil {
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
				if err := os.WriteFile(full, []byte(renderOpenCodePluginJS(prof)), 0o644); err != nil {
					return nil, err
				}
			}
			res.Files = append(res.Files, rel)
			if sc == "local" {
				localExcludes = append(localExcludes, rel)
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
	case "claude", "codex", "cursor", "opencode":
		return []string{strings.ToLower(strings.TrimSpace(agent))}, nil
	default:
		return nil, fmt.Errorf("unsupported agent %q (expected claude | codex | cursor | opencode | all)", agent)
	}
}

func mergeClaudeOrCodexHooks(filePath, agentName, profile string, dryRun bool) error {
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
			"hooks":   []any{map[string]any{"type": "command", "command": "loup hook pre --agent " + agentName, "timeout": 15}},
		},
		"Stop": {
			"hooks": []any{map[string]any{"type": "command", "command": "loup hook stop --agent " + agentName, "timeout": 30}},
		},
	}
	if profile == "standard" || profile == "full" {
		desired["PostToolUse"] = map[string]any{
			"matcher": "Edit|Write|MultiEdit|NotebookEdit|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": "loup hook post --agent " + agentName, "timeout": 15}},
		}
		desired["SubagentStop"] = map[string]any{
			"hooks": []any{map[string]any{"type": "command", "command": "loup hook subagent-stop --agent " + agentName, "timeout": 30}},
		}
	}
	if profile == "full" && agentName != "codex" {
		desired["PreCompact"] = map[string]any{
			"hooks": []any{map[string]any{"type": "command", "command": "loup hook pre-compact --agent " + agentName, "timeout": 15}},
		}
		desired["SessionStart"] = map[string]any{
			"matcher": "compact",
			"hooks":   []any{map[string]any{"type": "command", "command": "loup hook session-start --agent " + agentName, "timeout": 15}},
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

func mergeCursorHooks(filePath, profile string, dryRun bool) error {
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
		"beforeShellExecution": {"command": "loup hook pre --agent cursor", "timeout": 15},
		"preToolUse":           {"matcher": "Write|Edit|MultiEdit|StrReplace|Delete", "command": "loup hook pre --agent cursor", "timeout": 15},
		"stop":                 {"command": "loup hook stop --agent cursor", "timeout": 30},
	}
	if profile == "standard" || profile == "full" {
		desired["afterFileEdit"] = map[string]any{"command": "loup hook post --agent cursor", "timeout": 15}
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
	fields := strings.Fields(strings.TrimSpace(cmd))
	if len(fields) < 3 || fields[0] != "loup" || fields[1] != "hook" {
		return false
	}
	switch fields[2] {
	case "pre", "post", "stop", "pre-compact", "session-start", "subagent-stop":
	default:
		return false
	}
	// Matches `loup hook pre` OR `loup hook pre --agent claude` (never user custom wrappers!)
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

func renderOpenCodePluginJS(profile string) string {
	enablePost := "true"
	if profile == "minimal" {
		enablePost = "false"
	}
	return `// Auto-generated by loup hook install (thin async bridge to pure-Go loup binary, $0 LLM).
import { spawn } from "node:child_process";

const SHELL_TOOLS = new Set(["bash", "shell", "exec", "exec_command", "terminal"]);
const EDIT_TOOLS = new Set(["edit", "write", "multiedit", "apply_patch", "patch", "notebookedit"]);
const MAX_PENDING_JIT = 64;
const ENABLE_POST_HOOK = ` + enablePost + `;

function runLoupHook(phase, payload, cwd) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const timeoutMs = phase === "stop" ? 30000 : 15000;
    const child = spawn("loup", ["hook", phase, "--agent", "opencode"], {
      cwd: cwd || undefined,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => { try { child.kill(); } catch (err) { void err; } done({ blocked: false, out: null, stderr: "" }); }, timeoutMs);
    child.stdout?.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr?.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", (err) => {
      clearTimeout(timer);
      console.error("[loup-hook] unable to invoke loup binary on PATH:", err.message);
      done({ blocked: false, out: null, stderr: "" });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code === 2) return done({ blocked: true, out: null, stderr: (stderr || "Blocked by loup hook").trim() });
      if (stdout.trim().startsWith("{")) {
        try { return done({ blocked: false, out: JSON.parse(stdout), stderr: "" }); } catch (err) { void err; }
      }
      done({ blocked: false, out: null, stderr: "" });
    });
    try { child.stdin?.end(JSON.stringify(payload)); } catch (err) { void err; }
  });
}

export const LoupPlugin = async (pluginCtx = {}) => {
  const workDir = pluginCtx?.worktree || pluginCtx?.directory || undefined;
  const pendingJIT = new Map();
  const stopRanSessions = new Set();

  return {
    "tool.execute.before": async (input, output) => {
      const tool = String(input?.tool ?? "").toLowerCase();
      if (!SHELL_TOOLS.has(tool) && !EDIT_TOOLS.has(tool)) return;
      const sid = input?.sessionID || "default";
      const res = await runLoupHook("pre", { session_id: sid, tool_name: tool, tool_input: output?.args ?? input?.args ?? {} }, workDir);
      if (res.blocked) throw new Error(res.stderr);
      const updatedCmd = res.out?.hookSpecificOutput?.updatedInput?.command ?? res.out?.hookSpecificOutput?.updatedInput?.cmd;
      if (updatedCmd && output?.args) {
        if (typeof output.args.command === "string") output.args.command = updatedCmd;
        else if (typeof output.args.cmd === "string") output.args.cmd = updatedCmd;
      }
      const ctx = res.out?.hookSpecificOutput?.additionalContext;
      if (ctx && typeof ctx === "string" && EDIT_TOOLS.has(tool)) {
        const key = sid + ":" + (input?.callID ?? tool);
        if (pendingJIT.size >= MAX_PENDING_JIT) pendingJIT.delete(pendingJIT.keys().next().value);
        pendingJIT.set(key, ctx);
      }
    },
    "tool.execute.after": async (input, output) => {
      const tool = String(input?.tool ?? "").toLowerCase();
      const sid = input?.sessionID || "default";
      if (SHELL_TOOLS.has(tool) || EDIT_TOOLS.has(tool)) stopRanSessions.delete(sid);
      if (!EDIT_TOOLS.has(tool)) return;
      const key = sid + ":" + (input?.callID ?? tool);
      const preCtx = pendingJIT.get(key) || "";
      pendingJIT.delete(key);
      let postCtx = "";
      if (ENABLE_POST_HOOK) {
        const res = await runLoupHook("post", { session_id: sid, tool_name: tool, tool_input: input?.args ?? output?.args ?? {} }, workDir);
        if (res.blocked) throw new Error(res.stderr);
        postCtx = res.out?.hookSpecificOutput?.additionalContext || "";
      }
      const notes = [preCtx, postCtx].filter(Boolean).join("\n\n");
      if (notes && output && typeof output.output === "string") output.output = output.output + "\n\n" + notes;
    },
    "event": async ({ event }) => {
      if (event?.type !== "session.idle") return;
      const sid = event?.properties?.sessionID || event?.sessionID || "default";
      if (stopRanSessions.has(sid)) return;
      stopRanSessions.add(sid);
      const res = await runLoupHook("stop", { hook_event_name: "Stop", session_id: sid, stop_hook_active: false }, workDir);
      if (res.blocked && res.stderr) {
        if (typeof pluginCtx?.client?.session?.prompt === "function") {
          try { await pluginCtx.client.session.prompt({ path: { id: sid }, body: { parts: [{ type: "text", text: res.stderr }] } }); return; } catch (err) { void err; }
        }
        console.error(res.stderr);
      }
    },
  };
};
`
}
