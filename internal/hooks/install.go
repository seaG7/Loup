package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// InstallResult lists agent hook configuration files created, updated, or removed.
type InstallResult struct {
	Files []string
}

// Install merges idempotent Loup native hook entries into the chosen agent config(s)
// (`claude`, `cursor`, `codex`, `opencode`, or `all`) WITHOUT clobbering existing user hooks.
func Install(repoRoot, agent string, dryRun bool) (*InstallResult, error) {
	targets, err := resolveAgents(agent)
	if err != nil {
		return nil, err
	}
	res := &InstallResult{}
	for _, a := range targets {
		switch a {
		case "claude":
			rel := ".claude/settings.json"
			if err := mergeClaudeOrCodexHooks(filepath.Join(repoRoot, filepath.FromSlash(rel)), "claude", dryRun); err != nil {
				return nil, err
			}
			res.Files = append(res.Files, rel)
		case "codex":
			rel := ".codex/hooks.json"
			if err := mergeClaudeOrCodexHooks(filepath.Join(repoRoot, filepath.FromSlash(rel)), "codex", dryRun); err != nil {
				return nil, err
			}
			res.Files = append(res.Files, rel)
		case "cursor":
			rel := ".cursor/hooks.json"
			if err := mergeCursorHooks(filepath.Join(repoRoot, filepath.FromSlash(rel)), dryRun); err != nil {
				return nil, err
			}
			res.Files = append(res.Files, rel)
		case "opencode":
			rel := ".opencode/plugins/loup-hook.js"
			if !dryRun {
				full := filepath.Join(repoRoot, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(full, []byte(openCodePluginJS), 0o644); err != nil {
					return nil, err
				}
			}
			res.Files = append(res.Files, rel)
		}
	}
	return res, nil
}

// Uninstall removes ONLY Loup hook entries from agent config files (preserving ALL sibling user hooks!).
func Uninstall(repoRoot, agent string) (*InstallResult, error) {
	targets, err := resolveAgents(agent)
	if err != nil {
		return nil, err
	}
	res := &InstallResult{}
	for _, a := range targets {
		switch a {
		case "claude":
			rel := ".claude/settings.json"
			if changed, err := stripLoupHooksJSON(filepath.Join(repoRoot, filepath.FromSlash(rel))); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "codex":
			rel := ".codex/hooks.json"
			if changed, err := stripLoupHooksJSON(filepath.Join(repoRoot, filepath.FromSlash(rel))); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "cursor":
			rel := ".cursor/hooks.json"
			if changed, err := stripLoupHooksJSON(filepath.Join(repoRoot, filepath.FromSlash(rel))); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, rel)
			}
		case "opencode":
			rel := ".opencode/plugins/loup-hook.js"
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if err := os.Remove(full); err == nil {
				res.Files = append(res.Files, rel)
			}
		}
	}
	return res, nil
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

func mergeClaudeOrCodexHooks(filePath, agentName string, dryRun bool) error {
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
			"matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|shell|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": "loup hook pre --agent " + agentName}},
		},
		"PostToolUse": {
			"matcher": "Edit|Write|MultiEdit|NotebookEdit|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": "loup hook post --agent " + agentName}},
		},
		"Stop": {
			"hooks": []any{map[string]any{"type": "command", "command": "loup hook stop --agent " + agentName}},
		},
	}

	for eventName, entry := range desired {
		existing, _ := hooksObj[eventName].([]any)
		filtered, _ := filterOutLoupHooks(existing)
		filtered = append(filtered, entry)
		hooksObj[eventName] = filtered
	}
	doc["hooks"] = hooksObj

	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

func mergeCursorHooks(filePath string, dryRun bool) error {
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
		"beforeShellExecution": {"command": "loup hook pre --agent cursor"},
		"afterFileEdit":        {"command": "loup hook post --agent cursor"},
		"stop":                 {"command": "loup hook stop --agent cursor"},
	}
	for eventName, entry := range desired {
		existing, _ := hooksObj[eventName].([]any)
		filtered, _ := filterOutLoupHooks(existing)
		filtered = append(filtered, entry)
		hooksObj[eventName] = filtered
	}
	doc["hooks"] = hooksObj
	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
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
	case "pre", "post", "stop":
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

const openCodePluginJS = `// Auto-generated by loup hook install (thin bridge to pure-Go loup binary, $0 LLM).
import { spawnSync } from "node:child_process";

function runLoupHook(phase, payload) {
  const res = spawnSync("loup", ["hook", phase, "--agent", "opencode"], {
    input: JSON.stringify(payload),
    encoding: "utf8",
  });
  if (res.error) {
    console.error("[loup-hook] unable to invoke loup binary on PATH:", res.error.message);
    return null;
  }
  if (res.status === 2) {
    throw new Error((res.stderr || "Blocked by loup hook").trim());
  }
  if (res.stdout && res.stdout.trim().startsWith("{")) {
    try { return JSON.parse(res.stdout); } catch { return null; }
  }
  return null;
}

export const LoupPlugin = async () => ({
  "tool.execute.before": async (input, output) => {
    const out = runLoupHook("pre", {
      session_id: input?.sessionID ?? "",
      tool_name: input?.tool ?? "",
      tool_input: output?.args ?? input?.args ?? {},
    });
    const updatedCmd = out?.hookSpecificOutput?.updatedInput?.command;
    if (updatedCmd && output?.args && typeof output.args.command === "string") {
      output.args.command = updatedCmd;
    }
    const ctx = out?.hookSpecificOutput?.additionalContext;
    if (ctx && typeof ctx === "string") {
      console.error(ctx);
    }
  },
  "tool.execute.after": async (input, output) => {
    const out = runLoupHook("post", {
      session_id: input?.sessionID ?? "",
      tool_name: input?.tool ?? "",
      tool_input: input?.args ?? output?.args ?? {},
    });
    const ctx = out?.hookSpecificOutput?.additionalContext;
    if (ctx && typeof ctx === "string") {
      if (output && typeof output.output === "string") {
        output.output = output.output + "\n\n" + ctx;
      } else {
        console.error(ctx);
      }
    }
  },
});
`
