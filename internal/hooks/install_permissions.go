package hooks

import (
	"slices"
	"strings"
)

// claudeZeroWriteAllowPerms lists ONLY strictly zero-write Loup CLI commands merged into
// `.claude/settings.local.json` (`permissions.allow`) so Claude Code never stalls for user
// approval on read-only Loup context/diagnostic commands. Mutating commands (`check --fix`,
// `init`, `kb add`, `wrap`) are NEVER added here (for `auto_wrap`, use `hooks.auto_wrap_allow`).
var claudeZeroWriteAllowPerms = []string{
	"Bash(loup ctx:*)",
	"Bash(loup doctor:*)",
	"Bash(loup kb list:*)",
	"Bash(loup check --format agent)",
}

func isLoupManagedClaudePermission(entry string) bool {
	return slices.Contains(claudeZeroWriteAllowPerms, strings.TrimSpace(entry))
}

// mergeClaudeLocalPermissions idempotently appends Loup's strictly zero-write permissions into
// `.claude/settings.local.json` (`permissions.allow`) while preserving all user entries.
func mergeClaudeLocalPermissions(doc map[string]any) {
	if doc == nil {
		return
	}
	perms, _ := doc["permissions"].(map[string]any)
	if perms == nil {
		perms = make(map[string]any)
	}
	existing, _ := perms["allow"].([]any)
	have := make(map[string]bool, len(existing))
	for _, item := range existing {
		if s, ok := item.(string); ok {
			have[strings.TrimSpace(s)] = true
		}
	}
	for _, perm := range claudeZeroWriteAllowPerms {
		if !have[perm] {
			existing = append(existing, perm)
			have[perm] = true
		}
	}
	perms["allow"] = existing
	doc["permissions"] = perms
}

// stripClaudeLoupPermissions surgically removes ONLY Loup-managed entries from `permissions.allow`
// (preserving all user-defined permissions), deleting empty `allow`/`permissions` containers cleanly.
func stripClaudeLoupPermissions(doc map[string]any) bool {
	if doc == nil {
		return false
	}
	perms, ok := doc["permissions"].(map[string]any)
	if !ok || perms == nil {
		return false
	}
	existing, ok := perms["allow"].([]any)
	if !ok {
		return false
	}
	kept := make([]any, 0, len(existing))
	removed := false
	for _, item := range existing {
		if s, ok := item.(string); ok && isLoupManagedClaudePermission(s) {
			removed = true
			continue
		}
		kept = append(kept, item)
	}
	if !removed {
		return false
	}
	if len(kept) == 0 {
		delete(perms, "allow")
	} else {
		perms["allow"] = kept
	}
	if len(perms) == 0 {
		delete(doc, "permissions")
	} else {
		doc["permissions"] = perms
	}
	return true
}

// applyClaudeOrCodexHooksDoc is the SINGLE shared hook-config builder used by BOTH `install.go`
// and `upgrade.go` so `loup hook install` and `loup init --upgrade` can never drift!
// Compaction continuity (`PreCompact` + `SessionStart`) is enabled for both Claude and Codex (0ms on hot path!).
// Zero-write `permissions.allow` is merged ONLY when `includeLocalPerms == true` (`.claude/settings.local.json`).
func applyClaudeOrCodexHooksDoc(doc map[string]any, agentName, binCmd, profile string, includeLocalPerms bool) {
	hooksObj, _ := doc["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}
	sessionMatcher := "compact"
	if profile != "minimal" {
		sessionMatcher = "startup|compact"
	}
	desired := map[string]map[string]any{
		"PreToolUse": {
			"matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|shell|shell_command|exec_command|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook pre --agent " + agentName, "timeout": float64(15)}},
		},
		"Stop": {
			"hooks": []any{map[string]any{"type": "command", "command": binCmd + " hook stop --agent " + agentName, "timeout": float64(30)}},
		},
		"PreCompact": {
			"hooks": []any{map[string]any{"type": "command", "command": binCmd + " hook pre-compact --agent " + agentName, "timeout": float64(15)}},
		},
		"SessionStart": {
			"matcher": sessionMatcher,
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook session-start --agent " + agentName, "timeout": float64(15)}},
		},
	}
	if profile == "full" {
		desired["PostToolUse"] = map[string]any{
			"matcher": "Edit|Write|MultiEdit|NotebookEdit|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook post --agent " + agentName, "timeout": float64(15)}},
		}
		desired["SubagentStop"] = map[string]any{
			"hooks": []any{map[string]any{"type": "command", "command": binCmd + " hook subagent-stop --agent " + agentName, "timeout": float64(30)}},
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
	if includeLocalPerms && agentName == "claude" {
		mergeClaudeLocalPermissions(doc)
	}
}

// applyCursorHooksDoc is the SINGLE shared Cursor hook builder for BOTH `install.go` and `upgrade.go`,
// including `preCompact` + `sessionStart` (`additional_context`) continuity!
func applyCursorHooksDoc(doc map[string]any, binCmd, profile string) {
	if _, ok := doc["version"]; !ok {
		doc["version"] = float64(1)
	}
	hooksObj, _ := doc["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}
	desired := map[string]map[string]any{
		"preToolUse": {"matcher": "Shell|Bash|Terminal|Write|Edit|MultiEdit|StrReplace|Delete", "command": binCmd + " hook pre --agent cursor", "timeout": float64(15)},
		"stop":       {"command": binCmd + " hook stop --agent cursor", "timeout": float64(30)},
	}
	if profile != "minimal" {
		desired["preCompact"] = map[string]any{"command": binCmd + " hook pre-compact --agent cursor", "timeout": float64(15)}
		desired["sessionStart"] = map[string]any{"command": binCmd + " hook session-start --agent cursor", "timeout": float64(15)}
	}
	if profile == "full" {
		desired["afterFileEdit"] = map[string]any{"command": binCmd + " hook post --agent cursor", "timeout": float64(15)}
	}
	for _, eventName := range []string{"beforeShellExecution", "preToolUse", "afterFileEdit", "stop", "preCompact", "sessionStart"} {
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
}

// applyAntigravityHooksDoc is the SINGLE shared Antigravity hook builder for BOTH `install.go` and `upgrade.go`.
func applyAntigravityHooksDoc(doc map[string]any, binCmd, profile string) {
	loupEntry := map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": "run_command|write_file|edit_file|replace_file_content|multi_replace_file_content|write_to_file",
				"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook pre --agent antigravity", "timeout": float64(15)}},
			},
		},
		"Stop": []any{
			map[string]any{"type": "command", "command": binCmd + " hook stop --agent antigravity", "timeout": float64(30)},
		},
	}
	if profile == "full" {
		loupEntry["PostToolUse"] = []any{
			map[string]any{
				"matcher": "write_file|edit_file|replace_file_content|multi_replace_file_content|write_to_file",
				"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook post --agent antigravity", "timeout": float64(15)}},
			},
		}
	}
	doc["loup"] = loupEntry
}
