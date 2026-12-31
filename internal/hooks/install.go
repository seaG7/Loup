package hooks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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
// (`claude`, `cursor`, `codex`, `antigravity`, or `all`) at repo scope using the default minimal profile.
func Install(repoRoot, agent string, dryRun bool) (*InstallResult, error) {
	return InstallWithProfile(repoRoot, agent, "repo", "minimal", dryRun)
}

// InstallWithScope installs native Loup hooks at `scope` (`local`, `repo`, or `global`) with the minimal profile.
func InstallWithScope(repoRoot, agent, scope string, dryRun bool) (*InstallResult, error) {
	return InstallWithProfile(repoRoot, agent, scope, "minimal", dryRun)
}

// InstallWithProfile installs native Loup hooks at `scope` (`local` | `repo` | `global`)
// and `profile` (`minimal` | `standard` | `full`):
//   - "minimal" (default) / "standard": PreToolUse (fast guard) + Stop (diff gate) + Claude compact-only PreCompact/SessionStart
//   - "full": opts into PostToolUse + SubagentStop (extra OS spawns per edit/subagent)
//
// In "local" scope, non-Claude agents (`codex`, `cursor`, `antigravity`) install locally into untracked files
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
	case "", "minimal":
		prof = "minimal"
	case "standard", "full":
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
				".claude/settings.local.json", ".codex/hooks.json", ".cursor/hooks.json", ".agents/hooks.json",
			)
		}
	}

	binCmd, _ := ResolveHookBinary(sc)
	res := &InstallResult{}
	var localExcludes []string
	for _, a := range targets {
		switch a {
		case "claude":
			rel := ".claude/settings.json"
			if sc == "local" {
				rel = ".claude/settings.local.json"
				if trackedLocal[rel] {
					res.Skipped = append(res.Skipped, SkippedHook{
						Agent:        "claude",
						Path:         rel,
						Reason:       "tracked team file (not overwritten in --local mode)",
						SuggestedCmd: "loup hook install --agent claude --scope global",
					})
					continue
				}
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

// UninstallWithScope removes Loup hook entries for the given scope (`local`, `repo`, or `global`),
// including legacy Tier-2 configs (`opencode`, `gemini`, `windsurf`, `grok`) for clean migration.
func UninstallWithScope(repoRoot, agent, scope string) (*InstallResult, error) {
	targets, err := resolveUninstallAgents(agent)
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
	var tracked map[string]bool
	if sc == "local" && repoRoot != "" {
		tracked = batchGitTracked(repoRoot,
			".codex/hooks.json",
			".cursor/hooks.json",
			".agents/hooks.json",
			".opencode/plugins/loup-hook.js",
			".gemini/settings.json",
			".windsurf/hooks.json",
			".grok/hooks/loup.json",
		)
	}
	reportPath := func(rel, full string) string {
		if sc == "global" {
			return full
		}
		return rel
	}
	for _, a := range targets {
		switch a {
		case "claude":
			rels := []string{".claude/settings.json"}
			if sc == "local" {
				rels = []string{".claude/settings.local.json"}
			}
			for _, rel := range rels {
				full := filepath.Join(baseDir, filepath.FromSlash(rel))
				if changed, err := stripLoupHooksJSON(full); err != nil {
					return nil, err
				} else if changed {
					res.Files = append(res.Files, reportPath(rel, full))
				}
			}
		case "codex":
			rel := ".codex/hooks.json"
			if sc == "local" && tracked[rel] {
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if changed, err := stripLoupHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, reportPath(rel, full))
			}
		case "cursor":
			rel := ".cursor/hooks.json"
			if sc == "local" && tracked[rel] {
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if changed, err := stripLoupHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, reportPath(rel, full))
			}
		case "opencode":
			rel := ".opencode/plugins/loup-hook.js"
			if sc == "local" && tracked[rel] {
				continue
			}
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				full = filepath.Join(baseDir, ".config", "opencode", "plugins", "loup-hook.js")
			}
			if err := os.Remove(full); err == nil {
				removeDirIfEmpty(filepath.Dir(full))
				removeDirIfEmpty(filepath.Dir(filepath.Dir(full)))
				res.Files = append(res.Files, reportPath(rel, full))
			}
		case "gemini":
			rel := ".gemini/settings.json"
			if sc == "local" && tracked[rel] {
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if changed, err := stripLoupHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, reportPath(rel, full))
			}
		case "antigravity":
			rel := ".agents/hooks.json"
			if sc == "local" && tracked[rel] {
				continue
			}
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				full = filepath.Join(baseDir, ".gemini", "config", "hooks.json")
			}
			if changed, err := stripAntigravityHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, reportPath(rel, full))
			}
		case "windsurf":
			rel := ".windsurf/hooks.json"
			if sc == "local" && tracked[rel] {
				continue
			}
			full := filepath.Join(repoRoot, filepath.FromSlash(rel))
			if sc == "global" {
				full = filepath.Join(baseDir, ".codeium", "windsurf", "hooks.json")
			}
			if changed, err := stripLoupHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, reportPath(rel, full))
			}
		case "grok":
			rel := ".grok/hooks/loup.json"
			if sc == "local" && tracked[rel] {
				continue
			}
			full := filepath.Join(baseDir, filepath.FromSlash(rel))
			if changed, err := stripLoupHooksJSON(full); err != nil {
				return nil, err
			} else if changed {
				res.Files = append(res.Files, reportPath(rel, full))
			}
		}
	}
	if sc == "local" && repoRoot != "" {
		if r, _, oErr := gitrepo.OpenFast(context.Background(), repoRoot); oErr == nil && r != nil && r.CommonDir != "" {
			if r.GitDir == r.CommonDir && !HasSiblingWorktrees(r.CommonDir) {
				_ = clearLocalHookExcludes(r.CommonDir)
			}
		}
	}
	return res, nil
}

// CheckGitHooksPath returns the configured `core.hooksPath` if non-empty (e.g. `.husky`, `.lefthook`),
// or empty string when Git uses the default `<git-common-dir>/hooks` directory.
func CheckGitHooksPath(repoRoot string) string {
	if repoRoot == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	out, err := gitrepo.NewCommand(ctx, repoRoot, "--no-optional-locks", "config", "--get", "core.hooksPath").Output()
	if err != nil {
		return ""
	}
	hp := strings.TrimSpace(string(out))
	clean := filepath.ToSlash(filepath.Clean(hp))
	if hp == "" || clean == ".git/hooks" {
		return ""
	}
	return hp
}

// InstallGitHook installs an optional idempotent `pre-commit` git hook in `<git-common-dir>/hooks/pre-commit`.
// Handles existing hooks safely: ignores heredocs and FD redirections (`exec 1>&2`), inserts directly before
// a top-level command-replacing `exec`, or right after the shebang/header comments if `exec` is inside an `if`/`elif` block.
func InstallGitHook(commonGitDir string, dryRun bool) (string, error) {
	if commonGitDir == "" {
		return "", fmt.Errorf("missing git common directory")
	}
	hookPath := filepath.Join(commonGitDir, "hooks", "pre-commit")
	const markerStart = "# --- LOUP-PRE-COMMIT-START ---"
	const markerEnd = "# --- LOUP-PRE-COMMIT-END ---"
	binCmd, _ := ResolveHookBinary("local")
	snippet := markerStart + "\nif command -v loup >/dev/null 2>&1; then\n  loup check --mode fast --staged || exit $?\nelif [ -x " + binCmd + " ]; then\n  " + binCmd + " check --mode fast --staged || exit $?\nfi\n" + markerEnd + "\n"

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
		norm := strings.ReplaceAll(existing, "\r\n", "\n")
		lines := strings.Split(norm, "\n")
		topExecIdx := -1
		hasIndentedExec := false
		firstCodeIdx := -1
		heredocEnd := ""
		heredocStripTab := false
		for i, ln := range lines {
			if heredocEnd != "" {
				chk := ln
				if heredocStripTab {
					chk = strings.TrimLeft(chk, "\t")
				}
				if strings.TrimSpace(chk) == heredocEnd {
					heredocEnd = ""
					heredocStripTab = false
				}
				continue
			}
			tr := strings.TrimSpace(ln)
			if tr == "" || strings.HasPrefix(tr, "#") {
				continue
			}
			if firstCodeIdx < 0 {
				firstCodeIdx = i
			}
			if endTok, stripTab, ok := parseShellHeredocStart(tr); ok {
				heredocEnd = endTok
				heredocStripTab = stripTab
				continue
			}
			if isCommandReplacingExec(tr) {
				if ln == tr || (!strings.HasPrefix(ln, " ") && !strings.HasPrefix(ln, "\t")) {
					topExecIdx = i
					break
				}
				hasIndentedExec = true
			}
		}
		insertIdx := -1
		if topExecIdx >= 0 {
			insertIdx = topExecIdx
		} else if hasIndentedExec && firstCodeIdx >= 0 {
			insertIdx = firstCodeIdx
		}
		if insertIdx >= 0 {
			before := strings.Join(lines[:insertIdx], "\n")
			after := strings.Join(lines[insertIdx:], "\n")
			if before != "" && !strings.HasSuffix(before, "\n") {
				before += "\n"
			}
			next = before + snippet + "\n" + after
			if !strings.HasSuffix(next, "\n") {
				next += "\n"
			}
		} else {
			if !strings.HasSuffix(norm, "\n") {
				norm += "\n"
			}
			next = norm + "\n" + snippet
		}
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

// isCommandReplacingExec reports whether a trimmed shell line invokes `exec <cmd>` (replacing the shell process)
// rather than an FD redirection such as `exec 1>&2`, `exec 2>&1`, or `exec >/dev/null`.
func isCommandReplacingExec(trimmed string) bool {
	var rest string
	if r, ok := strings.CutPrefix(trimmed, "exec "); ok {
		rest = strings.TrimSpace(r)
	} else if r, ok := strings.CutPrefix(trimmed, "exec\t"); ok {
		rest = strings.TrimSpace(r)
	} else {
		return false
	}
	if rest == "" {
		return false
	}
	tok := strings.Fields(rest)[0]
	if tok == "--" {
		fields := strings.Fields(rest)
		return len(fields) > 1
	}
	// Pure FD redirection: `<file`, `>file`, `1>&2`, `2>/dev/null`, `3<&-`
	if strings.HasPrefix(tok, "<") || strings.HasPrefix(tok, ">") {
		return false
	}
	i := 0
	for i < len(tok) && tok[i] >= '0' && tok[i] <= '9' {
		i++
	}
	if i > 0 && i < len(tok) && (tok[i] == '<' || tok[i] == '>') {
		return false
	}
	return true
}

func parseShellHeredocStart(trimmed string) (delim string, stripTabs bool, ok bool) {
	idx := strings.Index(trimmed, "<<")
	if idx < 0 || (idx+2 < len(trimmed) && trimmed[idx+2] == '<') {
		return "", false, false // Ignore here-strings `<<<`
	}
	rest := trimmed[idx+2:]
	if strings.HasPrefix(rest, "-") {
		stripTabs = true
		rest = rest[1:]
	}
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" {
		return "", false, false
	}
	var tok strings.Builder
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == ' ' || c == '\t' || c == ';' || c == '|' || c == '&' || c == ')' {
			break
		}
		if c == '\'' || c == '"' || c == '\\' {
			continue
		}
		tok.WriteByte(c)
	}
	if tok.Len() == 0 {
		return "", false, false
	}
	return tok.String(), stripTabs, true
}

func resolveAgents(agent string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "", "all", "every":
		return []string{"claude", "codex", "cursor", "antigravity"}, nil
	case "claude", "codex", "cursor", "antigravity":
		return []string{strings.ToLower(strings.TrimSpace(agent))}, nil
	case "agy":
		return []string{"antigravity"}, nil
	default:
		return nil, fmt.Errorf("unsupported Tier-1 native hook agent %q (supported: claude | codex | cursor | antigravity | all; other agents use .agents/skills/loup/SKILL.md + CLI)", agent)
	}
}

func resolveUninstallAgents(agent string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "", "all", "every":
		return []string{"claude", "codex", "cursor", "antigravity", "opencode", "gemini", "windsurf", "grok"}, nil
	case "claude", "codex", "cursor", "antigravity", "opencode", "gemini", "windsurf", "grok":
		return []string{strings.ToLower(strings.TrimSpace(agent))}, nil
	case "agy":
		return []string{"antigravity"}, nil
	default:
		return nil, fmt.Errorf("unsupported agent %q (expected claude | codex | cursor | antigravity | all)", agent)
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
	if profile == "full" {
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
		"preToolUse": {"matcher": "Shell|Bash|Terminal|Write|Edit|MultiEdit|StrReplace|Delete", "command": binCmd + " hook pre --agent cursor", "timeout": 15},
		"stop":       {"command": binCmd + " hook stop --agent cursor", "timeout": 30},
	}
	if profile == "full" {
		desired["afterFileEdit"] = map[string]any{"command": binCmd + " hook post --agent cursor", "timeout": 15}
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
	args := append([]string{"-C", repoRoot, "--no-optional-locks", "ls-files", "--"}, relPaths...)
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
	cleaned := stripJSONCAndTrailingCommas(string(raw))
	if len(strings.TrimSpace(cleaned)) == 0 {
		return make(map[string]any), nil
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(cleaned), &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", filePath, err)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	return doc, nil
}

// stripJSONCAndTrailingCommas removes `//` line comments, `/* */` block comments, and trailing commas
// before `}` or `]` outside quoted string literals so JSONC agent configs parse cleanly.
func stripJSONCAndTrailingCommas(s string) string {
	// Pass 1: strip comments string-safely
	var noComments strings.Builder
	noComments.Grow(len(s))
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			noComments.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				noComments.WriteByte(s[i])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			noComments.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '/' {
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if i < len(s) {
				noComments.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < len(s) && s[i+1] == '*' {
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			i++
			continue
		}
		noComments.WriteByte(c)
	}
	// Pass 2: strip trailing commas before `}` or `]` string-safely
	src := noComments.String()
	var out strings.Builder
	out.Grow(len(src))
	inStr = false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out.WriteByte(c)
			if c == '\\' && i+1 < len(src) {
				i++
				out.WriteByte(src[i])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n') {
				j++
			}
			if j < len(src) && (src[j] == '}' || src[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String()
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
