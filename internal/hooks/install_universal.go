package hooks

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/gitrepo"
)

// ResolveHookBinary returns (shellCmdPrefix, rawBinaryPath) for hook registration:
//   - For `repo` scope (team-committed files): always returns portable ("loup", "loup") — never leaks dev home paths!
//   - For `local` / `global` scope: prefers stable PATH/shim binaries (`exec.LookPath("loup")`, `~/.local/bin/loup`)
//     BEFORE `os.Executable()` (avoids freezing versioned Homebrew Cellar / Scoop paths or `go test` temp binaries!).
func ResolveHookBinary(scope string) (shellBin string, rawBin string) {
	if strings.EqualFold(strings.TrimSpace(scope), "repo") {
		return "loup", "loup"
	}
	if p, err := exec.LookPath("loup"); err == nil && p != "" && !isTempOrTestBinary(p) {
		return quoteHookBinary(p), p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		binName := "loup"
		if runtime.GOOS == "windows" {
			binName = "loup.exe"
		}
		cands := []string{
			filepath.Join(home, ".local", "bin", binName),
			filepath.Join(home, "go", "bin", binName),
		}
		if runtime.GOOS == "windows" {
			if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
				cands = append([]string{filepath.Join(localApp, "loup", "bin", binName)}, cands...)
			}
		}
		for _, cand := range cands {
			if info, sErr := os.Stat(cand); sErr == nil && !info.IsDir() {
				return quoteHookBinary(cand), cand
			}
		}
	}
	if exe, err := os.Executable(); err == nil && exe != "" && !isTempOrTestBinary(exe) {
		return quoteHookBinary(exe), exe
	}
	return "loup", "loup"
}

func isTempOrTestBinary(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	if strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe") {
		return true
	}
	clean := filepath.Clean(p)
	tmp := filepath.Clean(os.TempDir())
	if tmp != "" && strings.HasPrefix(strings.ToLower(clean), strings.ToLower(tmp)) {
		return true
	}
	return false
}

func quoteHookBinary(p string) string {
	// Normalize Windows backslashes to forward slashes (`C:/Users/.../loup.exe`) so hooks execute
	// cleanly in BOTH Git Bash (used by Claude Code on Windows) and PowerShell/cmd.exe!
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.ContainsAny(p, " \t") {
		return `"` + strings.ReplaceAll(p, `"`, `\"`) + `"`
	}
	return p
}

// splitHookCommandTokens splits a hook command line while respecting single/double quotes
// so `"C:\Program Files\Loup\loup.exe" hook pre --agent claude` parses cleanly into exact argv tokens!
func splitHookCommandTokens(cmd string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	s := strings.TrimSpace(cmd)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
				continue
			}
			if c == '\\' && inQuote == '"' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case ' ', '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func isLoupBinaryToken(tok string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(tok), `\`, "/")))
	return base == "loup" || base == "loup.exe"
}

// mergeGeminiHooks installs native Gemini CLI hooks (`BeforeTool`, `AfterTool`, `PreCompress`, `SessionStart`)
// into `.gemini/settings.json` (or `~/.gemini/settings.json`), preserving all sibling settings & hooks!
func mergeGeminiHooks(filePath, binCmd, profile string, dryRun bool) error {
	doc, err := readJSONObject(filePath)
	if err != nil {
		return err
	}
	hooksObj, _ := doc["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}
	desired := map[string]map[string]any{
		"BeforeTool": {
			"matcher": "read_file|write_file|replace|run_shell_command",
			"hooks":   []any{map[string]any{"name": "loup-pre", "type": "command", "command": binCmd + " hook pre --agent gemini"}},
		},
		"AfterAgent": {
			"hooks": []any{map[string]any{"name": "loup-stop", "type": "command", "command": binCmd + " hook stop --agent gemini"}},
		},
		"PreCompress": {
			"hooks": []any{map[string]any{"name": "loup-pre-compact", "type": "command", "command": binCmd + " hook pre-compact --agent gemini"}},
		},
		"SessionStart": {
			"hooks": []any{map[string]any{"name": "loup-session-start", "type": "command", "command": binCmd + " hook session-start --agent gemini"}},
		},
	}
	if profile == "standard" || profile == "full" {
		desired["AfterTool"] = map[string]any{
			"matcher": "write_file|replace",
			"hooks":   []any{map[string]any{"name": "loup-post", "type": "command", "command": binCmd + " hook post --agent gemini"}},
		}
	}
	for _, ev := range []string{"BeforeTool", "AfterTool", "AfterAgent", "PreCompress", "SessionStart"} {
		existing, _ := hooksObj[ev].([]any)
		filtered, _ := filterOutLoupHooks(existing)
		if entry, ok := desired[ev]; ok {
			filtered = append(filtered, entry)
			hooksObj[ev] = filtered
		} else if len(filtered) == 0 {
			delete(hooksObj, ev)
		} else {
			hooksObj[ev] = filtered
		}
	}
	doc["hooks"] = hooksObj
	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

// mergeAntigravityHooks installs native Google Antigravity (`agy` / IDE) hooks under top-level key `"loup"`
// in `.agents/hooks.json` (or `~/.gemini/config/hooks.json`), following strict protojson rules:
//   - `PreToolUse` / `PostToolUse`: grouped with `matcher` + inner `hooks` array
//   - `Stop`: FLAT array of handler objects (NO matcher / NO inner hooks wrapper!)
func mergeAntigravityHooks(filePath, binCmd, profile string, dryRun bool) error {
	doc, err := readJSONObject(filePath)
	if err != nil {
		return err
	}
	loupEntry := map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": "run_command|write_file|edit_file|replace_file_content|multi_replace_file_content",
				"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook pre --agent antigravity", "timeout": 15}},
			},
		},
		"Stop": []any{
			map[string]any{"type": "command", "command": binCmd + " hook stop --agent antigravity", "timeout": 30},
		},
	}
	if profile == "standard" || profile == "full" {
		loupEntry["PostToolUse"] = []any{
			map[string]any{
				"matcher": "write_file|edit_file|replace_file_content|multi_replace_file_content",
				"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook post --agent antigravity", "timeout": 15}},
			},
		}
	}
	doc["loup"] = loupEntry
	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

func stripAntigravityHooksJSON(filePath string) (bool, error) {
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		return false, nil
	}
	doc, err := readJSONObject(filePath)
	if err != nil {
		return false, err
	}
	if _, ok := doc["loup"]; !ok {
		return false, nil
	}
	delete(doc, "loup")
	if len(doc) == 0 {
		_ = os.Remove(filePath)
		removeDirIfEmpty(filepath.Dir(filePath))
		return true, nil
	}
	return true, writeJSONObject(filePath, doc)
}

// mergeWindsurfHooks installs native Windsurf Cascade hooks (`pre_write_code`, `pre_run_command`, optional `post_write_code`)
// into `.windsurf/hooks.json` (or `~/.codeium/windsurf/hooks.json`).
func mergeWindsurfHooks(filePath, binCmd, profile string, dryRun bool) error {
	doc, err := readJSONObject(filePath)
	if err != nil {
		return err
	}
	hooksObj, _ := doc["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}
	desired := map[string]map[string]any{
		"pre_write_code":  {"name": "loup-pre-write", "command": binCmd + " hook pre --agent windsurf", "show_output": true},
		"pre_run_command": {"name": "loup-pre-cmd", "command": binCmd + " hook pre --agent windsurf", "show_output": true},
	}
	if profile == "standard" || profile == "full" {
		desired["post_write_code"] = map[string]any{"name": "loup-post-write", "command": binCmd + " hook post --agent windsurf", "show_output": true}
	}
	for _, ev := range []string{"pre_write_code", "pre_run_command", "post_write_code"} {
		existing, _ := hooksObj[ev].([]any)
		filtered, _ := filterOutLoupHooks(existing)
		if entry, ok := desired[ev]; ok {
			filtered = append(filtered, entry)
			hooksObj[ev] = filtered
		} else if len(filtered) == 0 {
			delete(hooksObj, ev)
		} else {
			hooksObj[ev] = filtered
		}
	}
	doc["hooks"] = hooksObj
	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

// mergeGrokHooks installs native Grok Build hooks into `.grok/hooks/loup.json` (or `~/.grok/hooks/loup.json`).
func mergeGrokHooks(filePath, binCmd, profile string, dryRun bool) error {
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
			"matcher": "Bash|Edit|Write|MultiEdit|shell|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook pre --agent grok", "timeout": 15}},
		},
		"Stop": {
			"hooks": []any{map[string]any{"type": "command", "command": binCmd + " hook stop --agent grok", "timeout": 30}},
		},
	}
	if profile == "standard" || profile == "full" {
		desired["PostToolUse"] = map[string]any{
			"matcher": "Edit|Write|MultiEdit|apply_patch",
			"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook post --agent grok", "timeout": 15}},
		}
	}
	for _, ev := range []string{"PreToolUse", "PostToolUse", "Stop"} {
		existing, _ := hooksObj[ev].([]any)
		filtered, _ := filterOutLoupHooks(existing)
		if entry, ok := desired[ev]; ok {
			filtered = append(filtered, entry)
			hooksObj[ev] = filtered
		} else if len(filtered) == 0 {
			delete(hooksObj, ev)
		} else {
			hooksObj[ev] = filtered
		}
	}
	doc["hooks"] = hooksObj
	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

func removeDirIfEmpty(dir string) {
	if dir == "" || dir == "." || dir == "/" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) == 0 {
		_ = os.Remove(dir)
	}
}

func renderOpenCodePluginJS(rawBin, profile string) string {
	enablePost := "true"
	if profile == "minimal" {
		enablePost = "false"
	}
	if strings.TrimSpace(rawBin) == "" {
		rawBin = "loup"
	}
	binJSON, _ := json.Marshal(rawBin)
	return `// Auto-generated by loup hook install (thin async bridge to pure-Go loup binary, $0 LLM).
import { spawn } from "node:child_process";

const LOUP_BIN = ` + string(binJSON) + `;
const SHELL_TOOLS = new Set(["bash", "shell", "exec", "exec_command", "terminal"]);
const EDIT_TOOLS = new Set(["edit", "write", "multiedit", "apply_patch", "patch", "notebookedit"]);
const MAX_PENDING_JIT = 64;
const ENABLE_POST_HOOK = ` + enablePost + `;

function runLoupHook(phase, payload, cwd) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; resolve(v); } };
    const timeoutMs = phase === "stop" ? 30000 : 15000;
    const child = spawn(LOUP_BIN, ["hook", phase, "--agent", "opencode"], {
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

func addLocalHookExcludes(commonGitDir string, relPaths []string) error {
	excludePath := filepath.Join(commonGitDir, "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(excludePath), 0o755); err != nil {
		return err
	}
	raw, _ := os.ReadFile(excludePath)
	existing := parseLocalExcludeEntries(string(raw))
	base := stripLocalExcludeBlock(string(raw))

	seen := make(map[string]bool, len(existing)+len(relPaths))
	merged := make([]string, 0, len(existing)+len(relPaths))
	for _, p := range existing {
		np := filepath.ToSlash(strings.TrimSpace(p))
		if np != "" && !seen[np] {
			seen[np] = true
			merged = append(merged, np)
		}
	}
	for _, p := range relPaths {
		np := filepath.ToSlash(strings.TrimSpace(p))
		if np != "" && !seen[np] {
			seen[np] = true
			merged = append(merged, np)
		}
	}
	slices.Sort(merged)
	var block strings.Builder
	block.WriteString(localExcludeStart + "\n")
	for _, np := range merged {
		block.WriteString(np + "\n")
	}
	block.WriteString(localExcludeEnd + "\n")
	if base != "" && !strings.HasSuffix(base, "\n") {
		base += "\n"
	}
	return os.WriteFile(excludePath, []byte(base+block.String()), 0o644)
}

// AddLocalRepoExcludes merges relPaths into `<git-common-dir>/info/exclude` under Loup's managed block.
func AddLocalRepoExcludes(repoRoot string, relPaths []string) error {
	if len(relPaths) == 0 {
		return nil
	}
	r, _, err := gitrepo.OpenFast(context.Background(), repoRoot)
	if err != nil || r == nil || r.CommonDir == "" {
		return err
	}
	return addLocalHookExcludes(r.CommonDir, relPaths)
}

// IsFileGitTracked reports whether relPath is tracked in git index for repoRoot.
func IsFileGitTracked(repoRoot, relPath string) bool {
	tracked := batchGitTracked(repoRoot, relPath)
	return tracked[filepath.ToSlash(strings.TrimSpace(relPath))]
}

// HasGlobalHookInstalled reports whether Loup is already configured in the user's global hook file for agent.
func HasGlobalHookInstalled(agent string) bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	var target string
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "claude":
		target = filepath.Join(home, ".claude", "settings.json")
	case "codex":
		target = filepath.Join(home, ".codex", "hooks.json")
	case "cursor":
		target = filepath.Join(home, ".cursor", "hooks.json")
	case "opencode":
		target = filepath.Join(home, ".config", "opencode", "plugins", "loup-hook.js")
	case "gemini":
		target = filepath.Join(home, ".gemini", "settings.json")
	case "antigravity":
		target = filepath.Join(home, ".gemini", "config", "hooks.json")
	case "windsurf":
		target = filepath.Join(home, ".codeium", "windsurf", "hooks.json")
	case "grok":
		target = filepath.Join(home, ".grok", "hooks", "loup.json")
	default:
		return false
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return false
	}
	low := strings.ToLower(string(raw))
	return strings.Contains(low, "loup hook") || strings.Contains(low, `loup" hook`) ||
		strings.Contains(low, "loup.exe hook") || strings.Contains(low, `loup.exe" hook`) ||
		(strings.EqualFold(agent, "opencode") && strings.Contains(string(raw), "LoupPlugin"))
}

func parseLocalExcludeEntries(src string) []string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	sIdx := strings.Index(norm, localExcludeStart)
	if sIdx < 0 {
		return nil
	}
	afterStart := sIdx + len(localExcludeStart)
	eIdx := strings.Index(norm[afterStart:], localExcludeEnd)
	if eIdx < 0 {
		return nil
	}
	body := norm[afterStart : afterStart+eIdx]
	var out []string
	for line := range strings.SplitSeq(body, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	return out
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
