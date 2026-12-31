package hooks

import (
	"bytes"
	"cmp"
	"encoding/json"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// ExitHookBlock is the standard Claude Code / Codex / Cursor / OpenCode / Windsurf / Grok exit code
// that feeds stderr directly back into the agent without spending system-prompt tokens.
const ExitHookBlock = 2

type antigravityToolCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

// Event represents a normalized agent hook payload parsed from stdin JSON across
// Claude Code, Codex CLI, Cursor, OpenCode, Gemini CLI, Google Antigravity, Windsurf, and Grok Build.
type Event struct {
	HookEventName       string               `json:"hook_event_name"`
	ToolName            string               `json:"tool_name"`
	ToolInput           map[string]any       `json:"tool_input"`
	FilePath            string               `json:"file_path"`
	Command             string               `json:"command"`
	SessionID           string               `json:"session_id"`
	ConversationID      string               `json:"conversation_id"`
	StopHookActive      bool                 `json:"stop_hook_active"`
	LoopCount           int                  `json:"loop_count"` // Cursor stop hook loop counter!
	ToolCall            *antigravityToolCall `json:"toolCall"`
	ConversationIDCamel string               `json:"conversationId"`
	ContinuationActive  bool                 `json:"continuationActive"`
	Agent               string               `json:"-"` // Populated from CLI `--agent` flag
	HeadSHA             string               `json:"-"` // Populated from zero-fork OpenFast so hooks avoid duplicate git rev-parse!
}

// Decision is the sub-20ms deterministic outcome of a hook invocation.
// Returns RuleIDs cleanly so Layer 8 cmd/loup can record telemetry without hooks importing analytics!
type Decision struct {
	Blocked           bool
	HasOverride       bool     // True when any finding was waived/overridden (prevents caching StopClean)
	LoopBroken        bool     // True when 3-strike loop breaker triggered (logged to runs.jsonl!)
	LoopCount         int      // Consecutive repeat count for this session/target/rule
	Message           string   // Emitted to stderr (or agent-native JSON for Cursor/Gemini/Antigravity) when Blocked == true
	StdoutJSON        string   // Optional structured JSON for stdout on exit 0 (updatedInput / additionalContext)
	AdditionalContext string   // Raw non-blocking JIT/post context text for agent-native dialect formatting
	TokensInjectedEst int      // Estimated tokens injected into agent context (for Net-Token Balance Sheet)
	RuleIDs           []string // Triggered blocker rule IDs for telemetry
}

// AgentSupportsAdditionalContext reports whether the host agent's hook protocol consumes
// non-blocking `AdditionalContext` on PreToolUse / PostToolUse (avoiding wasted disk/git I/O
// on agents whose protocol drops it).
func AgentSupportsAdditionalContext(agent string) bool {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "antigravity", "windsurf", "grok":
		return false
	default:
		return true
	}
}

// FormatAgentOutput converts a Decision into the exact exit code, stdout, and stderr expected by each agent.
//   - Cursor: exit 0 + `followup_message` (stop), `permission: deny|allow` + `additional_context` (pre/post).
//   - Gemini CLI: strict JSON on exit 0 for every phase (`decision: deny|allow`, `hookSpecificOutput.additionalContext`).
//   - Antigravity: strict protojson camelCase on exit 0 (`decision: deny|continue`, `overwrite`, `{}` clean).
//   - Windsurf / Grok: exit 2 + stderr on block; exit 0 clean on allow.
//   - Claude / Codex / OpenCode: exit 2 + stderr on block; exit 0 + StdoutJSON on allow/JIT/auto-wrap.
func FormatAgentOutput(agent, phase string, dec Decision) (exitCode int, stdout string, stderr string) {
	ag := strings.ToLower(strings.TrimSpace(agent))
	ph := strings.ToLower(strings.TrimSpace(phase))

	switch ag {
	case "claude":
		if ph == "pre" && dec.Blocked {
			raw, _ := json.Marshal(map[string]any{
				"hookSpecificOutput": map[string]any{
					"hookEventName":            "PreToolUse",
					"permissionDecision":       "deny",
					"permissionDecisionReason": dec.Message,
				},
			})
			return model.ExitOK, string(raw), ""
		}

	case "cursor":
		switch ph {
		case "stop":
			if dec.Blocked {
				raw, _ := json.Marshal(map[string]any{
					"followup_message": dec.Message,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "", ""
		case "pre":
			if dec.Blocked {
				raw, _ := json.Marshal(map[string]any{
					"permission":    "deny",
					"user_message":  "Blocked by Loup guardrail",
					"agent_message": dec.Message,
				})
				return model.ExitOK, string(raw), ""
			}
			// Never emit `"permission": "allow"` alongside `additional_context` — let Cursor's
			// own user-approval policy govern edits when Loup only injects context!
			if dec.AdditionalContext != "" {
				raw, _ := json.Marshal(map[string]any{
					"additional_context": dec.AdditionalContext,
				})
				return model.ExitOK, string(raw), ""
			}
			if dec.StdoutJSON != "" {
				return model.ExitOK, dec.StdoutJSON, ""
			}
			return model.ExitOK, "{}", ""
		case "post":
			// Cursor `afterFileEdit` cannot reject edits via exit 2; deliver blocker/context via `additional_context`.
			msg := dec.AdditionalContext
			if dec.Blocked && dec.Message != "" {
				msg = dec.Message
			}
			if msg != "" {
				raw, _ := json.Marshal(map[string]any{
					"additional_context": msg,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "", ""
		case "session-start":
			if dec.AdditionalContext != "" {
				raw, _ := json.Marshal(map[string]any{
					"additional_context": dec.AdditionalContext,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "", ""
		}

	case "antigravity":
		// Antigravity parses stdout as strict protojson camelCase (unknown keys fail open).
		switch ph {
		case "stop":
			if dec.Blocked {
				raw, _ := json.Marshal(map[string]any{
					"decision": "continue",
					"reason":   dec.Message,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "{}", ""
		case "pre":
			if dec.Blocked {
				raw, _ := json.Marshal(map[string]any{
					"decision": "deny",
					"reason":   dec.Message,
				})
				return model.ExitOK, string(raw), ""
			}
			// Only pass through Antigravity-native auto-wrap JSON (`overwrite`); never emit Claude `hookSpecificOutput`!
			if dec.AdditionalContext == "" && dec.StdoutJSON != "" {
				return model.ExitOK, dec.StdoutJSON, ""
			}
			return model.ExitOK, "{}", ""
		case "session-start":
			if dec.AdditionalContext != "" {
				raw, _ := json.Marshal(map[string]any{
					"additionalContext": dec.AdditionalContext,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "{}", ""
		default:
			if dec.Blocked {
				raw, _ := json.Marshal(map[string]any{
					"decision": "deny",
					"reason":   dec.Message,
				})
				return model.ExitOK, string(raw), ""
			}
			return model.ExitOK, "{}", ""
		}
	}

	if dec.Blocked {
		return ExitHookBlock, "", dec.Message
	}
	if dec.StdoutJSON != "" {
		return model.ExitOK, dec.StdoutJSON, ""
	}
	if dec.Message != "" {
		return model.ExitOK, "", dec.Message
	}
	return model.ExitOK, "", ""
}

// ParseEvent decodes hook stdin JSON defensively (empty/invalid stdin returns zero Event instead of crashing)
// and normalizes Antigravity camelCase fields (`toolCall`, `conversationId`, `continuationActive`) cleanly.
func ParseEvent(raw []byte) Event {
	var ev Event
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if len(raw) == 0 {
		return ev
	}
	_ = json.Unmarshal(raw, &ev)
	if ev.ToolCall != nil {
		if ev.ToolName == "" {
			ev.ToolName = ev.ToolCall.Name
		}
		if ev.ToolInput == nil && ev.ToolCall.Args != nil {
			ev.ToolInput = ev.ToolCall.Args
		}
	}
	if ev.ConversationID == "" && ev.ConversationIDCamel != "" {
		ev.ConversationID = ev.ConversationIDCamel
	}
	if ev.ContinuationActive {
		ev.StopHookActive = true
	}
	return ev
}

// IsPatchTool reports whether this hook invocation is a Codex/OpenCode unified patch tool (`apply_patch`).
func (e Event) IsPatchTool() bool {
	tn := strings.ToLower(strings.TrimSpace(e.ToolName))
	return tn == "apply_patch" || tn == "patch"
}

// isReadOnlyTool reports whether the tool is strictly read-only (must NEVER trigger edit guards, JIT markers, or PostToolUse).
func isReadOnlyTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "read", "read_file", "view_file", "glob", "grep", "ripgrep", "rg", "ls", "list", "list_dir", "find", "search", "webfetch", "websearch",
		"grep_search", "find_by_name", "view_file_outline", "view_code_item", "command_status", "read_terminal",
		"list_resources", "read_resource", "search_web", "read_url_content":
		return true
	}
	return false
}

// ExtractCommand returns the shell command from Claude/Codex/Cursor/Gemini/Antigravity/Windsurf/Grok payloads.
// Returns empty string for `apply_patch` so patch diff payloads inside `tool_input.command` are never treated as shell commands!
func (e Event) ExtractCommand() string {
	cmd, _ := e.ExtractCommandWithKey()
	return cmd
}

// ExtractCommandWithKey returns both the extracted shell command AND the exact ToolInput key
// (`command` / `cmd` / `CommandLine` / `command_line`) that held it so `updatedInput` preserves it!
func (e Event) ExtractCommandWithKey() (string, string) {
	if e.IsPatchTool() {
		return "", ""
	}
	for _, k := range []string{"command", "cmd", "CommandLine", "command_line", "commandLine"} {
		if v, ok := e.ToolInput[k].(string); ok && v != "" {
			return v, k
		}
	}
	if e.Command != "" {
		return e.Command, "command"
	}
	return "", ""
}

// ExtractFilePath returns the first target file path from `file_path`, `tool_input`, or Codex `apply_patch`.
func (e Event) ExtractFilePath() string {
	paths := e.ExtractFilePaths()
	if len(paths) > 0 {
		return paths[0]
	}
	return ""
}

// ExtractFilePaths returns all target file paths for single-file edit tools AND multi-file Codex `apply_patch` payloads!
func (e Event) ExtractFilePaths() []string {
	if e.IsPatchTool() {
		var rawPatch string
		for _, k := range []string{"patch", "patchText", "input", "command", "diff"} {
			if v, ok := e.ToolInput[k].(string); ok && v != "" {
				rawPatch = v
				break
			}
		}
		if rawPatch == "" {
			rawPatch = e.Command
		}
		if paths := parseApplyPatchPaths(rawPatch); len(paths) > 0 {
			return paths
		}
	}
	if e.FilePath != "" {
		return []string{e.FilePath}
	}
	for _, k := range []string{"file_path", "notebook_path", "path", "filePath", "target_file", "Path", "TargetFile", "AbsolutePath", "target_file_path", "file"} {
		if v, ok := e.ToolInput[k].(string); ok && v != "" {
			return []string{v}
		}
	}
	return nil
}

// ExtractWorkDir extracts an optional command working directory from Claude/Codex/Cursor/Antigravity tool payloads.
func (e Event) ExtractWorkDir() string {
	for _, k := range []string{"cwd", "Cwd", "workdir", "working_directory", "workspace_dir"} {
		if v, ok := e.ToolInput[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// IsDaemonTool reports whether a shell/command tool call is flagged as background or daemon execution
// across Claude (`run_in_background`), Antigravity (`IsDaemon`), and generic agents (`is_daemon`, `background`).
func (e Event) IsDaemonTool() bool {
	for _, k := range []string{"run_in_background", "is_daemon", "IsDaemon", "background"} {
		if b, ok := e.ToolInput[k].(bool); ok && b {
			return true
		}
	}
	return false
}

// parseApplyPatchPaths extracts all file paths touched by a Codex `apply_patch` payload
// (`*** Update File:`, `*** Add File:`, `*** Delete File:`, `*** Move to:`).
func parseApplyPatchPaths(raw string) []string {
	if raw == "" {
		return nil
	}
	prefixes := []string{
		"*** Update File:",
		"*** Add File:",
		"*** Delete File:",
		"*** Move to:",
	}
	seen := make(map[string]bool)
	var out []string
	for line := range strings.SplitSeq(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		for _, pref := range prefixes {
			if strings.HasPrefix(trimmed, pref) {
				p := strings.TrimSpace(strings.TrimPrefix(trimmed, pref))
				if p != "" && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
				break
			}
		}
	}
	return out
}

func eventSessionKey(repoTop string, ev Event) string {
	return cmp.Or(strings.TrimSpace(ev.SessionID), strings.TrimSpace(ev.ConversationID), repoTop)
}
