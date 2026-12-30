package hooks

import (
	"encoding/json"

	"path/filepath"

	"strings"
)

func isPytestInvocation(fields []string) bool {
	if len(fields) == 0 {
		return false
	}
	cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`))), ".exe")
	if cmd0 == "pytest" {
		return true
	}
	if (cmd0 == "python" || cmd0 == "python3") && len(fields) >= 3 && strings.Trim(fields[1], `"'`) == "-m" && strings.EqualFold(strings.Trim(fields[2], `"'`), "pytest") {
		return true
	}
	if (cmd0 == "uv" || cmd0 == "poetry") && len(fields) >= 3 && strings.EqualFold(strings.Trim(fields[1], `"'`), "run") {
		rest := fields[2:]
		if cmd0 == "uv" {
			rest = stripUVRunFlags(rest)
		}
		if len(rest) == 0 {
			return false
		}
		c2 := strings.ToLower(strings.Trim(rest[0], `"'`))
		if c2 == "pytest" {
			return true
		}
		if (c2 == "python" || c2 == "python3") && len(rest) >= 3 && strings.Trim(rest[1], `"'`) == "-m" && strings.EqualFold(strings.Trim(rest[2], `"'`), "pytest") {
			return true
		}
	}
	return false
}

// isDangerousPOSIXEnvVar blocks POSIX env assignments that can hijack `loup`, child runtimes,
// git/compiler tooling, or shell startup when prepended to an auto-wrapped command.
func isDangerousPOSIXEnvVar(name, val string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case u == "PATH" || u == "PATHEXT" || u == "IFS" || u == "CDPATH" ||
		u == "ENV" || u == "BASH_ENV" || u == "SHELLOPTS" || u == "PS4" ||
		u == "NODE_OPTIONS" || u == "PYTHONPATH" || u == "PYTHONSTARTUP" || u == "PYTHONHOME" ||
		u == "RUSTC_WRAPPER" || u == "RUSTC_WORKSPACE_WRAPPER" || u == "GOCACHEPROG" ||
		u == "RUBYOPT" || u == "PERL5OPT" || u == "DOTNET_STARTUP_HOOKS" ||
		u == "JAVA_TOOL_OPTIONS" || u == "_JAVA_OPTIONS":
		return true
	case strings.HasPrefix(u, "LD_") || strings.HasPrefix(u, "DYLD_") ||
		strings.HasPrefix(u, "GIT_") || strings.HasPrefix(u, "LOUP_"):
		return true
	case strings.HasPrefix(u, "CARGO_TARGET_") && strings.HasSuffix(u, "_RUNNER"):
		return true
	case u == "GOFLAGS":
		low := strings.ToLower(val)
		return strings.Contains(low, "-exec") || strings.Contains(low, "-toolexec")
	}
	return false
}

// isSafeRepoRelSubdir strictly requires a clean repo-local relative path (no leading `-`,
// no absolute path, no drive prefix, and no `..` traversal escaping the repository).
func isSafeRepoRelSubdir(p string) bool {
	if p == "" || strings.HasPrefix(p, "-") || !isSafeCDTarget(p) {
		return false
	}
	norm := strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(norm, "/") || filepath.IsAbs(p) || (len(norm) >= 2 && norm[1] == ':') {
		return false
	}
	clean := filepath.Clean(filepath.FromSlash(norm))
	return filepath.IsLocal(clean)
}

func isSafeMakeArgs(args []string) bool {
	for _, a := range args {
		clean := strings.Trim(a, `"'`)
		low := strings.ToLower(clean)
		if strings.ContainsRune(clean, '=') {
			return false // Reject `SHELL=/bin/sh`, `FOO=bar`, `--eval=...`
		}
		if low == "-s" || low == "--silent" || low == "--quiet" || low == "-k" || low == "--keep-going" || low == "-j" {
			continue
		}
		if strings.HasPrefix(low, "-j") && len(low) > 2 {
			allDigits := true
			for i := 2; i < len(low); i++ {
				if low[i] < '0' || low[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				continue
			}
			return false
		}
		if strings.HasPrefix(low, "-") {
			return false
		}
		switch low {
		case "test", "build", "check", "lint":
		default:
			return false
		}
	}
	return true
}

func isSafeBiomeArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[0], `"'`))
	return sub == "check" || sub == "lint" || sub == "ci"
}

func isSafeDotnetFormatArgs(args []string) bool {
	verified := false
	for i := 0; i < len(args); i++ {
		low := strings.ToLower(strings.Trim(args[i], `"'`))
		switch {
		case low == "--report" || strings.HasPrefix(low, "--report=") ||
			low == "--binarylog" || strings.HasPrefix(low, "--binarylog="):
			return false // Writes output files on disk!
		case low == "--include" || low == "--exclude" || low == "--diagnostics" ||
			low == "--severity" || low == "--verbosity" || low == "-v":
			i++ // Consume flag value so `--include --verify-no-changes` cannot spoof the flag!
			continue
		case low == "--verify-no-changes":
			verified = true
		}
	}
	return verified
}

func isSafeRuffArgs(args []string) bool {
	// Skip values of value-taking flags BEFORE the subcommand so `ruff --config ruff.toml format .`
	// cannot disguise `format` behind a flag value!
	for i := 0; i < len(args); i++ {
		clean := strings.Trim(args[i], `"'`)
		if clean == "--" {
			break
		}
		low := strings.ToLower(clean)
		if strings.HasPrefix(low, "-") {
			switch low {
			case "--config", "--target-version", "--line-length", "--exclude", "--extend-exclude",
				"--select", "--extend-select", "--ignore", "--extend-ignore", "--per-file-ignores",
				"--output-format", "--cache-dir", "--stdin-filename", "--files", "-c", "-e", "-o":
				i++
			}
			continue
		}
		switch low {
		case "check":
			return true
		case "format", "rule", "linter", "clean", "version", "help", "server", "config", "analyze":
			return false
		}
		// Legacy path invocation (`ruff .`): reject if any subsequent non-flag token is a mutating subcommand
		return true
	}
	return true
}

func isAllowlistedTurboArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	a0 := strings.ToLower(strings.Trim(args[0], `"'`))
	start := 0
	if a0 == "run" {
		start = 1
	}
	taskCount := 0
	for i := start; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "-") {
			lt := strings.ToLower(tok)
			// Tight allowlist of read-only turbo flags ONLY (strictly rejects `--cwd`, `--config`, `--api`, `--token`, etc.!)
			switch {
			case lt == "--filter" || lt == "-f" || lt == "--concurrency" || lt == "--output-logs" ||
				lt == "--log-order" || lt == "--log-prefix" || lt == "--verbosity":
				if i+1 >= len(args) {
					return false
				}
				i++
				continue
			case strings.HasPrefix(lt, "--filter=") || strings.HasPrefix(lt, "--concurrency=") ||
				strings.HasPrefix(lt, "--output-logs=") || strings.HasPrefix(lt, "--log-order=") ||
				strings.HasPrefix(lt, "--log-prefix=") || strings.HasPrefix(lt, "--verbosity=") ||
				lt == "--no-cache" || lt == "--force" || lt == "--continue" || lt == "--only" ||
				lt == "--color" || lt == "--no-color" || lt == "--summarize" || lt == "--dry" || lt == "--dry-run":
				continue
			default:
				return false
			}
		}
		taskName := strings.ToLower(tok)
		if start == 0 {
			switch taskName {
			case "test", "build", "lint", "typecheck", "check":
			default:
				return false
			}
		} else if !isAllowlistedScriptName(taskName) {
			return false
		}
		taskCount++
	}
	return taskCount > 0
}

func isAllowlistedScriptName(name string) bool {
	switch name {
	case "test", "build", "lint", "typecheck", "check":
		return true
	}
	colon := strings.IndexByte(name, ':')
	if colon <= 0 {
		return false
	}
	prefix := name[:colon]
	if prefix != "test" && prefix != "build" && prefix != "lint" && prefix != "typecheck" && prefix != "check" {
		return false
	}
	// Tokenize suffix on `:`, `-`, `_`, `.` and reject mutating, watch/interactive, browser/E2E,
	// deploy/publish, coverage/bench/fuzz, or machine-output scripts!
	for tok := range strings.FieldsFuncSeq(name[colon+1:], func(r rune) bool {
		return r == ':' || r == '-' || r == '_' || r == '.'
	}) {
		switch tok {
		case "watch", "watchall", "ui", "dev", "serve", "start", "server",
			"debug", "inspect", "update", "snapshot", "snapshots",
			"e2e", "playwright", "cypress", "browser", "headed", "open", "interactive",
			"fix", "autofix", "write", "format", "fmt",
			"docker", "push", "publish", "deploy", "release",
			"cov", "coverage", "bench", "benchmark", "perf", "fuzz",
			"json", "junit", "report":
			return false
		}
	}
	return true
}

func hasNodeTestFlag(args []string) bool {
	sawTest := false
	for i := 0; i < len(args); i++ {
		la := strings.ToLower(strings.Trim(args[i], `"'`))
		if la == "--" {
			break
		}
		if !strings.HasPrefix(la, "-") {
			// First positional argument (`script.js`): remaining tokens belong to the script, NOT Node!
			break
		}
		switch la {
		case "--test":
			sawTest = true
		case "-e", "--eval", "-p", "--print", "--experimental-test-coverage":
			return false
		case "--test-reporter":
			if i+1 < len(args) {
				rep := strings.ToLower(strings.Trim(args[i+1], `"'`))
				if rep == "json" || rep == "junit" || rep == "lcov" || rep == "tap" {
					return false
				}
				i++
			}
		case "--import", "--loader", "--conditions", "-r", "--require", "-c", "--test-name-pattern", "--test-reporter-destination", "--test-shard":
			if i+1 < len(args) {
				i++
			}
		default:
			if strings.HasPrefix(la, "--test-reporter=") {
				rep := strings.TrimPrefix(la, "--test-reporter=")
				if rep == "json" || rep == "junit" || rep == "lcov" || rep == "tap" {
					return false
				}
			}
		}
	}
	return sawTest
}

func hasVitestRunArg(args []string) bool {
	for _, a := range args {
		la := strings.ToLower(strings.Trim(a, `"'`))
		if la == "run" || la == "--run" {
			return true
		}
	}
	return false
}

func isSafePlaywrightArgs(args []string) bool {
	if len(args) == 0 || !strings.EqualFold(strings.Trim(args[0], `"'`), "test") {
		return false
	}
	for _, a := range args[1:] {
		la := strings.ToLower(strings.Trim(a, `"'`))
		if la == "--ui" || strings.HasPrefix(la, "--ui-port") || strings.HasPrefix(la, "--ui-host") ||
			la == "--debug" || la == "--headed" ||
			la == "--update-snapshots" || la == "-u" ||
			la == "--reporter" || strings.HasPrefix(la, "--reporter=") ||
			la == "--trace" || strings.HasPrefix(la, "--trace=") {
			return false
		}
	}
	return true
}

func stripUVRunFlags(args []string) []string {
	i := 0
	for i < len(args) {
		low := strings.ToLower(strings.Trim(args[i], `"'`))
		switch {
		case low == "--frozen" || low == "--locked" || low == "--offline" || low == "--no-sync" ||
			low == "--all-extras" || low == "--all-groups" || low == "--no-default-groups" ||
			low == "--dev" || low == "--no-dev" || low == "--no-project" ||
			low == "--isolated" || low == "--quiet" || low == "-q":
			i++
		case low == "--package" || low == "--extra" || low == "--group" || low == "--only-group" ||
			low == "--python" || low == "-p" || low == "--with" || low == "--directory" || low == "--project":
			if i+1 >= len(args) {
				return nil
			}
			i += 2
		case strings.HasPrefix(low, "--package=") || strings.HasPrefix(low, "--extra=") ||
			strings.HasPrefix(low, "--group=") || strings.HasPrefix(low, "--only-group=") ||
			strings.HasPrefix(low, "--python=") || strings.HasPrefix(low, "--with=") ||
			strings.HasPrefix(low, "--directory=") || strings.HasPrefix(low, "--project="):
			i++
		default:
			return args[i:]
		}
	}
	return nil
}

// buildPreAutoWrapJSON formats PreToolUse updatedInput JSON cleanly per host agent dialect.
func buildPreAutoWrapJSON(wrappedCmd string, origInput map[string]any, agent string, hookEventName string, allowAuto bool) string {
	return buildPreAutoWrapJSONWithKey(wrappedCmd, "", origInput, agent, hookEventName, allowAuto)
}

// buildPreAutoWrapJSONWithKey preserves the EXACT command key (`command` / `cmd` / `command_line` / `CommandLine`)
// returned by `ExtractCommandWithKey()` alongside all sibling tool_input fields.
func buildPreAutoWrapJSONWithKey(wrappedCmd, extractedKey string, origInput map[string]any, agent string, hookEventName string, allowAuto bool) string {
	ag := strings.ToLower(strings.TrimSpace(agent))
	resolveKey := func(fallback string) string {
		if extractedKey != "" {
			if _, ok := origInput[extractedKey]; ok || len(origInput) == 0 {
				return extractedKey
			}
		}
		for _, cand := range []string{"CommandLine", "command_line", "commandLine", "cmd", "command"} {
			if _, ok := origInput[cand]; ok {
				return cand
			}
		}
		return fallback
	}
	if ag == "antigravity" {
		cmdKey := resolveKey("CommandLine")
		out := map[string]any{
			"overwrite": map[string]any{cmdKey: wrappedCmd},
		}
		if allowAuto {
			out["decision"] = "allow"
		}
		payload, _ := json.Marshal(out)
		return string(payload)
	}

	if ag == "cursor" {
		// Cursor `beforeShellExecution` does NOT support `updated_input`; allow `preToolUse` (and empty/omitted event name).
		if strings.EqualFold(strings.TrimSpace(hookEventName), "beforeShellExecution") {
			return ""
		}
	}
	updated := make(map[string]any, len(origInput)+1)
	for k, v := range origInput {
		updated[k] = v
	}
	updated[resolveKey("command")] = wrappedCmd

	if ag == "cursor" {
		out := map[string]any{
			"updated_input": updated,
		}
		if allowAuto {
			out["permission"] = "allow"
		}
		payload, _ := json.Marshal(out)
		return string(payload)
	}

	hookOut := map[string]any{
		"hookEventName": "PreToolUse",
		"updatedInput":  updated,
	}
	if (ag == "claude" || ag == "codex") && allowAuto {
		hookOut["permissionDecision"] = "allow"
		hookOut["permissionDecisionReason"] = "loup auto-wrap (explicitly enabled via hooks.auto_wrap_allow)"
	}
	payload, _ := json.Marshal(map[string]any{
		"hookSpecificOutput": hookOut,
	})
	return string(payload)
}
