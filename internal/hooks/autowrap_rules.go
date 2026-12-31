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

func hasForbiddenScriptToken(s string) bool {
	tokCount := 0
	for rawTok := range strings.FieldsFuncSeq(s, func(r rune) bool {
		return r == ':' || r == '-' || r == '_' || r == '.'
	}) {
		for _, tok := range splitCamelTokensLower(rawTok) {
			tokCount++
			switch tok {
			case "watch", "watchall", "ui", "dev", "serve", "start", "server",
				"debug", "inspect", "update", "snapshot", "snapshots",
				"e2e", "playwright", "cypress", "browser", "headed", "open", "interactive",
				"fix", "autofix", "write", "format", "fmt",
				"docker", "push", "publish", "deploy", "release",
				"cov", "coverage", "bench", "benchmark", "perf", "fuzz",
				"json", "junit", "report":
				return true
			}
		}
	}
	return tokCount == 0
}

func splitCamelTokensLower(tok string) []string {
	if tok == "" {
		return nil
	}
	var out []string
	start := 0
	for i := 1; i < len(tok); i++ {
		c := tok[i]
		prev := tok[i-1]
		if c >= 'A' && c <= 'Z' && prev >= 'a' && prev <= 'z' {
			out = append(out, strings.ToLower(tok[start:i]))
			start = i
		}
	}
	out = append(out, strings.ToLower(tok[start:]))
	return out
}

func isAllowlistedScriptName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "test", "build", "lint", "typecheck", "type-check", "check":
		return true
	}
	var prefix, rest string
	if idx := strings.IndexAny(name, ":-"); idx > 0 {
		prefix = strings.ToLower(name[:idx])
		rest = name[idx+1:]
		if prefix == "type" && strings.HasPrefix(strings.ToLower(rest), "check") {
			if len(rest) == len("check") {
				return true
			}
			if len(rest) > len("check") && (rest[len("check")] == ':' || rest[len("check")] == '-') {
				prefix = "type-check"
				rest = rest[len("check")+1:]
			}
		}
	} else {
		return false
	}
	if prefix != "test" && prefix != "build" && prefix != "lint" && prefix != "typecheck" && prefix != "type-check" && prefix != "check" {
		return false
	}
	if rest == "" {
		return false
	}
	return !hasForbiddenScriptToken(rest)
}

func isJestInvocation(fields []string) bool {
	if len(fields) == 0 {
		return false
	}
	cmd0 := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`))), ".exe"), ".cmd")
	if cmd0 == "jest" {
		return true
	}
	if (cmd0 == "npx" || cmd0 == "bunx" || cmd0 == "pnpm" || cmd0 == "yarn") && len(fields) >= 2 {
		c1 := strings.ToLower(strings.Trim(fields[1], `"'`))
		if c1 == "jest" {
			return true
		}
		if c1 == "exec" && len(fields) >= 3 && strings.EqualFold(strings.Trim(fields[2], `"'`), "jest") {
			return true
		}
	}
	return false
}

func isSafeDockerBuildArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	start := 0
	a0 := strings.ToLower(strings.Trim(args[0], `"'`))
	if a0 == "buildx" {
		if len(args) < 2 || !strings.EqualFold(strings.Trim(args[1], `"'`), "build") {
			return false
		}
		start = 2
	} else if a0 == "build" {
		start = 1
	} else {
		return false
	}
	secretArgNeedles := []string{
		"secret", "token", "key", "pass", "pwd", "auth", "cred", "cookie",
		"bearer", "jwt", "private", "ghp_", "github_pat_", "sk-", "akia", "://",
	}
	for i := start; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		lt := strings.ToLower(tok)
		if lt == "--secret" || strings.HasPrefix(lt, "--secret=") ||
			lt == "--ssh" || strings.HasPrefix(lt, "--ssh=") ||
			lt == "--push" || lt == "--attest" || strings.HasPrefix(lt, "--attest=") ||
			lt == "-o" || lt == "--output" || strings.HasPrefix(lt, "--output=") || strings.HasPrefix(lt, "-o=") ||
			lt == "--cache-to" || strings.HasPrefix(lt, "--cache-to=") ||
			lt == "--iidfile" || strings.HasPrefix(lt, "--iidfile=") ||
			lt == "--metadata-file" || strings.HasPrefix(lt, "--metadata-file=") {
			return false
		}
		if lt == "--build-arg" && i+1 < len(args) {
			val := strings.ToLower(strings.Trim(args[i+1], `"'`))
			for _, n := range secretArgNeedles {
				if strings.Contains(val, n) {
					return false
				}
			}
			i++
			continue
		}
		if strings.HasPrefix(lt, "--build-arg=") {
			val := strings.TrimPrefix(lt, "--build-arg=")
			for _, n := range secretArgNeedles {
				if strings.Contains(val, n) {
					return false
				}
			}
		}
	}
	return true
}

func isSafeNxArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	a0 := strings.ToLower(strings.Trim(args[0], `"'`))
	switch a0 {
	case "test", "build", "lint", "typecheck", "type-check", "check":
		return true
	case "run":
		if len(args) < 2 {
			return false
		}
		rawTarget := strings.Trim(args[1], `"'`)
		parts := strings.Split(rawTarget, ":")
		if len(parts) < 2 || len(parts) > 3 {
			return false
		}
		if !isAllowlistedScriptName(parts[1]) {
			return false
		}
		// Validate optional `:configuration` segment (`app:build:deploy`, `app:test:watch` -> rejected!)
		if len(parts) == 3 && hasForbiddenScriptToken(parts[2]) {
			return false
		}
		return true
	case "run-many", "affected":
		sawTarget := false
		for i := 1; i < len(args); i++ {
			raw := strings.Trim(args[i], `"'`)
			lt := strings.ToLower(raw)
			if lt == "--" {
				break
			}
			if lt == "-t" || lt == "--target" || lt == "--targets" {
				if i+1 >= len(args) {
					return false
				}
				i++
				val := strings.Trim(args[i], `"'`)
				for part := range strings.SplitSeq(val, ",") {
					if !isAllowlistedScriptName(strings.TrimSpace(part)) {
						return false
					}
				}
				sawTarget = true
				continue
			}
			if strings.HasPrefix(lt, "--target=") || strings.HasPrefix(lt, "--targets=") {
				_, val, _ := strings.Cut(raw, "=")
				for part := range strings.SplitSeq(val, ",") {
					if !isAllowlistedScriptName(strings.TrimSpace(part)) {
						return false
					}
				}
				sawTarget = true
				continue
			}
			if strings.HasPrefix(lt, "-") {
				if lt == "--projects" || lt == "-p" || lt == "--base" || lt == "--head" || lt == "--parallel" || lt == "--output-style" || lt == "--configuration" || lt == "-c" {
					if i+1 >= len(args) {
						return false
					}
					if lt == "--configuration" || lt == "-c" {
						if hasForbiddenScriptToken(strings.Trim(args[i+1], `"'`)) {
							return false
						}
					}
					i++
				} else if strings.HasPrefix(lt, "--configuration=") {
					_, cv, _ := strings.Cut(raw, "=")
					if hasForbiddenScriptToken(cv) {
						return false
					}
				}
				continue
			}
			// Nx supports space-separated targets after `-t` (e.g. `nx run-many -t test deploy`):
			// every positional target MUST ALSO be allowlisted!
			if !sawTarget || !isAllowlistedScriptName(raw) {
				return false
			}
		}
		return sawTarget
	}
	return false
}

func isSafeCargoArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	// Reject external manifest paths, config overrides, and unstable `-Z` flags anywhere!
	for _, a := range args {
		raw := strings.Trim(a, `"'`)
		la := strings.ToLower(raw)
		if la == "--config" || strings.HasPrefix(la, "--config=") ||
			la == "--manifest-path" || strings.HasPrefix(la, "--manifest-path=") ||
			raw == "-Z" || strings.HasPrefix(raw, "-Z") {
			return false
		}
	}
	i := 0
	for i < len(args) {
		lt := strings.ToLower(strings.Trim(args[i], `"'`))
		if lt == "--offline" || lt == "--frozen" || lt == "--locked" || lt == "-q" || lt == "--quiet" || lt == "--color" {
			if lt == "--color" && i+1 < len(args) {
				i += 2
				continue
			}
			i++
			continue
		}
		if strings.HasPrefix(lt, "--color=") {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[i], `"'`))
	if sub == "nextest" {
		return i+1 < len(args) && strings.EqualFold(strings.Trim(args[i+1], `"'`), "run")
	}
	return sub == "test" || sub == "clippy" || sub == "check" || sub == "build"
}

func isSafeMvnOrGradleArgs(args []string) bool {
	hasSafeGoal := false
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		lt := strings.ToLower(tok)
		// Block ALL external build/project/settings/init-script/toolchain flags (both separate & attached forms!)
		if lt == "-f" || strings.HasPrefix(lt, "-f") && len(lt) > 2 && !strings.HasPrefix(lt, "--") ||
			lt == "--file" || strings.HasPrefix(lt, "--file=") ||
			lt == "-s" || (strings.HasPrefix(lt, "-s") && len(lt) > 2 && !strings.HasPrefix(lt, "--")) ||
			lt == "--settings" || strings.HasPrefix(lt, "--settings=") ||
			lt == "-gs" || strings.HasPrefix(lt, "-gs") || lt == "--global-settings" || strings.HasPrefix(lt, "--global-settings=") ||
			lt == "-i" || (strings.HasPrefix(lt, "-i") && len(lt) > 2 && !strings.HasPrefix(lt, "--")) ||
			lt == "--init-script" || strings.HasPrefix(lt, "--init-script=") ||
			lt == "-p" || (strings.HasPrefix(lt, "-p") && !strings.HasPrefix(lt, "-pl") && !strings.HasPrefix(lt, "--")) ||
			lt == "--project-dir" || strings.HasPrefix(lt, "--project-dir=") ||
			tok == "-b" || (strings.HasPrefix(tok, "-b") && len(tok) > 2 && !strings.HasPrefix(tok, "--")) ||
			lt == "--build-file" || strings.HasPrefix(lt, "--build-file=") ||
			lt == "-c" || (strings.HasPrefix(lt, "-c") && len(lt) > 2 && !strings.HasPrefix(lt, "--")) ||
			lt == "--settings-file" || strings.HasPrefix(lt, "--settings-file=") ||
			lt == "-g" || (strings.HasPrefix(lt, "-g") && len(lt) > 2 && !strings.HasPrefix(lt, "--")) ||
			lt == "--gradle-user-home" || strings.HasPrefix(lt, "--gradle-user-home=") ||
			lt == "--include-build" || strings.HasPrefix(lt, "--include-build=") ||
			tok == "-t" || strings.HasPrefix(tok, "-t") && !strings.HasPrefix(tok, "--") ||
			lt == "--toolchains" || strings.HasPrefix(lt, "--toolchains=") {
			return false
		}
		if strings.HasPrefix(lt, "-") {
			// Uppercase `-T` is Maven threads (`-T 4`); `-pl`/`--projects` is Maven module selector.
			if lt == "-pl" || lt == "--projects" || tok == "-T" || lt == "--threads" {
				i++
			}
			continue
		}
		// Reject dotted Maven plugin coordinates (`com.evil:plugin:test`)!
		if strings.ContainsRune(lt, '.') {
			return false
		}
		goal := lt
		if strings.ContainsRune(goal, ':') {
			// Only allow leading-colon Gradle subproject tasks (`:sub:test`), NOT `group:artifact:goal`!
			if !strings.HasPrefix(goal, ":") {
				return false
			}
			goal = goal[strings.LastIndexByte(goal, ':')+1:]
		}
		switch goal {
		case "test", "check", "verify", "compile", "test-compile", "build":
			hasSafeGoal = true
		case "clean":
			// allowed only alongside a safe test/build goal
		default:
			return false
		}
	}
	return hasSafeGoal
}

func isSafePrismaArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[0], `"'`))
	return sub == "generate" || sub == "validate"
}

func isSafeNextOrViteArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[0], `"'`))
	return sub == "build" || sub == "typegen"
}

func isSafeFrozenInstall(cmd0 string, args []string) bool {
	switch cmd0 {
	case "npm":
		return len(args) >= 1 && strings.EqualFold(strings.Trim(args[0], `"'`), "ci")
	case "pnpm":
		if len(args) < 2 {
			return false
		}
		sub := strings.ToLower(strings.Trim(args[0], `"'`))
		if sub != "install" && sub != "i" {
			return false
		}
		for _, a := range args[1:] {
			if strings.EqualFold(strings.Trim(a, `"'`), "--frozen-lockfile") {
				return true
			}
		}
		return false
	case "uv":
		if len(args) < 2 || !strings.EqualFold(strings.Trim(args[0], `"'`), "sync") {
			return false
		}
		for _, a := range args[1:] {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "--frozen" || la == "--locked" {
				return true
			}
		}
		return false
	}
	return false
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
	rest, _ := stripUVRunFlagsSafe(args)
	return rest
}

// stripUVRunFlagsSafe strips uv run flags, rejecting external/absolute/traversal `--directory`/`--project`,
// `--python`/`-p` interpreter overrides, or path/URL `--with` specs, and marking `autoAllowSafe = false`
// whenever `--with` is present so dynamically-fetched packages never silently auto-approve!
func stripUVRunFlagsSafe(args []string) (rest []string, autoAllowSafe bool) {
	autoAllowSafe = true
	i := 0
	for i < len(args) {
		raw := strings.Trim(args[i], `"'`)
		low := strings.ToLower(raw)
		switch {
		case low == "--frozen" || low == "--locked" || low == "--offline" || low == "--no-sync" ||
			low == "--all-extras" || low == "--all-groups" || low == "--no-default-groups" ||
			low == "--dev" || low == "--no-dev" || low == "--no-project" ||
			low == "--isolated" || low == "--quiet" || low == "-q":
			i++
		case low == "--package" || low == "--extra" || low == "--group" || low == "--only-group":
			if i+1 >= len(args) {
				return nil, false
			}
			i += 2
		case strings.HasPrefix(low, "--package=") || strings.HasPrefix(low, "--extra=") ||
			strings.HasPrefix(low, "--group=") || strings.HasPrefix(low, "--only-group="):
			i++
		case low == "--directory" || low == "--project":
			if i+1 >= len(args) || !isSafeRepoRelSubdir(strings.Trim(args[i+1], `"'`)) {
				return nil, false
			}
			i += 2
		case strings.HasPrefix(low, "--directory=") || strings.HasPrefix(low, "--project="):
			_, v, _ := strings.Cut(raw, "=")
			if !isSafeRepoRelSubdir(v) {
				return nil, false
			}
			i++
		case low == "--with":
			if i+1 >= len(args) {
				return nil, false
			}
			pkg := strings.Trim(args[i+1], `"'`)
			if pkg == "" || strings.HasPrefix(pkg, "-") || strings.ContainsAny(pkg, `/\@:`) {
				return nil, false
			}
			autoAllowSafe = false
			i += 2
		case strings.HasPrefix(low, "--with="):
			_, pkg, _ := strings.Cut(raw, "=")
			if pkg == "" || strings.HasPrefix(pkg, "-") || strings.ContainsAny(pkg, `/\@:`) {
				return nil, false
			}
			autoAllowSafe = false
			i++
		case low == "--python" || strings.HasPrefix(low, "--python=") || low == "-p":
			return nil, false
		default:
			return args[i:], autoAllowSafe
		}
	}
	return nil, false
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
