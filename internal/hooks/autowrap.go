package hooks

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

var (
	kubectlSensitiveResourceRe = model.NewLazyRegexp(`(?i)(?:^|[,/])(?:secrets?|sec|configmaps?|cm)(?:$|[,/])`)
	secretFileExtRe            = model.NewLazyRegexp(`(?i)(?:\.pem|\.key|\.p12|\.pfx|id_rsa|id_ed25519|\.env(?:\.|$))`)
)

// AutoWrapCommand determines whether a shell command should be transparently rewritten into
// `loup wrap -- <cmd>` for compatible agents.
// Enforces strict safety & debugging guards: never wraps recursive invocations, missing binary,
// shell pipes/redirects, watch/interactive modes, machine-readable JSON/JUnit output, benchmarks/fuzz/coverage,
// secret-bearing commands, or single-test verbose debug flags!
func AutoWrapCommand(cmdStr, agent string, lookPath func(string) (string, error)) (string, bool) {
	return AutoWrapCommandWithRepo(context.Background(), nil, cmdStr, agent, lookPath)
}

// AutoWrapCommandWithRepo wraps bare allowlisted runners, safe `cd <dir> && <allowlisted>` RHS,
// clean-vs-HEAD `./gradlew` / `./mvnw` wrappers, and safe read-only Compact-Stream commands
// while hard-exempting secret-bearing commands and dangerous flags.
func AutoWrapCommandWithRepo(ctx context.Context, repo *gitrepo.Repo, cmdStr, agent string, lookPath func(string) (string, error)) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "claude", "opencode", "codex", "cursor", "antigravity":
	default:
		return "", false
	}
	if os.Getenv("LOUP_IN_WRAP") == "1" {
		return "", false
	}
	trimmed := strings.TrimSpace(cmdStr)
	if trimmed == "" {
		return "", false
	}

	// Support safe `cd <dir> && <allowlisted>` and PowerShell `$env:K="v"; Set-Location/cd <dir>; <allowlisted>` prefixes.
	cdPrefix := ""
	cdDir := ""
	cdOp := "&&"
	targetCmd := trimmed
	if strings.Contains(trimmed, "&&") || strings.Contains(trimmed, ";") {
		var ok bool
		cdPrefix, cdDir, targetCmd, cdOp, ok = parseSafeCDCompound(trimmed)
		if !ok {
			cdPrefix, cdDir, targetCmd, cdOp, ok = parseSafePowerShellPrefix(trimmed)
		}
		if !ok {
			return "", false
		}
	}

	// Strip benign trailing `2>&1` or PowerShell `*>&1` redirect (since `loup wrap` already merges stdout+stderr!).
	cleanTarget := strings.TrimSpace(targetCmd)
	for _, redir := range []string{" 2>&1", " *>&1"} {
		if strings.HasSuffix(cleanTarget, redir) {
			cleanTarget = strings.TrimSpace(strings.TrimSuffix(cleanTarget, redir))
		}
	}

	// Never wrap compound shell pipelines, redirects, subshells, expansions ($VAR), or multi-line scripts!
	if strings.ContainsAny(cleanTarget, "|&;><`\n\r(){}$") {
		return "", false
	}
	segs := tokenizePOSIXShell(cleanTarget)
	if len(segs) != 1 || segs[0].hasExpansion || segs[0].hasRedir || segs[0].hasSubprocess {
		return "", false
	}

	// Strip leading `ENV=val` assignments (`CGO_ENABLED=0 go test ./...`, `CI=1 pnpm test`) via commandTokens!
	rawTokens := strings.Fields(cleanTarget)
	fields := commandTokens(segs[0].tokens)
	if len(fields) == 0 {
		return "", false
	}
	envPrefixCount := len(segs[0].tokens) - len(fields)
	envPrefix := ""
	cmdBody := cleanTarget
	if envPrefixCount > 0 && envPrefixCount < len(rawTokens) {
		envPrefix = strings.Join(rawTokens[:envPrefixCount], " ") + " "
		cmdBody = strings.Join(rawTokens[envPrefixCount:], " ")
	}
	base0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
	if base0 == "loup" || base0 == "loup.exe" {
		return "", false
	}
	if isSecretBearingShellArgs(fields) {
		return "", false
	}

	// Reject dangerous runner flags, watch/interactive modes, machine-readable output, benchmarks/fuzz/cover, and single-test verbose debugging!
	hasVerboseFlag := false
	hasRunFilter := false
	for _, f := range fields[1:] {
		lf := strings.ToLower(strings.Trim(f, `"'`))
		switch {
		case lf == "-exec" || strings.HasPrefix(lf, "-exec=") || lf == "--exec" || strings.HasPrefix(lf, "--exec=") ||
			lf == "-toolexec" || strings.HasPrefix(lf, "-toolexec=") || lf == "--toolexec" || strings.HasPrefix(lf, "--toolexec="):
			return "", false
		case lf == "--watch" || (lf == "-w" && base0 != "git") || lf == "--watchall" || lf == "--watch-all" || lf == "--watch-only" ||
			lf == "--ui" || lf == "--interactive" || lf == "-i" || lf == "--pdb" || lf == "--trace" || lf == "--web":
			return "", false
		case lf == "-bench" || strings.HasPrefix(lf, "-bench=") || lf == "--bench" || strings.HasPrefix(lf, "--bench=") ||
			lf == "-fuzz" || strings.HasPrefix(lf, "-fuzz=") || lf == "--fuzz" || strings.HasPrefix(lf, "--fuzz=") ||
			lf == "-cover" || strings.HasPrefix(lf, "-cover") || lf == "--cover" || strings.HasPrefix(lf, "--cover"):
			return "", false
		case lf == "-json" || strings.HasPrefix(lf, "--json") || strings.HasPrefix(lf, "--junitxml") ||
			strings.HasPrefix(lf, "--reporter=json") || strings.HasPrefix(lf, "--format=json") ||
			strings.HasPrefix(lf, "--output-format") || lf == "--nocapture" || lf == "--capture=no" || lf == "-s" ||
			lf == "-vv" || lf == "-vvv" || lf == "-vs" || lf == "-sv" || lf == "--tb=long" || lf == "--showlocals" || lf == "-ra" ||
			lf == "--jq" || strings.HasPrefix(lf, "--jq=") || lf == "--template" || strings.HasPrefix(lf, "--template="):
			return "", false
		case lf == "-v" || lf == "--verbose":
			hasVerboseFlag = true
		case lf == "-run" || strings.HasPrefix(lf, "-run=") || lf == "--run" || strings.HasPrefix(lf, "--run=") ||
			lf == "-k" || strings.HasPrefix(lf, "-k=") || strings.Contains(lf, "::"):
			hasRunFilter = true
		}
	}
	if hasVerboseFlag && hasRunFilter {
		return "", false // Preserve t.Log / println output when debugging a single filtered test!
	}

	if !isAllowlistedNoisyRunnerWithRepo(ctx, repo, cdDir, fields) {
		return "", false
	}
	// Check `loup` PATH resolvability strictly AFTER allowlist matching (0 syscalls on non-allowlisted commands!),
	// using a pure in-memory os.Executable()+PATH check when lookPath == nil (eliminates 200-500 Windows stat calls!).
	if !isLoupResolvableOnPath(lookPath) {
		return "", false
	}
	if cdPrefix != "" {
		if cdOp == ";" {
			return cdPrefix + "; " + envPrefix + "loup wrap -- " + cmdBody, true
		}
		return cdPrefix + " && " + envPrefix + "loup wrap -- " + cmdBody, true
	}
	return envPrefix + "loup wrap -- " + cmdBody, true
}

func isLoupResolvableOnPath(lookPath func(string) (string, error)) bool {
	if lookPath != nil {
		_, err := lookPath("loup")
		return err == nil
	}
	// Pure in-memory fast path: if the running executable IS `loup`/`loup.exe` and its directory
	// is already on PATH, skip 200-500 Windows exec.LookPath GetFileAttributes syscalls (<0.05ms!).
	if exe, err := os.Executable(); err == nil && exe != "" {
		base := strings.ToLower(filepath.Base(exe))
		if base == "loup" || base == "loup.exe" {
			exeDir := filepath.Clean(filepath.Dir(exe))
			for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
				d := filepath.Clean(strings.Trim(strings.TrimSpace(dir), `"`))
				if d == "" {
					continue
				}
				if runtime.GOOS == "windows" {
					if strings.EqualFold(d, exeDir) {
						return true
					}
				} else if d == exeDir {
					return true
				}
			}
		}
	}
	_, err := exec.LookPath("loup")
	return err == nil
}

func isSecretBearingShellArgs(fields []string) bool {
	if len(fields) == 0 {
		return false
	}
	base0 := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`))), ".exe")
	switch base0 {
	case "env", "printenv", "export", "set", "vault", "op", "gpg", "ssh-keygen", "pass", "security":
		return true
	}
	joined := strings.ToLower(strings.Join(fields, " "))
	for _, needle := range []string{"secretsmanager", "get-secret", "get secret", "auth token", "credentials", ".env"} {
		if strings.Contains(joined, needle) {
			return true
		}
	}
	// Spec 14C P0-3: Block kubectl secret/configmap/raw reads and private-key/cert file reads!
	for _, tok := range fields[1:] {
		clean := strings.Trim(tok, `"'`)
		if secretFileExtRe.MatchString(clean) {
			return true
		}
		if base0 == "kubectl" {
			low := strings.ToLower(clean)
			if low == "--raw" || strings.HasPrefix(low, "--raw=") || kubectlSensitiveResourceRe.MatchString(low) {
				return true
			}
		}
	}
	return false
}

func isAllowlistedNoisyRunnerWithRepo(ctx context.Context, repo *gitrepo.Repo, cdDir string, fields []string) bool {
	raw0 := strings.Trim(fields[0], `"'`)
	norm0 := strings.ReplaceAll(raw0, `\`, "/")
	// Allow clean-vs-HEAD `./gradlew` / `./mvnw` / `.\gradlew.bat` / `.\mvnw.cmd` strictly when resolved inside repo.TopLevel
	// (respecting cdDir / cwd!) AND verified symlink-safe via repo.ReadWorkingFile vs HEAD!
	if (norm0 == "./gradlew" || norm0 == "./mvnw" || strings.EqualFold(norm0, "./gradlew.bat") || strings.EqualFold(norm0, "./mvnw.cmd")) && repo != nil {
		wrapperName := strings.TrimPrefix(norm0, "./")
		execDir := repo.TopLevel
		if cwd, err := os.Getwd(); err == nil && cwd != "" {
			if gitrepo.ToRepoRel(repo.TopLevel, cwd) != "" {
				execDir = cwd
			}
		}
		if cdDir != "" {
			if filepath.IsAbs(cdDir) {
				execDir = filepath.Clean(cdDir)
			} else {
				execDir = filepath.Clean(filepath.Join(execDir, cdDir))
			}
		}
		resolvedRel := gitrepo.ToRepoRel(repo.TopLevel, filepath.Join(execDir, wrapperName))
		if resolvedRel == "" {
			return false // Outside repository root -> refuse!
		}
		if isFileCleanVsHead(ctx, repo, resolvedRel) {
			cmd1 := ""
			if len(fields) >= 2 {
				cmd1 = strings.ToLower(strings.Trim(fields[1], `"'`))
			}
			return cmd1 == "test" || cmd1 == "check" || cmd1 == "build" || cmd1 == "verify"
		}
		return false
	}
	return isAllowlistedNoisyRunner(fields)
}

func isFileCleanVsHead(ctx context.Context, repo *gitrepo.Repo, rel string) bool {
	headBytes, err := repo.ShowFile(ctx, "HEAD", rel)
	if err != nil || len(headBytes) == 0 {
		return false
	}
	// Confined symlink-safe read via repo.ReadWorkingFile (os.OpenRoot)
	diskBytes, err := repo.ReadWorkingFile(rel)
	if err != nil {
		return false
	}
	return string(gitrepo.NormalizeLF(headBytes)) == string(diskBytes)
}

func isAllowlistedNoisyRunner(fields []string) bool {
	raw0 := strings.Trim(fields[0], `"'`)
	// SECURITY: Strictly reject path-qualified binaries (`./pytest`, `/tmp/evil/go`, `C:\evil\go.exe`)!
	// Only bare PATH-resolved executables may ever be auto-wrapped!
	if strings.ContainsAny(raw0, `/\`) {
		return false
	}
	cmd0 := strings.TrimSuffix(strings.ToLower(raw0), ".exe")
	cmd1 := ""
	if len(fields) >= 2 {
		cmd1 = strings.ToLower(strings.Trim(fields[1], `"'`))
	}
	cmd2 := ""
	if len(fields) >= 3 {
		cmd2 = strings.ToLower(strings.Trim(fields[2], `"'`))
	}

	switch cmd0 {
	case "go":
		return cmd1 == "test" || cmd1 == "build" || cmd1 == "vet"
	case "vitest":
		// Bare `vitest` starts interactive watch mode outside CI and would hang under `loup wrap`!
		return hasVitestRunArg(fields[1:])
	case "pytest", "jest", "tsc", "rspec", "eslint", "biome", "ruff", "golangci-lint", "mypy", "pyright":
		return true
	case "python", "python3":
		return cmd1 == "-m" && (cmd2 == "pytest" || cmd2 == "mypy" || cmd2 == "ruff" || cmd2 == "unittest")
	case "uv":
		return cmd1 == "run" && (cmd2 == "pytest" || cmd2 == "ruff" || cmd2 == "mypy" || cmd2 == "pyright")
	case "poetry":
		return cmd1 == "run" && (cmd2 == "pytest" || cmd2 == "ruff" || cmd2 == "mypy" || cmd2 == "pyright")
	case "npx":
		if cmd1 == "vitest" {
			return hasVitestRunArg(fields[2:])
		}
		return cmd1 == "jest" || cmd1 == "tsc" || cmd1 == "eslint" || cmd1 == "biome"
	case "bun":
		return cmd1 == "test" || (cmd1 == "run" && isAllowlistedScriptName(cmd2))
	case "dotnet":
		return cmd1 == "test" || cmd1 == "build"
	case "msbuild", "ctest", "ninja", "phpunit":
		return true
	case "cmake":
		return cmd1 == "--build"
	case "make":
		return cmd1 == "" || cmd1 == "test" || cmd1 == "build" || cmd1 == "check" || cmd1 == "lint"
	case "swift":
		return cmd1 == "test" || cmd1 == "build"
	case "flutter", "dart":
		return cmd1 == "test" || cmd1 == "analyze"
	case "zig":
		return cmd1 == "test" || (cmd1 == "build" && (cmd2 == "" || cmd2 == "test"))
	case "mix":
		return cmd1 == "test" || cmd1 == "compile"
	case "npm":
		return cmd1 == "test" || (cmd1 == "run" && isAllowlistedScriptName(cmd2))
	case "pnpm":
		if cmd1 == "exec" {
			if cmd2 == "vitest" {
				return hasVitestRunArg(fields[3:])
			}
			return cmd2 == "jest" || cmd2 == "tsc" || cmd2 == "eslint" || cmd2 == "biome"
		}
		if cmd1 == "run" {
			return isAllowlistedScriptName(cmd2)
		}
		return isAllowlistedScriptName(cmd1)
	case "yarn":
		if cmd1 == "run" {
			return isAllowlistedScriptName(cmd2)
		}
		return isAllowlistedScriptName(cmd1)
	case "cargo":
		return cmd1 == "test" || cmd1 == "clippy" || cmd1 == "check" || cmd1 == "build"
	case "mvn", "gradle":
		return cmd1 == "test" || cmd1 == "check"
	case "bundle":
		return cmd1 == "exec" && cmd2 == "rspec"
	case "git":
		return isSafeCompactGitCommand(fields[1:])
	case "gh":
		return isSafeCompactGHCommand(fields[1:])
	case "docker":
		return isSafeCompactDockerCommand(fields[1:])
	case "kubectl":
		return isSafeCompactKubectlCommand(fields[1:])
	}
	return false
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
	if prefix != "test" && prefix != "lint" && prefix != "typecheck" && prefix != "check" {
		return false
	}
	// Tokenize suffix on `:`, `-`, `_`, `.` and reject mutating, watch/interactive, browser/E2E,
	// coverage/bench/fuzz, or machine-output scripts!
	for tok := range strings.FieldsFuncSeq(name[colon+1:], func(r rune) bool {
		return r == ':' || r == '-' || r == '_' || r == '.'
	}) {
		switch tok {
		case "watch", "watchall", "ui", "dev", "serve", "start", "server",
			"debug", "inspect", "update", "snapshot", "snapshots",
			"e2e", "playwright", "cypress", "browser", "headed", "open", "interactive",
			"fix", "autofix", "write", "format", "fmt",
			"cov", "coverage", "bench", "benchmark", "perf", "fuzz",
			"json", "junit", "report":
			return false
		}
	}
	return true
}

// isSafeCompactGitCommand allows strictly read-only, non-machine-parsed `git status|diff|log|show`
// while hard-blocking RCE/config/write flags (`-c`, `--output`, `--ext-diff`, `--textconv`) and `git show <ref>:<file>` blob reads!
func isSafeCompactGitCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[0], `"'`))
	switch sub {
	case "status", "diff", "log", "show":
	default:
		return false // Rejects global flags before subcommand (`git -c ...`, `git --exec-path ...`, `git -C ...`)!
	}
	for _, a := range args[1:] {
		clean := strings.Trim(a, `"'`)
		low := strings.ToLower(clean)
		// NEVER wrap `git show HEAD:file.go` blob reads (compactGitDiff would strip non-diff lines)!
		if sub == "show" && strings.Contains(clean, ":") {
			return false
		}
		// Reject dangerous exec/write/config flags and machine-parsed or patch-search output flags!
		switch {
		case low == "-c" || strings.HasPrefix(low, "-c") || strings.HasPrefix(low, "--config-env") ||
			strings.HasPrefix(low, "--exec-path") || strings.HasPrefix(low, "--git-dir") || strings.HasPrefix(low, "--work-tree"):
			return false
		case low == "--output" || strings.HasPrefix(low, "--output=") || low == "--ext-diff" || low == "--textconv" ||
			low == "--no-index" || low == "--raw" || low == "-z" || low == "--numstat" || low == "--shortstat" ||
			low == "--name-only" || low == "--name-status" || low == "--stat" || low == "--quiet" || low == "-q" ||
			low == "--exit-code" || low == "--check" || low == "--binary" || low == "--porcelain" ||
			strings.HasPrefix(low, "--porcelain=") || low == "--short" || low == "--ignored" ||
			strings.HasPrefix(low, "--format") || strings.HasPrefix(low, "--pretty") || low == "--oneline" ||
			low == "--graph" || low == "--no-patch" || low == "-s" || low == "-p" || low == "--patch" ||
			low == "-g" || strings.HasPrefix(clean, "-S") || strings.HasPrefix(clean, "-G"):
			return false
		}
		// Combined short flags like `-sb`, `-pz`, `-su`
		if strings.HasPrefix(low, "-") && !strings.HasPrefix(low, "--") && len(low) > 2 {
			if strings.ContainsAny(low[1:], "spgzq") {
				return false
			}
		}
	}
	return true
}

func isSafeCompactGHCommand(args []string) bool {
	if len(args) < 2 {
		return false
	}
	a0 := strings.ToLower(strings.Trim(args[0], `"'`))
	a1 := strings.ToLower(strings.Trim(args[1], `"'`))
	ok := (a0 == "pr" && (a1 == "list" || a1 == "view" || a1 == "diff")) ||
		(a0 == "issue" && (a1 == "list" || a1 == "view")) ||
		(a0 == "run" && (a1 == "list" || a1 == "view"))
	if !ok {
		return false
	}
	for _, a := range args[2:] {
		low := strings.ToLower(strings.Trim(a, `"'`))
		// Exempt `gh run view --log` / `--log-failed` / `--exit-status` (top-truncating CI logs loses the failure tail!).
		if low == "--web" || low == "-w" || low == "--json" || strings.HasPrefix(low, "--json=") ||
			low == "--jq" || strings.HasPrefix(low, "--jq=") || low == "--template" || strings.HasPrefix(low, "--template=") ||
			low == "--log" || low == "--log-failed" || low == "--exit-status" {
			return false
		}
	}
	return true
}

func isSafeCompactDockerCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[0], `"'`))
	if sub != "ps" && sub != "logs" {
		return false
	}
	for _, a := range args[1:] {
		low := strings.ToLower(strings.Trim(a, `"'`))
		if low == "-f" || low == "--follow" || low == "--format" || strings.HasPrefix(low, "--format=") ||
			low == "-q" || low == "--quiet" {
			return false
		}
		if strings.HasPrefix(low, "-") && !strings.HasPrefix(low, "--") && strings.ContainsAny(low[1:], "fq") {
			return false
		}
	}
	return true
}

func isSafeCompactKubectlCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[0], `"'`))
	if sub != "get" && sub != "logs" {
		return false
	}
	for _, a := range args[1:] {
		low := strings.ToLower(strings.Trim(a, `"'`))
		if low == "-f" || low == "--follow" || low == "-w" || low == "--watch" || low == "--watch-only" ||
			low == "-o" || strings.HasPrefix(low, "-o") || low == "--output" || strings.HasPrefix(low, "--output=") {
			return false
		}
		if strings.HasPrefix(low, "-") && !strings.HasPrefix(low, "--") && strings.ContainsAny(low[1:], "fwo") {
			return false
		}
	}
	return true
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

// buildPreAutoWrapJSON formats PreToolUse updatedInput JSON cleanly per host agent dialect:
//   - Preserves original command key (`cmd` vs `command`) and all sibling tool_input fields.
//   - When allowAuto == false, omits permissionDecision / permission / decision so the host agent's
//     own user-configured allowlist and approval mode govern (never forcing a manual "ask" prompt!).
//   - When allowAuto == true (HEAD loup.toml opt-in), explicitly emits `"allow"`.
func buildPreAutoWrapJSON(wrappedCmd string, origInput map[string]any, agent string, hookEventName string, allowAuto bool) string {
	ag := strings.ToLower(strings.TrimSpace(agent))
	if ag == "antigravity" {
		cmdKey := "CommandLine"
		if _, hasLower := origInput["command"]; hasLower {
			if _, hasCamel := origInput["CommandLine"]; !hasCamel {
				cmdKey = "command"
			}
		}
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
		// Cursor `beforeShellExecution` does NOT support `updated_input`; only rewrite on `preToolUse`!
		if !strings.EqualFold(strings.TrimSpace(hookEventName), "preToolUse") {
			return ""
		}
	}
	updated := make(map[string]any, len(origInput)+1)
	for k, v := range origInput {
		updated[k] = v
	}
	if _, hasCmd := origInput["cmd"]; hasCmd {
		updated["cmd"] = wrappedCmd
	} else {
		updated["command"] = wrappedCmd
	}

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
