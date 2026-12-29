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

	// Strip ONLY pure unquoted leading `KEY=VALUE` env assignments using exact token byte spans
	// (fixes `FOO="a b" go test` quoted-env corruption, rejects `"FOO=1" go test` quoted commands,
	// blocks PATH/LD_PRELOAD/GIT_*/GOFLAGS hijacks, and NEVER rewrites `sudo`/`nohup`/`time`/`nice`/`env`!).
	envCount := 0
	hasCIEnv := false
	for envCount < len(segs[0].tokens) && envCount < len(segs[0].spans) {
		sp := segs[0].spans[envCount]
		if sp.start < 0 || sp.end > len(cleanTarget) || sp.start >= sp.end {
			break
		}
		rawTok := cleanTarget[sp.start:sp.end]
		if rawTok[0] == '"' || rawTok[0] == '\'' {
			break // Quoted `"FOO=1"` is a command name, NOT a POSIX env assignment!
		}
		rawEq := strings.IndexByte(rawTok, '=')
		if rawEq <= 0 || strings.ContainsAny(rawTok[:rawEq], `"'`) || !isShellIdent(rawTok[:rawEq]) {
			break
		}
		t := segs[0].tokens[envCount]
		eq := strings.IndexByte(t, '=')
		if eq <= 0 || !isShellIdent(t[:eq]) {
			break
		}
		k, v := t[:eq], t[eq+1:]
		if isDangerousPOSIXEnvVar(k, v) {
			return "", false
		}
		if k == "CI" && (v == "1" || strings.EqualFold(v, "true")) {
			hasCIEnv = true
		}
		envCount++
	}
	if envCount >= len(segs[0].tokens) || envCount >= len(segs[0].spans) {
		return "", false
	}
	fields := segs[0].tokens[envCount:]
	envPrefix := ""
	cmdBody := cleanTarget
	if envCount > 0 {
		cmdStart := segs[0].spans[envCount].start
		if cmdStart <= 0 || cmdStart >= len(cleanTarget) {
			return "", false
		}
		envPrefix = strings.TrimSpace(cleanTarget[:cmdStart]) + " "
		cmdBody = strings.TrimSpace(cleanTarget[cmdStart:])
	}
	base0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
	if base0 == "loup" || base0 == "loup.exe" {
		return "", false
	}
	if isSecretBearingShellArgs(fields) {
		return "", false
	}

	// Reject dangerous runner flags, help/version/discovery/mutating flags, watch/interactive modes,
	// machine-readable output, benchmarks/fuzz/cover, and single-test verbose debugging!
	isPytest := isPytestInvocation(fields)
	hasVerboseFlag := false
	hasRunFilter := false
	for _, f := range fields[1:] {
		rawFlag := strings.Trim(f, `"'`)
		lf := strings.ToLower(rawFlag)
		switch {
		case lf == "-h" || lf == "--help" || lf == "--version" || rawFlag == "-V" ||
			lf == "--collect-only" || lf == "--co" || lf == "--listtests" ||
			lf == "-list" || strings.HasPrefix(lf, "-list=") || lf == "--list-tests" ||
			lf == "--showconfig" || lf == "--print-config" ||
			lf == "--fix" || lf == "--fix-only" || lf == "--fix-suggestions" || lf == "--fix-dangerously" ||
			lf == "--unsafe-fixes" || lf == "--write" || lf == "--apply" || lf == "--apply-unsafe" ||
			lf == "--script-shell" || strings.HasPrefix(lf, "--script-shell="):
			return "", false
		case lf == "-exec" || strings.HasPrefix(lf, "-exec=") || lf == "--exec" || strings.HasPrefix(lf, "--exec=") ||
			lf == "-toolexec" || strings.HasPrefix(lf, "-toolexec=") || lf == "--toolexec" || strings.HasPrefix(lf, "--toolexec="):
			return "", false
		case lf == "--watch" || (lf == "-w" && base0 != "git" && base0 != "npm") || lf == "--watchall" || lf == "--watch-all" || lf == "--watch-only" ||
			lf == "--ui" || lf == "--interactive" || lf == "-i" || lf == "--pdb" || lf == "--trace" || lf == "--web":
			return "", false
		case lf == "-bench" || strings.HasPrefix(lf, "-bench=") || lf == "--bench" || strings.HasPrefix(lf, "--bench=") ||
			lf == "-fuzz" || strings.HasPrefix(lf, "-fuzz=") || lf == "--fuzz" || strings.HasPrefix(lf, "--fuzz=") ||
			lf == "-cover" || strings.HasPrefix(lf, "-cover") || lf == "--cover" || strings.HasPrefix(lf, "--cover"):
			return "", false
		case lf == "-json" || strings.HasPrefix(lf, "--json") || strings.HasPrefix(lf, "--junitxml") ||
			strings.HasPrefix(lf, "--reporter=json") || strings.HasPrefix(lf, "--format=json") ||
			strings.HasPrefix(lf, "--output-format") || lf == "--nocapture" || lf == "--capture=no" ||
			(lf == "-s" && isPytest) ||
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

	if !isAllowlistedNoisyRunnerWithEnv(ctx, repo, cdDir, fields, hasCIEnv) {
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
	return isAllowlistedNoisyRunnerWithEnv(ctx, repo, cdDir, fields, false)
}

func isAllowlistedNoisyRunnerWithEnv(ctx context.Context, repo *gitrepo.Repo, cdDir string, fields []string, hasCIEnv bool) bool {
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
	return isAllowlistedNoisyRunnerCI(fields, hasCIEnv)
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
	return isAllowlistedNoisyRunnerCI(fields, false)
}

func isAllowlistedNoisyRunnerCI(fields []string, hasCIEnv bool) bool {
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
		return hasCIEnv || hasVitestRunArg(fields[1:])
	case "ruff":
		return isSafeRuffArgs(fields[1:])
	case "biome":
		return isSafeBiomeArgs(fields[1:])
	case "pytest", "jest", "tsc", "rspec", "eslint", "oxlint", "golangci-lint", "mypy", "pyright", "basedpyright":
		return true
	case "python", "python3":
		if cmd1 != "-m" {
			return false
		}
		if cmd2 == "ruff" {
			return isSafeRuffArgs(fields[3:])
		}
		return cmd2 == "pytest" || cmd2 == "mypy" || cmd2 == "unittest"
	case "uv":
		if cmd1 != "run" {
			return false
		}
		rest := stripUVRunFlags(fields[2:])
		if len(rest) == 0 {
			return false
		}
		u0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		if u0 == "ruff" {
			return isSafeRuffArgs(rest[1:])
		}
		if (u0 == "python" || u0 == "python3") && len(rest) >= 3 && strings.Trim(rest[1], `"'`) == "-m" {
			mod := strings.ToLower(strings.Trim(rest[2], `"'`))
			if mod == "ruff" {
				return isSafeRuffArgs(rest[3:])
			}
			return mod == "pytest" || mod == "mypy" || mod == "unittest"
		}
		return u0 == "pytest" || u0 == "mypy" || u0 == "pyright" || u0 == "basedpyright"
	case "poetry":
		if cmd1 != "run" {
			return false
		}
		if cmd2 == "ruff" {
			return isSafeRuffArgs(fields[3:])
		}
		return cmd2 == "pytest" || cmd2 == "mypy" || cmd2 == "pyright" || cmd2 == "basedpyright"
	case "npx":
		if cmd1 == "vitest" {
			return hasCIEnv || hasVitestRunArg(fields[2:])
		}
		if cmd1 == "turbo" {
			return isAllowlistedTurboArgs(fields[2:])
		}
		if cmd1 == "biome" {
			return isSafeBiomeArgs(fields[2:])
		}
		if cmd1 == "playwright" {
			return isSafePlaywrightArgs(fields[2:])
		}
		return cmd1 == "jest" || cmd1 == "tsc" || cmd1 == "eslint" || cmd1 == "oxlint"
	case "bunx":
		if cmd1 == "vitest" {
			return hasCIEnv || hasVitestRunArg(fields[2:])
		}
		if cmd1 == "turbo" {
			return isAllowlistedTurboArgs(fields[2:])
		}
		if cmd1 == "biome" {
			return isSafeBiomeArgs(fields[2:])
		}
		if cmd1 == "playwright" {
			return isSafePlaywrightArgs(fields[2:])
		}
		return cmd1 == "tsc" || cmd1 == "eslint" || cmd1 == "oxlint" || cmd1 == "jest"
	case "bun":
		return cmd1 == "test" || (cmd1 == "run" && isAllowlistedScriptName(cmd2))
	case "deno":
		return cmd1 == "test" || cmd1 == "check" || cmd1 == "lint"
	case "dotnet":
		if cmd1 == "test" || cmd1 == "build" {
			return true
		}
		if cmd1 == "format" {
			return isSafeDotnetFormatArgs(fields[2:])
		}
		return false
	case "msbuild", "ctest", "ninja", "phpunit":
		return true
	case "cmake":
		return cmd1 == "--build"
	case "make":
		return isSafeMakeArgs(fields[1:])
	case "swift":
		return cmd1 == "test" || cmd1 == "build"
	case "flutter", "dart":
		return cmd1 == "test" || cmd1 == "analyze"
	case "zig":
		return cmd1 == "test" || (cmd1 == "build" && (cmd2 == "" || cmd2 == "test"))
	case "mix":
		return cmd1 == "test" || cmd1 == "compile"
	case "npm":
		rest := fields[1:]
		for len(rest) > 0 {
			f0 := strings.ToLower(strings.Trim(rest[0], `"'`))
			if (f0 == "--prefix" || f0 == "-w" || f0 == "--workspace") && len(rest) >= 2 {
				val := strings.Trim(rest[1], `"'`)
				if f0 == "--prefix" && !isSafeRepoRelSubdir(val) {
					return false
				}
				if val == "" || strings.HasPrefix(val, "-") {
					return false
				}
				rest = rest[2:]
				continue
			}
			if strings.HasPrefix(f0, "--prefix=") {
				if !isSafeRepoRelSubdir(strings.Trim(rest[0], `"'`)[len("--prefix="):]) {
					return false
				}
				rest = rest[1:]
				continue
			}
			if strings.HasPrefix(f0, "--workspace=") {
				val := strings.Trim(rest[0], `"'`)[len("--workspace="):]
				if val == "" || strings.HasPrefix(val, "-") {
					return false
				}
				rest = rest[1:]
				continue
			}
			break
		}
		if len(rest) == 0 {
			return false
		}
		// Reject `--prefix`, config overrides, or post-subcommand `-w` (watch mode e.g. `npm test -- -w`)!
		for _, a := range rest {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "-w" || la == "--prefix" || strings.HasPrefix(la, "--prefix=") || la == "-c" || la == "--userconfig" || strings.HasPrefix(la, "--userconfig=") {
				return false
			}
		}
		r0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		r1 := ""
		if len(rest) >= 2 {
			r1 = strings.ToLower(strings.Trim(rest[1], `"'`))
		}
		return r0 == "test" || (r0 == "run" && isAllowlistedScriptName(r1))
	case "pnpm":
		rest := fields[1:]
		for len(rest) > 0 {
			rawF0 := strings.Trim(rest[0], `"'`)
			f0 := strings.ToLower(rawF0)
			// Only uppercase `-F` (or `--filter`) is pnpm's workspace filter; lowercase `-f` is `--force`!
			if (f0 == "--filter" || rawF0 == "-F") && len(rest) >= 2 {
				pkg := strings.Trim(rest[1], `"'`)
				if pkg == "" || strings.HasPrefix(pkg, "-") {
					return false
				}
				rest = rest[2:]
				continue
			}
			if strings.HasPrefix(f0, "--filter=") {
				pkg := rawF0[len("--filter="):]
				if pkg == "" || strings.HasPrefix(pkg, "-") {
					return false
				}
				rest = rest[1:]
				continue
			}
			break
		}
		if len(rest) == 0 {
			return false
		}
		for _, a := range rest {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "-c" || la == "--dir" || strings.HasPrefix(la, "--dir=") ||
				la == "--cwd" || strings.HasPrefix(la, "--cwd=") ||
				la == "--config" || strings.HasPrefix(la, "--config=") ||
				la == "--userconfig" || strings.HasPrefix(la, "--userconfig=") {
				return false
			}
		}
		p0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		p1 := ""
		if len(rest) >= 2 {
			p1 = strings.ToLower(strings.Trim(rest[1], `"'`))
		}
		if p0 == "turbo" {
			return isAllowlistedTurboArgs(rest[1:])
		}
		if p0 == "vitest" {
			return hasCIEnv || hasVitestRunArg(rest[1:])
		}
		if p0 == "biome" {
			return isSafeBiomeArgs(rest[1:])
		}
		if p0 == "playwright" {
			return isSafePlaywrightArgs(rest[1:])
		}
		if p0 == "jest" || p0 == "tsc" || p0 == "eslint" || p0 == "oxlint" {
			return true
		}
		if p0 == "exec" {
			if p1 == "vitest" {
				return hasCIEnv || hasVitestRunArg(rest[2:])
			}
			if p1 == "turbo" {
				return isAllowlistedTurboArgs(rest[2:])
			}
			if p1 == "biome" {
				return isSafeBiomeArgs(rest[2:])
			}
			if p1 == "playwright" {
				return isSafePlaywrightArgs(rest[2:])
			}
			return p1 == "jest" || p1 == "tsc" || p1 == "eslint" || p1 == "oxlint"
		}
		if p0 == "run" {
			return isAllowlistedScriptName(p1)
		}
		return isAllowlistedScriptName(p0)
	case "yarn":
		rest := fields[1:]
		if len(rest) >= 2 && strings.EqualFold(strings.Trim(rest[0], `"'`), "workspace") {
			pkg := strings.Trim(rest[1], `"'`)
			if pkg == "" || strings.HasPrefix(pkg, "-") {
				return false
			}
			rest = rest[2:]
		}
		if len(rest) == 0 {
			return false
		}
		for _, a := range rest {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "-c" || la == "--cwd" || strings.HasPrefix(la, "--cwd=") ||
				la == "--dir" || strings.HasPrefix(la, "--dir=") ||
				la == "--config" || strings.HasPrefix(la, "--config=") ||
				la == "--userconfig" || strings.HasPrefix(la, "--userconfig=") {
				return false
			}
		}
		y0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		y1 := ""
		if len(rest) >= 2 {
			y1 = strings.ToLower(strings.Trim(rest[1], `"'`))
		}
		if y0 == "vitest" {
			return hasCIEnv || hasVitestRunArg(rest[1:])
		}
		if y0 == "biome" {
			return isSafeBiomeArgs(rest[1:])
		}
		if y0 == "playwright" {
			return isSafePlaywrightArgs(rest[1:])
		}
		if y0 == "jest" || y0 == "tsc" || y0 == "eslint" || y0 == "oxlint" {
			return true
		}
		if y0 == "run" {
			return isAllowlistedScriptName(y1)
		}
		return isAllowlistedScriptName(y0)
	case "cargo":
		return cmd1 == "test" || cmd1 == "clippy" || cmd1 == "check" || cmd1 == "build" || (cmd1 == "nextest" && cmd2 == "run")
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

// isSafeCompactGitCommand allows strictly read-only, non-machine-parsed `git [--no-pager] [-C <safe-dir>] status|diff|log|show`
// while hard-blocking RCE/config/write flags (`-c`, `--output`, `--ext-diff`, `--textconv`) and `git show <ref>:<file>` blob reads!
func isSafeCompactGitCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	i := 0
	for i < len(args) {
		raw := strings.Trim(args[i], `"'`)
		low := strings.ToLower(raw)
		if low == "--no-pager" {
			i++
			continue
		}
		if raw == "-C" {
			if i+1 >= len(args) {
				return false
			}
			dir := strings.Trim(args[i+1], `"'`)
			if !isSafeRepoRelSubdir(dir) {
				return false
			}
			i += 2
			continue
		}
		if strings.HasPrefix(raw, "-") {
			return false // Rejects other global flags before subcommand (`git -c ...`, `git --exec-path ...`, `--git-dir`, etc.)!
		}
		break
	}
	if i >= len(args) {
		return false
	}
	sub := strings.ToLower(strings.Trim(args[i], `"'`))
	switch sub {
	case "status", "diff", "log", "show":
	default:
		return false
	}
	for _, a := range args[i+1:] {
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
		case low == "--frozen" || low == "--no-sync" || low == "--all-extras" || low == "--dev" ||
			low == "--no-dev" || low == "--isolated" || low == "--quiet" || low == "-q":
			i++
		case low == "--package" || low == "--extra" || low == "--group" || low == "--python" || low == "-p":
			if i+1 >= len(args) {
				return nil
			}
			i += 2
		case strings.HasPrefix(low, "--package=") || strings.HasPrefix(low, "--extra=") ||
			strings.HasPrefix(low, "--group=") || strings.HasPrefix(low, "--python="):
			i++
		default:
			return args[i:]
		}
	}
	return nil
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
		for _, cand := range []string{"CommandLine", "command_line", "commandLine", "command", "cmd"} {
			if _, ok := origInput[cand]; ok {
				cmdKey = cand
				break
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
		// Cursor `beforeShellExecution` does NOT support `updated_input`; allow `preToolUse` (and empty/omitted event name).
		if strings.EqualFold(strings.TrimSpace(hookEventName), "beforeShellExecution") {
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
