package hooks

import (
	"context"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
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

// AutoWrapCommandWithRepo wraps bare allowlisted test/build/lint runners, safe `cd <dir> && <allowlisted>` RHS,
// and clean-vs-HEAD `./gradlew` / `./mvnw` wrappers while hard-exempting secret-bearing commands and dangerous flags.
func AutoWrapCommandWithRepo(ctx context.Context, repo *gitrepo.Repo, cmdStr, agent string, lookPath func(string) (string, error)) (string, bool) {
	wrapped, ok, _ := AutoWrapCommandWithConfig(ctx, repo, config.Config{}, "", cmdStr, agent, lookPath)
	return wrapped, ok
}

// AutoWrapCommandWithConfig evaluates auto-wrap eligibility honoring `cfg.Hooks.AutoWrapExclude` and
// returning `autoAllowSafe = false` for local `.venv`/`node_modules/.bin`, `docker build`, and frozen installs
// so `hooks.auto_wrap_allow` NEVER silently auto-approves local binaries or builds.
func AutoWrapCommandWithConfig(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, sessionID, cmdStr, agent string, lookPath func(string) (string, error)) (wrapped string, ok bool, autoAllowSafe bool) {
	return AutoWrapCommandWithOpts(ctx, repo, cfg, sessionID, "", cmdStr, agent, lookPath)
}

// AutoWrapCommandWithOpts additionally accepts an explicit hook-reported `workDir` (e.g. tool_input.cwd)
// confined to `repo.TopLevel` before resolving relative `cdDir`, `./gradlew`/`./mvnw`, or local `.venv`/`node_modules/.bin`.
func AutoWrapCommandWithOpts(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, sessionID, workDir, cmdStr, agent string, lookPath func(string) (string, error)) (wrapped string, ok bool, autoAllowSafe bool) {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "claude", "codex", "cursor", "antigravity":
	default:
		return "", false, false
	}
	if os.Getenv("LOUP_IN_WRAP") == "1" {
		return "", false, false
	}
	trimmed := strings.TrimSpace(cmdStr)
	if trimmed == "" {
		return "", false, false
	}

	// Support safe `cd <dir> && <allowlisted>` and PowerShell `$env:K="v"; Set-Location/cd <dir>; <allowlisted>` prefixes.
	cdPrefix := ""
	cdDir := ""
	cdOp := "&&"
	targetCmd := trimmed
	psHasCIEnv := false
	if strings.Contains(trimmed, "&&") || strings.Contains(trimmed, ";") {
		var ok bool
		cdPrefix, cdDir, targetCmd, cdOp, ok = parseSafeCDCompound(trimmed)
		if !ok {
			cdPrefix, cdDir, targetCmd, cdOp, psHasCIEnv, ok = parseSafePowerShellPrefix(trimmed)
		}
		if !ok {
			return "", false, false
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
		return "", false, false
	}
	segs := tokenizePOSIXShell(cleanTarget)
	if len(segs) != 1 || segs[0].hasExpansion || segs[0].hasRedir || segs[0].hasSubprocess {
		return "", false, false
	}

	// Strip ONLY pure unquoted leading `KEY=VALUE` env assignments using exact token byte spans
	// (fixes `FOO="a b" go test` quoted-env corruption, rejects `"FOO=1" go test` quoted commands,
	// blocks PATH/LD_PRELOAD/GIT_*/GOFLAGS hijacks, and NEVER rewrites `sudo`/`nohup`/`time`/`nice`/`env`!).
	envCount := 0
	hasCIEnv := psHasCIEnv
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
			return "", false, false
		}
		if k == "CI" && (v == "1" || strings.EqualFold(v, "true")) {
			hasCIEnv = true
		}
		envCount++
	}
	if envCount >= len(segs[0].tokens) || envCount >= len(segs[0].spans) {
		return "", false, false
	}
	fields := segs[0].tokens[envCount:]
	envPrefix := ""
	cmdBody := cleanTarget
	if envCount > 0 {
		cmdStart := segs[0].spans[envCount].start
		if cmdStart <= 0 || cmdStart >= len(cleanTarget) {
			return "", false, false
		}
		envPrefix = strings.TrimSpace(cleanTarget[:cmdStart]) + " "
		cmdBody = strings.TrimSpace(cleanTarget[cmdStart:])
	}
	base0 := strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`)))
	if base0 == "loup" || base0 == "loup.exe" {
		return "", false, false
	}
	if isSecretBearingShellArgs(fields) {
		return "", false, false
	}
	if isAutoWrapExcluded(fields, cfg.Hooks.AutoWrapExclude) {
		return "", false, false
	}

	// Reject dangerous runner flags, help/version/discovery/mutating flags, watch/interactive modes,
	// machine-readable output, benchmarks/fuzz/cover, and single-test verbose debugging!
	isPytest := isPytestInvocation(fields)
	isJest := isJestInvocation(fields)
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
			return "", false, false
		case lf == "-exec" || strings.HasPrefix(lf, "-exec=") || lf == "--exec" || strings.HasPrefix(lf, "--exec=") ||
			lf == "-toolexec" || strings.HasPrefix(lf, "-toolexec=") || lf == "--toolexec" || strings.HasPrefix(lf, "--toolexec="):
			return "", false, false
		case lf == "--watch" || (lf == "-w" && base0 != "npm") || lf == "--watchall" || lf == "--watch-all" || lf == "--watch-only" ||
			lf == "--ui" || lf == "--interactive" || (lf == "-i" && !isJest) || lf == "--pdb" || lf == "--trace" || lf == "--web":
			return "", false, false
		case lf == "-bench" || strings.HasPrefix(lf, "-bench=") || lf == "--bench" || strings.HasPrefix(lf, "--bench=") ||
			lf == "-fuzz" || strings.HasPrefix(lf, "-fuzz=") || lf == "--fuzz" || strings.HasPrefix(lf, "--fuzz=") ||
			lf == "-cover" || strings.HasPrefix(lf, "-cover") || lf == "--cover" || strings.HasPrefix(lf, "--cover"):
			return "", false, false
		case lf == "-json" || strings.HasPrefix(lf, "--json") || strings.HasPrefix(lf, "--junitxml") ||
			strings.HasPrefix(lf, "--reporter=json") || strings.HasPrefix(lf, "--format=json") ||
			strings.HasPrefix(lf, "--output-format") || lf == "--nocapture" || lf == "--capture=no" ||
			(lf == "-s" && isPytest) ||
			lf == "-vv" || lf == "-vvv" || lf == "-vs" || lf == "-sv" || lf == "--tb=long" || lf == "--showlocals" || lf == "-ra" ||
			lf == "--jq" || strings.HasPrefix(lf, "--jq=") || lf == "--template" || strings.HasPrefix(lf, "--template="):
			return "", false, false
		case lf == "-v" || lf == "--verbose":
			hasVerboseFlag = true
		case lf == "-run" || strings.HasPrefix(lf, "-run=") || lf == "--run" || strings.HasPrefix(lf, "--run=") ||
			lf == "-k" || strings.HasPrefix(lf, "-k=") || strings.Contains(lf, "::"):
			hasRunFilter = true
		}
	}
	if hasVerboseFlag && hasRunFilter {
		return "", false, false // Preserve t.Log / println output when debugging a single filtered test!
	}

	allowed, allowSafe := isAllowlistedNoisyRunnerWithMeta(ctx, repo, sessionID, workDir, cdDir, fields, hasCIEnv)
	if !allowed {
		return "", false, false
	}
	// Check `loup` PATH resolvability strictly AFTER allowlist matching (0 syscalls on non-allowlisted commands!),
	// using a pure in-memory os.Executable()+PATH check when lookPath == nil (eliminates 200-500 Windows stat calls!).
	if !isLoupResolvableOnPath(lookPath) {
		return "", false, false
	}
	if cdPrefix != "" {
		if cdOp == ";" {
			return cdPrefix + "; " + envPrefix + "loup wrap -- " + cmdBody, true, allowSafe
		}
		return cdPrefix + " && " + envPrefix + "loup wrap -- " + cmdBody, true, allowSafe
	}
	return envPrefix + "loup wrap -- " + cmdBody, true, allowSafe
}

func isAutoWrapExcluded(fields []string, excludes []string) bool {
	if len(excludes) == 0 || len(fields) == 0 {
		return false
	}
	_, cls := digest.ClassifyCommand(fields)
	clsLow := strings.ToLower(strings.TrimSpace(cls))
	base0 := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(fields[0], `"'`))), ".exe")
	for _, ex := range excludes {
		e := strings.ToLower(strings.TrimSpace(ex))
		if e == "" {
			continue
		}
		if clsLow == e || base0 == e || strings.HasPrefix(clsLow, e+" ") {
			return true
		}
	}
	return false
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
	ok, _ := isAllowlistedNoisyRunnerWithMeta(ctx, repo, "", "", cdDir, fields, hasCIEnv)
	return ok
}

func resolveAutoWrapExecDir(repo *gitrepo.Repo, workDir, cdDir string) string {
	execDir := repo.TopLevel
	if wd := strings.TrimSpace(workDir); wd != "" {
		cand := wd
		if !filepath.IsAbs(cand) {
			cand = filepath.Join(repo.TopLevel, cand)
		}
		if gitrepo.ToRepoRel(repo.TopLevel, cand) != "" {
			execDir = filepath.Clean(cand)
		}
	} else if cwd, err := os.Getwd(); err == nil && cwd != "" {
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
	return execDir
}

func isAllowlistedNoisyRunnerWithMeta(ctx context.Context, repo *gitrepo.Repo, sessionID, workDir, cdDir string, fields []string, hasCIEnv bool) (allowed bool, autoAllowSafe bool) {
	raw0 := strings.Trim(fields[0], `"'`)
	norm0 := strings.ReplaceAll(raw0, `\`, "/")
	// Allow clean-vs-HEAD `./gradlew` / `./mvnw` / `.\gradlew.bat` / `.\mvnw.cmd` strictly when resolved inside repo.TopLevel
	// (respecting workDir / cdDir / cwd!) AND verified symlink-safe via repo.ReadWorkingFile vs HEAD!
	if (norm0 == "./gradlew" || norm0 == "./mvnw" || strings.EqualFold(norm0, "./gradlew.bat") || strings.EqualFold(norm0, "./mvnw.cmd")) && repo != nil {
		wrapperName := strings.TrimPrefix(norm0, "./")
		execDir := resolveAutoWrapExecDir(repo, workDir, cdDir)
		resolvedRel := gitrepo.ToRepoRel(repo.TopLevel, filepath.Join(execDir, wrapperName))
		if resolvedRel == "" {
			return false, false // Outside repository root -> refuse!
		}
		if isFileCleanVsHead(ctx, repo, resolvedRel) {
			return isSafeMvnOrGradleArgs(fields[1:]), true
		}
		return false, false
	}
	// Safe local virtualenv / node_modules/.bin runners: strictly confined via os.OpenRoot (every path
	// component non-symlink!), NOT edited in this session (fail-closed on empty session or `*bash*`),
	// NOT git-tracked, and NEVER auto-approved (`autoAllowSafe = false`)!
	if strings.Contains(norm0, "/") && repo != nil {
		if ok := isSafeLocalVenvOrNodeBinRunner(ctx, repo, sessionID, workDir, cdDir, norm0, fields, hasCIEnv); ok {
			return true, false
		}
		return false, false
	}
	return isAllowlistedNoisyRunnerMetaCI(fields, hasCIEnv)
}

func isSafeLocalVenvOrNodeBinRunner(ctx context.Context, repo *gitrepo.Repo, sessionID, workDir, cdDir, norm0 string, fields []string, hasCIEnv bool) bool {
	if repo == nil || strings.TrimSpace(sessionID) == "" {
		return false
	}
	// Reject any `..` traversal or absolute path before cleaning!
	if strings.HasPrefix(norm0, "/") || strings.Contains(norm0, "..") || (len(norm0) >= 2 && norm0[1] == ':') {
		return false
	}
	clean := path.Clean(strings.TrimPrefix(norm0, "./"))
	dirLow := strings.ToLower(path.Dir(clean))
	baseLow := strings.ToLower(path.Base(clean))
	var synthBin string
	var guardedPrefix string
	switch dirLow {
	case ".venv/bin", ".venv/scripts", "venv/bin", "venv/scripts":
		b := strings.TrimSuffix(baseLow, ".exe")
		if b != "pytest" && b != "ruff" && b != "mypy" && b != "pyright" && b != "basedpyright" {
			return false
		}
		synthBin = b
		guardedPrefix = strings.Split(dirLow, "/")[0] + "/"
	case "node_modules/.bin":
		b := strings.TrimSuffix(strings.TrimSuffix(baseLow, ".cmd"), ".exe")
		switch b {
		case "vitest", "jest", "tsc", "eslint", "biome", "oxlint", "svelte-check", "vue-tsc", "next", "vite", "prisma", "nx":
			synthBin = b
		default:
			return false
		}
		guardedPrefix = "node_modules/"
	default:
		return false
	}
	execDir := resolveAutoWrapExecDir(repo, workDir, cdDir)
	resolvedRel := gitrepo.ToRepoRel(repo.TopLevel, filepath.Join(execDir, filepath.FromSlash(clean)))
	if resolvedRel == "" || !filepath.IsLocal(filepath.FromSlash(resolvedRel)) {
		return false
	}
	// Fail-closed session-edit guard: refuse if `*bash*` ran in this session OR if this binary /
	// its venv/node_modules directory was modified in the session (case-insensitive on Windows!).
	edited := LoadSessionEditedPaths(repo.CacheDir(), sessionID)
	if edited["*bash*"] {
		return false
	}
	relLow := strings.ToLower(filepath.ToSlash(resolvedRel))
	for ep := range edited {
		epLow := strings.ToLower(filepath.ToSlash(ep))
		if epLow == relLow || strings.HasPrefix(epLow, guardedPrefix) || strings.Contains(epLow, "/"+guardedPrefix) {
			return false
		}
	}
	// Verify EVERY intermediate directory + final binary via confined os.OpenRoot.Lstat (zero symlinks!).
	root, err := os.OpenRoot(repo.TopLevel)
	if err != nil {
		return false
	}
	defer root.Close()
	parts := strings.Split(filepath.ToSlash(resolvedRel), "/")
	for i := range parts {
		sub := strings.Join(parts[:i+1], "/")
		info, lErr := root.Lstat(filepath.FromSlash(sub))
		if lErr != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if i == len(parts)-1 && info.IsDir() {
			return false
		}
	}
	// SECURITY P0: Refuse anomalously git-tracked `.venv`/`venv`/`node_modules/.bin` binaries!
	// Use stdout-only Output() because `ls-files --error-unmatch` writes its normal "did not match"
	// message to stderr when the file is untracked!
	if out, gErr := gitrepo.NewCommand(ctx, repo.TopLevel, "--no-optional-locks", "ls-files", "--error-unmatch", "--", resolvedRel).Output(); gErr == nil && len(strings.TrimSpace(string(out))) > 0 {
		return false
	}
	synthFields := append([]string{synthBin}, fields[1:]...)
	ok, _ := isAllowlistedNoisyRunnerMetaCI(synthFields, hasCIEnv)
	return ok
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
	ok, _ := isAllowlistedNoisyRunnerMetaCI(fields, hasCIEnv)
	return ok
}

func isAllowlistedNoisyRunnerMetaCI(fields []string, hasCIEnv bool) (allowed bool, autoAllowSafe bool) {
	raw0 := strings.Trim(fields[0], `"'`)
	// SECURITY: Strictly reject path-qualified binaries (`./pytest`, `/tmp/evil/go`, `C:\evil\go.exe`)!
	// Only bare PATH-resolved executables may ever be auto-wrapped here (local .venv/node_modules handled above)!
	if strings.ContainsAny(raw0, `/\`) {
		return false, false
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

	// Non-autoAllowSafe runners (docker build, frozen installs): safe to wrap for log compression,
	// but MUST NEVER trigger `permissionDecision: "allow"` under `hooks.auto_wrap_allow`!
	if cmd0 == "docker" {
		if isSafeDockerBuildArgs(fields[1:]) {
			return true, false
		}
		return false, false
	}
	if isSafeFrozenInstall(cmd0, fields[1:]) {
		return true, false
	}

	switch cmd0 {
	case "go":
		return cmd1 == "test" || cmd1 == "build" || cmd1 == "vet", true
	case "vitest":
		// Bare `vitest` starts interactive watch mode outside CI and would hang under `loup wrap`!
		return hasCIEnv || hasVitestRunArg(fields[1:]), true
	case "ruff":
		return isSafeRuffArgs(fields[1:]), true
	case "biome":
		return isSafeBiomeArgs(fields[1:]), true
	case "pytest", "jest", "tsc", "rspec", "eslint", "oxlint", "golangci-lint", "mypy", "pyright", "basedpyright", "svelte-check", "vue-tsc":
		return true, true
	case "next", "vite":
		return isSafeNextOrViteArgs(fields[1:]), true
	case "prisma":
		return isSafePrismaArgs(fields[1:]), true
	case "nx":
		return isSafeNxArgs(fields[1:]), true
	case "node":
		return hasNodeTestFlag(fields[1:]), true
	case "python", "python3":
		if cmd1 != "-m" {
			return false, false
		}
		if cmd2 == "ruff" {
			return isSafeRuffArgs(fields[3:]), true
		}
		return cmd2 == "pytest" || cmd2 == "mypy" || cmd2 == "unittest" || cmd2 == "pyright" || cmd2 == "basedpyright", true
	case "uv":
		if cmd1 != "run" {
			return false, false
		}
		rest, uvSafe := stripUVRunFlagsSafe(fields[2:])
		if len(rest) == 0 {
			return false, false
		}
		u0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		if u0 == "ruff" {
			return isSafeRuffArgs(rest[1:]), uvSafe
		}
		if (u0 == "python" || u0 == "python3") && len(rest) >= 3 && strings.Trim(rest[1], `"'`) == "-m" {
			mod := strings.ToLower(strings.Trim(rest[2], `"'`))
			if mod == "ruff" {
				return isSafeRuffArgs(rest[3:]), uvSafe
			}
			return mod == "pytest" || mod == "mypy" || mod == "unittest" || mod == "pyright" || mod == "basedpyright", uvSafe
		}
		return u0 == "pytest" || u0 == "mypy" || u0 == "pyright" || u0 == "basedpyright", uvSafe
	case "poetry":
		if cmd1 != "run" {
			return false, false
		}
		if cmd2 == "ruff" {
			return isSafeRuffArgs(fields[3:]), true
		}
		if (cmd2 == "python" || cmd2 == "python3") && len(fields) >= 5 && strings.Trim(fields[3], `"'`) == "-m" {
			mod := strings.ToLower(strings.Trim(fields[4], `"'`))
			if mod == "ruff" {
				return isSafeRuffArgs(fields[5:]), true
			}
			return mod == "pytest" || mod == "mypy" || mod == "unittest" || mod == "pyright" || mod == "basedpyright", true
		}
		return cmd2 == "pytest" || cmd2 == "mypy" || cmd2 == "pyright" || cmd2 == "basedpyright", true
	case "npx", "bunx":
		if cmd1 == "vitest" {
			return hasCIEnv || hasVitestRunArg(fields[2:]), true
		}
		if cmd1 == "turbo" {
			return isAllowlistedTurboArgs(fields[2:]), true
		}
		if cmd1 == "nx" {
			return isSafeNxArgs(fields[2:]), true
		}
		if cmd1 == "biome" {
			return isSafeBiomeArgs(fields[2:]), true
		}
		if cmd1 == "playwright" {
			return isSafePlaywrightArgs(fields[2:]), true
		}
		if cmd1 == "next" || cmd1 == "vite" {
			return isSafeNextOrViteArgs(fields[2:]), true
		}
		if cmd1 == "prisma" {
			return isSafePrismaArgs(fields[2:]), true
		}
		return cmd1 == "jest" || cmd1 == "tsc" || cmd1 == "eslint" || cmd1 == "oxlint" || cmd1 == "svelte-check" || cmd1 == "vue-tsc", true
	case "bun":
		rawCmd2 := ""
		if len(fields) >= 3 {
			rawCmd2 = strings.Trim(fields[2], `"'`)
		}
		return cmd1 == "test" || (cmd1 == "run" && isAllowlistedScriptName(rawCmd2)), true
	case "deno":
		return cmd1 == "test" || cmd1 == "check" || cmd1 == "lint", true
	case "dotnet":
		if cmd1 == "test" || cmd1 == "build" {
			return true, true
		}
		if cmd1 == "format" {
			return isSafeDotnetFormatArgs(fields[2:]), true
		}
		return false, false
	case "msbuild", "ctest", "ninja", "phpunit":
		return true, true
	case "cmake":
		return cmd1 == "--build", true
	case "make":
		return isSafeMakeArgs(fields[1:]), true
	case "swift":
		return cmd1 == "test" || cmd1 == "build", true
	case "flutter", "dart":
		return cmd1 == "test" || cmd1 == "analyze", true
	case "zig":
		return cmd1 == "test" || (cmd1 == "build" && (cmd2 == "" || cmd2 == "test")), true
	case "mix":
		return cmd1 == "test" || cmd1 == "compile", true
	case "npm":
		rest := fields[1:]
		for len(rest) > 0 {
			f0 := strings.ToLower(strings.Trim(rest[0], `"'`))
			if (f0 == "--prefix" || f0 == "-w" || f0 == "--workspace") && len(rest) >= 2 {
				val := strings.Trim(rest[1], `"'`)
				if f0 == "--prefix" && !isSafeRepoRelSubdir(val) {
					return false, false
				}
				if val == "" || strings.HasPrefix(val, "-") {
					return false, false
				}
				rest = rest[2:]
				continue
			}
			if strings.HasPrefix(f0, "--prefix=") {
				if !isSafeRepoRelSubdir(strings.Trim(rest[0], `"'`)[len("--prefix="):]) {
					return false, false
				}
				rest = rest[1:]
				continue
			}
			if strings.HasPrefix(f0, "--workspace=") {
				val := strings.Trim(rest[0], `"'`)[len("--workspace="):]
				if val == "" || strings.HasPrefix(val, "-") {
					return false, false
				}
				rest = rest[1:]
				continue
			}
			break
		}
		if len(rest) == 0 {
			return false, false
		}
		// Reject `--prefix`, config overrides, or post-subcommand `-w` (watch mode e.g. `npm test -- -w`)!
		for _, a := range rest {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "-w" || la == "--prefix" || strings.HasPrefix(la, "--prefix=") || la == "-c" || la == "--userconfig" || strings.HasPrefix(la, "--userconfig=") {
				return false, false
			}
		}
		r0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		rawR1 := ""
		if len(rest) >= 2 {
			rawR1 = strings.Trim(rest[1], `"'`)
		}
		return r0 == "test" || (r0 == "run" && isAllowlistedScriptName(rawR1)), true
	case "pnpm":
		rest := fields[1:]
		for len(rest) > 0 {
			rawF0 := strings.Trim(rest[0], `"'`)
			f0 := strings.ToLower(rawF0)
			if f0 == "-r" || f0 == "--recursive" {
				rest = rest[1:]
				continue
			}
			// Only uppercase `-F` (or `--filter`) is pnpm's workspace filter; lowercase `-f` is `--force`!
			if (f0 == "--filter" || rawF0 == "-F") && len(rest) >= 2 {
				pkg := strings.Trim(rest[1], `"'`)
				if pkg == "" || strings.HasPrefix(pkg, "-") {
					return false, false
				}
				rest = rest[2:]
				continue
			}
			if strings.HasPrefix(f0, "--filter=") {
				pkg := rawF0[len("--filter="):]
				if pkg == "" || strings.HasPrefix(pkg, "-") {
					return false, false
				}
				rest = rest[1:]
				continue
			}
			break
		}
		if len(rest) == 0 {
			return false, false
		}
		for _, a := range rest {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "-c" || la == "--dir" || strings.HasPrefix(la, "--dir=") ||
				la == "--cwd" || strings.HasPrefix(la, "--cwd=") ||
				la == "--config" || strings.HasPrefix(la, "--config=") ||
				la == "--userconfig" || strings.HasPrefix(la, "--userconfig=") {
				return false, false
			}
		}
		p0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		p1 := ""
		if len(rest) >= 2 {
			p1 = strings.ToLower(strings.Trim(rest[1], `"'`))
		}
		if p0 == "turbo" {
			return isAllowlistedTurboArgs(rest[1:]), true
		}
		if p0 == "nx" {
			return isSafeNxArgs(rest[1:]), true
		}
		if p0 == "vitest" {
			return hasCIEnv || hasVitestRunArg(rest[1:]), true
		}
		if p0 == "biome" {
			return isSafeBiomeArgs(rest[1:]), true
		}
		if p0 == "playwright" {
			return isSafePlaywrightArgs(rest[1:]), true
		}
		if p0 == "next" || p0 == "vite" {
			return isSafeNextOrViteArgs(rest[1:]), true
		}
		if p0 == "prisma" {
			return isSafePrismaArgs(rest[1:]), true
		}
		if p0 == "jest" || p0 == "tsc" || p0 == "eslint" || p0 == "oxlint" || p0 == "svelte-check" || p0 == "vue-tsc" {
			return true, true
		}
		if p0 == "exec" {
			if p1 == "vitest" {
				return hasCIEnv || hasVitestRunArg(rest[2:]), true
			}
			if p1 == "turbo" {
				return isAllowlistedTurboArgs(rest[2:]), true
			}
			if p1 == "nx" {
				return isSafeNxArgs(rest[2:]), true
			}
			if p1 == "biome" {
				return isSafeBiomeArgs(rest[2:]), true
			}
			if p1 == "playwright" {
				return isSafePlaywrightArgs(rest[2:]), true
			}
			if p1 == "next" || p1 == "vite" {
				return isSafeNextOrViteArgs(rest[2:]), true
			}
			if p1 == "prisma" {
				return isSafePrismaArgs(rest[2:]), true
			}
			return p1 == "jest" || p1 == "tsc" || p1 == "eslint" || p1 == "oxlint" || p1 == "svelte-check" || p1 == "vue-tsc", true
		}
		if p0 == "run" {
			rawP1 := ""
			if len(rest) >= 2 {
				rawP1 = strings.Trim(rest[1], `"'`)
			}
			return isAllowlistedScriptName(rawP1), true
		}
		return isAllowlistedScriptName(strings.Trim(rest[0], `"'`)), true
	case "yarn":
		rest := fields[1:]
		if len(rest) >= 2 && strings.EqualFold(strings.Trim(rest[0], `"'`), "workspace") {
			pkg := strings.Trim(rest[1], `"'`)
			if pkg == "" || strings.HasPrefix(pkg, "-") {
				return false, false
			}
			rest = rest[2:]
		}
		if len(rest) == 0 {
			return false, false
		}
		for _, a := range rest {
			la := strings.ToLower(strings.Trim(a, `"'`))
			if la == "-c" || la == "--cwd" || strings.HasPrefix(la, "--cwd=") ||
				la == "--dir" || strings.HasPrefix(la, "--dir=") ||
				la == "--config" || strings.HasPrefix(la, "--config=") ||
				la == "--userconfig" || strings.HasPrefix(la, "--userconfig=") {
				return false, false
			}
		}
		y0 := strings.ToLower(strings.Trim(rest[0], `"'`))
		y1 := ""
		if len(rest) >= 2 {
			y1 = strings.ToLower(strings.Trim(rest[1], `"'`))
		}
		if y0 == "vitest" {
			return hasCIEnv || hasVitestRunArg(rest[1:]), true
		}
		if y0 == "nx" {
			return isSafeNxArgs(rest[1:]), true
		}
		if y0 == "biome" {
			return isSafeBiomeArgs(rest[1:]), true
		}
		if y0 == "playwright" {
			return isSafePlaywrightArgs(rest[1:]), true
		}
		if y0 == "next" || y0 == "vite" {
			return isSafeNextOrViteArgs(rest[1:]), true
		}
		if y0 == "prisma" {
			return isSafePrismaArgs(rest[1:]), true
		}
		if y0 == "jest" || y0 == "tsc" || y0 == "eslint" || y0 == "oxlint" || y0 == "svelte-check" || y0 == "vue-tsc" {
			return true, true
		}
		if y0 == "exec" {
			if y1 == "vitest" {
				return hasCIEnv || hasVitestRunArg(rest[2:]), true
			}
			if y1 == "turbo" {
				return isAllowlistedTurboArgs(rest[2:]), true
			}
			if y1 == "nx" {
				return isSafeNxArgs(rest[2:]), true
			}
			if y1 == "biome" {
				return isSafeBiomeArgs(rest[2:]), true
			}
			if y1 == "playwright" {
				return isSafePlaywrightArgs(rest[2:]), true
			}
			if y1 == "next" || y1 == "vite" {
				return isSafeNextOrViteArgs(rest[2:]), true
			}
			if y1 == "prisma" {
				return isSafePrismaArgs(rest[2:]), true
			}
			return y1 == "jest" || y1 == "tsc" || y1 == "eslint" || y1 == "oxlint" || y1 == "svelte-check" || y1 == "vue-tsc", true
		}
		if y0 == "run" {
			rawY1 := ""
			if len(rest) >= 2 {
				rawY1 = strings.Trim(rest[1], `"'`)
			}
			return isAllowlistedScriptName(rawY1), true
		}
		return isAllowlistedScriptName(strings.Trim(rest[0], `"'`)), true
	case "cargo":
		return isSafeCargoArgs(fields[1:]), true
	case "mvn", "gradle":
		return isSafeMvnOrGradleArgs(fields[1:]), true
	case "bundle":
		return cmd1 == "exec" && cmd2 == "rspec", true
	}
	return false, false
}
