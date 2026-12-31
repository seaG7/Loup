package hooks

import (
	"path"
	"path/filepath"
	"strings"
)

// checkDestructiveShellCommand inspects each shell segment strictly in command position
// (including bounded recursive inspection of `sh -c` / `bash -lc` / `eval` payloads)
// so quoted commit messages NEVER false-positive while real destructive commands are deterministically blocked!
func checkDestructiveShellCommand(cmdStr string) (bool, string) {
	return checkDestructiveDepth(cmdStr, 0)
}

func checkDestructiveDepth(cmdStr string, depth int) (bool, string) {
	if depth > 3 {
		return false, ""
	}
	heredocsByLine, heredocBodyLines := extractHeredocsByLine(cmdStr)
	segs := tokenizePOSIXShell(cmdStr)
	for idx, seg := range segs {
		if heredocBodyLines[seg.startLine] {
			continue // Data inside a heredoc body is inspected strictly via its owning interpreter segment!
		}
		// Check ONLY env-assignment positions (leading NAME=val, env/export/set, PowerShell $env:...)
		// for GIT_CONFIG_PARAMETERS / GIT_CONFIG_KEY_* hooksPath bypass — NEVER match commit messages!
		if segHasGitConfigHooksPathEnv(seg.tokens) {
			return true, "Refusing git `core.hooksPath` environment override — do not bypass verification hooks"
		}
		ct := commandTokens(seg.tokens)
		if len(ct) == 0 {
			continue
		}
		cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(ct[0])), ".exe")
		args := ct[1:]
		segHeredocs := heredocsByLine[seg.startLine]

		// 0. Recursively inspect nested shell `-c` / `eval` / `pwsh -c` / `cmd /c` / `cmd /k` & heredoc payloads!
		if cmd0 == "sh" || cmd0 == "bash" || cmd0 == "zsh" || cmd0 == "dash" {
			for i := 0; i < len(args); i++ {
				a := args[i]
				if a == "--" {
					break
				}
				if (a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c'))) && i+1 < len(args) {
					if blk, reason := checkDestructiveDepth(args[i+1], depth+1); blk {
						return true, reason
					}
					break
				}
			}
			for _, body := range segHeredocs {
				if blk, reason := checkDestructiveDepth(body, depth+1); blk {
					return true, reason
				}
			}
		} else if cmd0 == "pwsh" || cmd0 == "powershell" {
			if inner, ok := extractPowerShellInlineScript(args); ok {
				if blk, reason := checkDestructiveDepth(inner, depth+1); blk {
					return true, reason
				}
			}
			for _, body := range segHeredocs {
				if blk, reason := checkDestructiveDepth(body, depth+1); blk {
					return true, reason
				}
			}
		} else if cmd0 == "cmd" {
			if inner, ok := extractCmdExeInlineScript(args); ok {
				if blk, reason := checkDestructiveDepth(inner, depth+1); blk {
					return true, reason
				}
			}
		} else if cmd0 == "eval" && len(args) > 0 {
			if blk, reason := checkDestructiveDepth(strings.Join(args, " "), depth+1); blk {
				return true, reason
			}
		}

		// 1. Destructive `rm -rf` / PowerShell `rm -Recurse` targeting root/system/home/parent/glob
		if cmd0 == "rm" {
			hasR, hasF := false, false
			var operands []string
			flagsDone := false
			for _, a := range args {
				if !flagsDone && a == "--" {
					flagsDone = true
					continue
				}
				la := strings.ToLower(a)
				if !flagsDone && strings.HasPrefix(la, "--") {
					if la == "--recursive" {
						hasR = true
					} else if la == "--force" {
						hasF = true
					}
					continue
				}
				if !flagsDone && strings.HasPrefix(la, "-") && len(la) > 1 {
					if isPSFlagPrefix(la, "-recurse") || la == "-r" {
						hasR = true
						continue
					}
					if isPSFlagPrefix(la, "-force") {
						hasF = true
						continue
					}
					if idx := strings.IndexAny(a, ":="); idx > 1 && idx+1 < len(a) {
						operands = append(operands, a[idx+1:])
						continue
					}
					if strings.ContainsAny(a[1:], "rR") {
						hasR = true
					}
					if strings.ContainsAny(a[1:], "fF") {
						hasF = true
					}
					continue
				}
				operands = append(operands, a)
			}
			if hasR {
				_ = hasF
				for _, op := range operands {
					if isDangerousDeleteTarget(op) {
						return true, "Refusing destructive recursive delete (`rm`) targeting root/system/home/repo/parent path"
					}
				}
			}
		}

		// 1b. Windows PowerShell / cmd destructive `Remove-Item` / `ri` / `del` / `rd` / `rmdir`
		if cmd0 == "remove-item" || cmd0 == "ri" || cmd0 == "del" || cmd0 == "erase" || cmd0 == "rd" || cmd0 == "rmdir" {
			isCmdBuiltin := cmd0 == "del" || cmd0 == "erase" || cmd0 == "rd" || cmd0 == "rmdir"
			hasR := false
			var operands []string
			for _, a := range args {
				la := strings.ToLower(a)
				if isPSFlagPrefix(la, "-recurse") || la == "-r" || (isCmdBuiltin && la == "/s") {
					hasR = true
					continue
				}
				if isPSFlagPrefix(la, "-force") || (isCmdBuiltin && (la == "/f" || la == "/q" || la == "/p" || la == "/a" || strings.HasPrefix(la, "/a:"))) {
					continue
				}
				if strings.HasPrefix(la, "-") {
					if idx := strings.IndexAny(a, ":="); idx > 1 && idx+1 < len(a) {
						operands = append(operands, a[idx+1:])
					}
					continue
				}
				operands = append(operands, a)
			}
			if hasR {
				for _, op := range operands {
					if isDangerousDeleteTarget(op) {
						return true, "Refusing destructive recursive delete targeting root/system/home/repo/parent path"
					}
				}
			}
		}

		// 2. Destructive `git` subcommands (skipping git global flags & blocking hooksPath override!)
		if cmd0 == "git" {
			if gitArgsBypassHooksPath(args) {
				return true, "Refusing git `core.hooksPath` override — do not bypass verification hooks"
			}
			sub, subArgs := parseGitSubcommand(args)
			switch sub {
			case "push":
				for i := 0; i < len(subArgs); i++ {
					a := subArgs[i]
					if a == "--" {
						break
					}
					if a == "--force" || a == "-f" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'f')) || (strings.HasPrefix(a, "+") && len(a) > 1) {
						return true, "Refusing force-push (`git push --force` / `+ref`) — use `--force-with-lease` or ask the user explicitly"
					}
					if a == "--mirror" {
						return true, "Refusing `git push --mirror` — destructive remote mirror overwrite"
					}
					if a == "--delete" || a == "-d" || (strings.HasPrefix(a, ":") && len(a) > 1) {
						return true, "Refusing remote branch deletion (`git push --delete` / `:ref`) — ask the user explicitly"
					}
					if a == "--no-verify" {
						return true, "Refusing `git push --no-verify` — do not bypass pre-push verification hooks"
					}
				}
			case "reset":
				for _, a := range subArgs {
					if a == "--" {
						break
					}
					if a == "--hard" {
						return true, "Refusing `git reset --hard` — destructive working-tree wipe"
					}
				}
			case "clean":
				hasF, hasDX := false, false
				for _, a := range subArgs {
					if a == "--" {
						break
					}
					if a == "--force" {
						hasF = true
					} else if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
						if strings.ContainsRune(a[1:], 'f') {
							hasF = true
						}
						if strings.ContainsAny(a[1:], "dxX") {
							hasDX = true
						}
					}
				}
				if hasF && hasDX {
					return true, "Refusing `git clean -fd/-fx` — destructive untracked file wipe"
				}
			case "checkout":
				afterDashDash := false
				for i := 0; i < len(subArgs); i++ {
					a := subArgs[i]
					if a == "--" {
						afterDashDash = true
						continue
					}
					if !afterDashDash && (a == "-b" || a == "-B" || a == "--orphan" || a == "--conflict" || a == "--pathspec-from-file") {
						i++
						continue
					}
					if !afterDashDash && strings.HasPrefix(a, "-") {
						continue
					}
					if a == "." || a == "./" {
						return true, "Refusing `git checkout .` — destructive working-tree wipe"
					}
				}
			case "restore":
				hasStaged := false
				hasWorktree := false
				afterDashDash := false
				targetsDot := false
				for i := 0; i < len(subArgs); i++ {
					a := subArgs[i]
					if a == "--" {
						afterDashDash = true
						continue
					}
					if !afterDashDash {
						if a == "--staged" || a == "-S" {
							hasStaged = true
							continue
						}
						if a == "--worktree" || a == "-W" {
							hasWorktree = true
							continue
						}
						if a == "-s" {
							i++
							continue
						}
						if strings.HasPrefix(a, "-s") {
							continue // attached `-s<rev>` (e.g. `-sSOMEBRANCH`) is `--source`, NEVER `-S` (`--staged`)!
						}
						if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
							if strings.ContainsRune(a[1:], 'S') {
								hasStaged = true
							}
							if strings.ContainsRune(a[1:], 'W') {
								hasWorktree = true
							}
							continue
						}
						if a == "--source" || a == "--conflict" || a == "--pathspec-from-file" {
							i++
							continue
						}
						if strings.HasPrefix(a, "-") {
							continue
						}
					}
					if a == "." || a == "./" {
						targetsDot = true
					}
				}
				if targetsDot && (!hasStaged || hasWorktree) {
					return true, "Refusing `git restore .` — destructive working-tree wipe"
				}
			case "config":
				for _, a := range subArgs {
					if strings.Contains(strings.ToLower(a), "core.hookspath") {
						return true, "Refusing `git config core.hooksPath` — do not disable verification hooks"
					}
				}
			case "commit":
				for i := 0; i < len(subArgs); i++ {
					a := subArgs[i]
					if a == "--" {
						break
					}
					if a == "-m" || a == "-F" || a == "-c" || a == "-C" || a == "--message" || a == "--file" || a == "--author" || a == "--date" {
						i++
						continue
					}
					if a == "--no-verify" || a == "-n" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'n')) {
						return true, "Refusing `git commit --no-verify` — do not bypass verification hooks"
					}
				}
			}
		}

		// 3. Piped or process-substituted shell execution (`<any> | sh|bash|zsh|dash|pwsh|powershell|iex|invoke-expression`, `sh <(curl ...)`)
		if seg.opAfter == "|" && idx+1 < len(segs) {
			nextCT := commandTokens(segs[idx+1].tokens)
			if len(nextCT) > 0 {
				nextCmd := strings.TrimSuffix(strings.ToLower(filepath.Base(nextCT[0])), ".exe")
				if nextCmd == "sh" || nextCmd == "bash" || nextCmd == "zsh" || nextCmd == "dash" || nextCmd == "pwsh" || nextCmd == "powershell" || nextCmd == "iex" || nextCmd == "invoke-expression" {
					return true, "Refusing piped shell execution (`| " + nextCmd + "`)"
				}
			}
		}
		if (cmd0 == "sh" || cmd0 == "bash" || cmd0 == "zsh") && seg.hasSubprocess {
			low := strings.ToLower(cmdStr)
			if strings.Contains(low, "<(curl") || strings.Contains(low, "<( curl") || strings.Contains(low, "<(wget") || strings.Contains(low, "<( wget") {
				return true, "Refusing process-substituted remote script execution (`sh <(curl ...)`)"
			}
		}

		// 3b. Destructive DB / volume / infra wipes, `.env` upload exfiltration, and `chmod -R 777`
		if blk, reason := checkDestructiveOpsAndExfil(cmd0, args); blk {
			return true, reason
		}

		// 4. Snapshot auto-update flags on test runners (strictly in command args, never commit messages!)
		for _, t := range seg.tokens {
			u := strings.ToUpper(strings.TrimSpace(t))
			if t == "UPDATE_SNAPS=1" || t == "INSTA_UPDATE=always" ||
				u == "$ENV:UPDATE_SNAPS" || u == "$ENV:INSTA_UPDATE" ||
				strings.HasPrefix(u, "$ENV:UPDATE_SNAPS=") || strings.HasPrefix(u, "$ENV:INSTA_UPDATE=") {
				return true, "Refusing snapshot auto-update env var — fix the failing logic or review snapshot changes explicitly"
			}
		}
		if cmd0 == "jest" || cmd0 == "vitest" || cmd0 == "npx" || cmd0 == "npm" || cmd0 == "pnpm" || cmd0 == "yarn" || cmd0 == "bun" || cmd0 == "pytest" || cmd0 == "cargo" || cmd0 == "go" {
			for _, a := range args {
				switch a {
				case "--updateSnapshot", "--update-snapshots", "--snapshot-update":
					return true, "Refusing snapshot auto-update flag — fix the failing logic or review snapshot changes explicitly"
				case "-update":
					if cmd0 == "go" && len(args) > 0 && args[0] == "test" {
						return true, "Refusing `go test -update` — review golden file changes explicitly"
					}
				case "-u":
					if cmd0 == "jest" || cmd0 == "vitest" || (cmd0 == "npx" && len(args) > 0 && (args[0] == "jest" || args[0] == "vitest")) {
						return true, "Refusing snapshot auto-update flag (`-u`) — review snapshot changes explicitly"
					}
				}
			}
		}
	}
	return false, ""
}

// segHasGitConfigHooksPathEnv inspects ONLY env-assignment positions (leading `NAME=val`,
// `env`/`export`/`set` assignments, and PowerShell `$env:GIT_CONFIG_* = ...` in both 1-token and 3-token forms)
// so commit messages like `git commit -m "fix GIT_CONFIG_PARAMETERS=core.hooksPath"` NEVER false-positive!
func segHasGitConfigHooksPathEnv(tokens []string) bool {
	isGitCfgEnvName := func(name string) bool {
		low := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "$env:"))
		return low == "git_config_parameters" || strings.HasPrefix(low, "git_config_key_")
	}
	checkKV := func(tok string) bool {
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 {
			return false
		}
		return isGitCfgEnvName(tok[:eq]) && strings.Contains(strings.ToLower(tok[eq+1:]), "core.hookspath")
	}

	// 1. PowerShell `$env:GIT_CONFIG_PARAMETERS = "..."` or `$env:GIT_CONFIG_KEY_0=core.hooksPath` at start of segment
	if len(tokens) > 0 && strings.HasPrefix(strings.ToLower(tokens[0]), "$env:") {
		if checkKV(tokens[0]) {
			return true
		}
		if len(tokens) >= 3 && tokens[1] == "=" && isGitCfgEnvName(tokens[0]) && strings.Contains(strings.ToLower(tokens[2]), "core.hookspath") {
			return true
		}
	}

	// 2. Leading POSIX env assignments (`GIT_CONFIG_PARAMETERS=... cmd`) and `env` / `export` / `set` wrappers
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if eq := strings.IndexByte(t, '='); eq > 0 && isShellIdent(t[:eq]) {
			if checkKV(t) {
				return true
			}
			continue
		}
		base := strings.TrimSuffix(strings.ToLower(filepath.Base(t)), ".exe")
		if base == "env" || base == "export" || base == "set" {
			for j := i + 1; j < len(tokens); j++ {
				tj := tokens[j]
				if strings.HasPrefix(tj, "-") {
					if tj == "-u" || tj == "-C" || tj == "-S" || tj == "--unset" || tj == "--chdir" {
						j++
					}
					continue
				}
				if eq := strings.IndexByte(tj, '='); eq > 0 && isShellIdent(tj[:eq]) {
					if checkKV(tj) {
						return true
					}
					continue
				}
				break
			}
			return false
		}
		break
	}
	return false
}

func isPSFlagPrefix(la, fullFlag string) bool {
	if len(la) < 3 || !strings.HasPrefix(la, "-") || strings.HasPrefix(la, "--") {
		return false
	}
	return strings.HasPrefix(fullFlag, la)
}

func checkDestructiveOpsAndExfil(cmd0 string, args []string) (bool, string) {
	switch cmd0 {
	case "psql", "mysql", "mariadb", "sqlite3":
		for _, a := range args {
			u := strings.ToUpper(a)
			if strings.Contains(u, "DROP DATABASE") || strings.Contains(u, "DROP SCHEMA") || strings.Contains(u, "TRUNCATE TABLE") {
				return true, "Refusing destructive SQL command (`DROP DATABASE/SCHEMA` or `TRUNCATE TABLE`) via CLI"
			}
		}
	case "redis-cli":
		for _, a := range args {
			u := strings.ToUpper(strings.TrimSpace(a))
			if u == "FLUSHALL" || u == "FLUSHDB" {
				return true, "Refusing `redis-cli " + u + "` — destructive cache/store wipe"
			}
		}
	case "docker":
		if len(args) >= 2 && strings.EqualFold(args[0], "compose") && strings.EqualFold(args[1], "down") {
			for _, a := range args[2:] {
				if a == "-v" || a == "--volumes" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'v')) {
					return true, "Refusing `docker compose down -v` — destructive persistent volume wipe"
				}
			}
		}
		if len(args) >= 2 && strings.EqualFold(args[0], "system") && strings.EqualFold(args[1], "prune") {
			hasA, hasF := false, false
			for _, a := range args[2:] {
				if a == "--all" || a == "-a" {
					hasA = true
				} else if a == "--force" || a == "-f" {
					hasF = true
				} else if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
					if strings.ContainsRune(a[1:], 'a') {
						hasA = true
					}
					if strings.ContainsRune(a[1:], 'f') {
						hasF = true
					}
				}
			}
			if hasA && hasF {
				return true, "Refusing `docker system prune -af` — destructive global image/cache wipe"
			}
		}
	case "docker-compose":
		if len(args) >= 1 && strings.EqualFold(args[0], "down") {
			for _, a := range args[1:] {
				if a == "-v" || a == "--volumes" {
					return true, "Refusing `docker-compose down -v` — destructive persistent volume wipe"
				}
			}
		}
	case "terraform", "tofu":
		if len(args) >= 1 && strings.EqualFold(args[0], "destroy") {
			return true, "Refusing `" + cmd0 + " destroy` — destructive infrastructure teardown"
		}
	case "kubectl":
		if len(args) >= 2 && strings.EqualFold(args[0], "delete") {
			res := strings.ToLower(args[1])
			if res == "ns" || res == "namespace" || res == "namespaces" {
				return true, "Refusing `kubectl delete namespace` — destructive cluster namespace wipe"
			}
		}
	case "chmod":
		hasR, has777 := false, false
		for _, a := range args {
			if a == "-R" || a == "--recursive" {
				hasR = true
			} else if a == "777" || a == "0777" || a == "a+rwx" {
				has777 = true
			}
		}
		if hasR && has777 {
			return true, "Refusing `chmod -R 777` — unsafe world-writable recursive permission wipe"
		}
	case "curl":
		for i := 0; i < len(args); i++ {
			a := args[i]
			val := ""
			switch {
			case a == "-d" || a == "--data" || a == "--data-binary" || a == "--data-raw" || a == "--data-urlencode" || a == "-F" || a == "--form":
				if i+1 < len(args) {
					val = args[i+1]
				}
			case a == "-T" || a == "--upload-file":
				if i+1 < len(args) {
					val = "@" + args[i+1]
				}
			case strings.HasPrefix(a, "--upload-file="):
				val = "@" + strings.TrimPrefix(a, "--upload-file=")
			case strings.HasPrefix(a, "-d@") || strings.HasPrefix(a, "-F") || strings.HasPrefix(a, "--data=") || strings.HasPrefix(a, "--data-binary="):
				val = a
			}
			if val != "" && referencesLiveDotEnvUpload(val) {
				return true, "Refusing `curl` upload referencing live `.env` secrets file"
			}
		}
	case "wget":
		for i := 0; i < len(args); i++ {
			a := args[i]
			val := ""
			if a == "--post-file" && i+1 < len(args) {
				val = args[i+1]
			} else if rest, ok := strings.CutPrefix(a, "--post-file="); ok {
				val = rest
			}
			if val != "" && referencesLiveDotEnvUpload("@"+val) {
				return true, "Refusing `wget --post-file` referencing live `.env` secrets file"
			}
		}
	}
	return false, ""
}

func referencesLiveDotEnvUpload(val string) bool {
	low := strings.ToLower(strings.ReplaceAll(val, `\`, "/"))
	idx := strings.IndexByte(low, '@')
	if idx < 0 {
		return false
	}
	target := strings.Trim(low[idx+1:], `"'`)
	if semi := strings.IndexByte(target, ';'); semi >= 0 {
		target = target[:semi]
	}
	base := path.Base(target)
	if base != ".env" && !strings.HasPrefix(base, ".env.") {
		return false
	}
	for _, safe := range []string{".example", ".sample", ".template", ".dist", ".schema", ".test"} {
		if strings.HasSuffix(base, safe) {
			return false
		}
	}
	return true
}

// isDangerousDeleteTarget unifies POSIX and Windows recursive delete checks:
// blocks root, system roots, home roots, repo root (`.`, `./`, `.git`), parent escapes (`..`), and globs (`*`),
// while cleanly ALLOWING safe subpaths like `/tmp/build-123` and `/Users/alice/proj/dist`!
func isDangerousDeleteTarget(op string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(op), `\`, "/"))
	if norm == "" {
		return false
	}
	if norm == "*" || norm == "." || norm == "./" || norm == ".git" || norm == "./.git" || strings.HasSuffix(norm, "/.git") {
		return true
	}
	for _, sysEnvPrefix := range []string{
		"$env:homedrive", "$env:systemroot", "$env:windir", "$env:programfiles",
		"%windir%", "%systemroot%", "%programfiles%",
	} {
		if norm == sysEnvPrefix || strings.HasPrefix(norm, sysEnvPrefix+"/") {
			return true
		}
	}
	for _, homeEnvPrefix := range []string{
		"$env:userprofile", "$env:home", "$home", "${home}", "%userprofile%",
	} {
		if norm == homeEnvPrefix || norm == homeEnvPrefix+"/" {
			return true
		}
		if rest, ok := strings.CutPrefix(norm, homeEnvPrefix+"/"); ok {
			if isDangerousHomeSubpath(rest) {
				return true
			}
			return false
		}
	}
	// Windows drive path (`c:`, `c:/`, `c:/windows`, `c:/users`, `c:/users/<name>`)
	if len(norm) >= 2 && norm[0] >= 'a' && norm[0] <= 'z' && norm[1] == ':' {
		rest := strings.TrimPrefix(norm[2:], "/")
		if rest == "" || rest == "*" {
			return true
		}
		cleanedRest := strings.TrimPrefix(path.Clean("/"+rest), "/")
		if cleanedRest == "" || cleanedRest == "." || cleanedRest == "*" {
			return true
		}
		parts := strings.Split(cleanedRest, "/")
		switch parts[0] {
		case "windows", "program files", "program files (x86)", "programdata", "system32":
			return true
		case "users":
			if len(parts) <= 2 {
				return true
			}
		}
		return false
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == ".git" || cleaned == "~" ||
		cleaned == ".." || strings.HasPrefix(cleaned, "../") || cleaned == "*" {
		return true
	}
	if rest, ok := strings.CutPrefix(cleaned, "~/"); ok {
		return isDangerousHomeSubpath(rest)
	}
	// POSIX absolute paths: block `/`, top-level system roots, and home roots; ALLOW safe subpaths like `/tmp/<dir>` or `/Users/<u>/<proj>/dist`!
	if strings.HasPrefix(cleaned, "/") {
		if cleaned == "/" {
			return true
		}
		parts := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
		switch parts[0] {
		case "etc", "usr", "var", "bin", "sbin", "lib", "lib64", "opt", "boot", "dev", "proc", "sys", "root", "system", "library", "applications":
			return true
		case "home", "users":
			// Block `/home`, `/home/<user>`, `/Users`, `/Users/<user>`, while allowing `/Users/<user>/<proj>/dist`
			if len(parts) <= 2 {
				return true
			}
		case "tmp":
			// Block wiping `/tmp` itself, allow `/tmp/<subdir>`
			if len(parts) <= 1 {
				return true
			}
		default:
			if len(parts) <= 1 {
				return true // Unknown top-level root like `/srv`, `/mnt`, `/data`
			}
		}
	}
	return false
}

// isDangerousHomeSubpath blocks home root, direct depth-1 children (`~/Desktop`, `~/.ssh`, `~/*`),
// and parent escapes while allowing deep project/cache subpaths like `~/projects/app/dist` or `~/.cache/my-app`.
func isDangerousHomeSubpath(rest string) bool {
	c := strings.TrimPrefix(path.Clean("/"+rest), "/")
	if c == "" || c == "." || strings.Contains(c, "*") || strings.HasPrefix(rest, "..") || strings.Contains(rest, "/..") {
		return true
	}
	parts := strings.Split(c, "/")
	return len(parts) <= 1
}
