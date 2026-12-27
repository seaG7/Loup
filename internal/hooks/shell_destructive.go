package hooks

import (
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
	segs := tokenizePOSIXShell(cmdStr)
	for idx, seg := range segs {
		ct := commandTokens(seg.tokens)
		if len(ct) == 0 {
			continue
		}
		cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(ct[0])), ".exe")
		args := ct[1:]

		// 0. Recursively inspect nested shell `-c` / `eval` / `pwsh -c` / `cmd /c` script strings!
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
		} else if cmd0 == "pwsh" || cmd0 == "powershell" {
			if inner, ok := extractPowerShellInlineScript(args); ok {
				if blk, reason := checkDestructiveDepth(inner, depth+1); blk {
					return true, reason
				}
			}
		} else if cmd0 == "cmd" {
			for i := 0; i < len(args); i++ {
				if strings.EqualFold(args[i], "/c") && i+1 < len(args) {
					if blk, reason := checkDestructiveDepth(strings.Join(args[i+1:], " "), depth+1); blk {
						return true, reason
					}
					break
				}
			}
		} else if cmd0 == "eval" && len(args) > 0 {
			if blk, reason := checkDestructiveDepth(strings.Join(args, " "), depth+1); blk {
				return true, reason
			}
		}

		// 1. Destructive `rm -rf` targeting root/home/parent/glob (2-pass flag+operand scan catches `rm / -rf`!)
		if cmd0 == "rm" {
			hasR, hasF := false, false
			var operands []string
			flagsDone := false
			for _, a := range args {
				if !flagsDone && a == "--" {
					flagsDone = true
					continue
				}
				if !flagsDone && strings.HasPrefix(a, "--") {
					if a == "--recursive" {
						hasR = true
					} else if a == "--force" {
						hasF = true
					}
					continue
				}
				if !flagsDone && strings.HasPrefix(a, "-") && len(a) > 1 {
					if strings.ContainsAny(a[1:], "rR") {
						hasR = true
					}
					if strings.ContainsRune(a[1:], 'f') {
						hasF = true
					}
					continue
				}
				operands = append(operands, a)
			}
			if hasR && hasF {
				for _, op := range operands {
					if op == "/" || strings.HasPrefix(op, "/") || op == "~" || strings.HasPrefix(op, "~/") ||
						strings.HasPrefix(op, "$HOME") || strings.HasPrefix(op, "${HOME}") ||
						op == ".." || strings.HasPrefix(op, "../") || op == "*" {
						return true, "Refusing destructive recursive delete (`rm -rf`) targeting root/home/parent path"
					}
				}
			}
		}

		// 1b. Windows PowerShell destructive `Remove-Item` / `ri` / `del` / `rmdir` with `-Recurse` + `-Force`
		if cmd0 == "remove-item" || cmd0 == "ri" || cmd0 == "del" || cmd0 == "erase" || cmd0 == "rd" || cmd0 == "rmdir" {
			hasR, hasF := false, false
			var operands []string
			for _, a := range args {
				la := strings.ToLower(a)
				if la == "-recurse" || la == "-r" || la == "/s" {
					hasR = true
					continue
				}
				if la == "-force" || la == "-fo" || la == "/f" || la == "/q" {
					hasF = true
					continue
				}
				if strings.HasPrefix(la, "-") || strings.HasPrefix(la, "/") {
					continue
				}
				operands = append(operands, a)
			}
			if hasR && hasF {
				for _, op := range operands {
					normOp := strings.ReplaceAll(op, `\`, "/")
					if normOp == "/" || strings.HasPrefix(normOp, "/") || normOp == "~" || strings.HasPrefix(normOp, "~/") ||
						normOp == ".." || strings.HasPrefix(normOp, "../") || normOp == "*" ||
						(len(normOp) >= 2 && normOp[1] == ':' && (len(normOp) == 2 || normOp[2:] == "/")) {
						return true, "Refusing destructive recursive delete targeting root/home/parent path"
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
					if a == "--delete" || a == "-d" || (strings.HasPrefix(a, ":") && len(a) > 1) {
						return true, "Refusing remote branch deletion (`git push --delete` / `:ref`) — ask the user explicitly"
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
				for _, a := range subArgs {
					if a == "--" {
						afterDashDash = true
						continue
					}
					if afterDashDash && (a == "." || a == "./") {
						return true, "Refusing `git checkout -- .` — destructive working-tree wipe"
					}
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

		// 3. Piped or process-substituted shell execution (`<any> | sh|bash|zsh|dash|pwsh|powershell`, `sh <(curl ...)`)
		if seg.opAfter == "|" && idx+1 < len(segs) {
			nextCT := commandTokens(segs[idx+1].tokens)
			if len(nextCT) > 0 {
				nextCmd := strings.TrimSuffix(strings.ToLower(filepath.Base(nextCT[0])), ".exe")
				if nextCmd == "sh" || nextCmd == "bash" || nextCmd == "zsh" || nextCmd == "dash" || nextCmd == "pwsh" || nextCmd == "powershell" {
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
