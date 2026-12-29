package hooks

import (
	"path/filepath"
	"strings"
)

// checkShellPolicyWrite inspects a shell command via the POSIX tokenizer (NEVER matching quoted commit messages or grep/rg args!)
// and returns true if any segment redirects output to or mutates a protected Loup policy, hook, or scanner-ignore file.
func checkShellPolicyWrite(cmdStr string, extraPolicy ...string) bool {
	return checkShellPolicyWriteDepth(cmdStr, extraPolicy, false, 0)
}

// checkShellHookConfigWrite returns true if a shell command mutates agent hook configs, `.git/hooks/*`,
// or invokes `loup hook uninstall` — enforced EVEN on a clean working tree to prevent Turn-1 hook sabotage!
func checkShellHookConfigWrite(cmdStr string) bool {
	return checkShellPolicyWriteDepth(cmdStr, nil, true, 0)
}

func checkShellPolicyWriteDepth(cmdStr string, extraPolicy []string, hookConfigOnly bool, depth int) bool {
	if depth > 3 {
		return false
	}
	matchToken := func(tok string) bool {
		if hookConfigOnly {
			return isAgentHookConfigShellToken(tok)
		}
		return isProtectedShellPolicyToken(tok, extraPolicy)
	}
	segs := tokenizePOSIXShell(cmdStr)
	for _, seg := range segs {
		ct := commandTokens(seg.tokens)
		if len(ct) == 0 {
			continue
		}
		cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(ct[0])), ".exe")
		args := ct[1:]

		if cmd0 == "sh" || cmd0 == "bash" || cmd0 == "zsh" || cmd0 == "dash" {
			for i := 0; i < len(args); i++ {
				a := args[i]
				if a == "--" {
					break
				}
				if (a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c'))) && i+1 < len(args) {
					if checkShellPolicyWriteDepth(args[i+1], extraPolicy, hookConfigOnly, depth+1) {
						return true
					}
					break
				}
			}
		} else if cmd0 == "pwsh" || cmd0 == "powershell" {
			if inner, ok := extractPowerShellInlineScript(args); ok {
				if inlineScriptMutatesProtectedPath(inner, extraPolicy, hookConfigOnly) ||
					checkShellPolicyWriteDepth(inner, extraPolicy, hookConfigOnly, depth+1) {
					return true
				}
			}
		} else if cmd0 == "cmd" {
			for i := 0; i < len(args); i++ {
				if strings.EqualFold(args[i], "/c") && i+1 < len(args) {
					if checkShellPolicyWriteDepth(strings.Join(args[i+1:], " "), extraPolicy, hookConfigOnly, depth+1) {
						return true
					}
					break
				}
			}
		} else if cmd0 == "eval" && len(args) > 0 {
			if checkShellPolicyWriteDepth(strings.Join(args, " "), extraPolicy, hookConfigOnly, depth+1) {
				return true
			}
		}

		// Block `loup hook uninstall` in agent shells (even on a clean working tree!)
		if cmd0 == "loup" && len(args) >= 2 && strings.EqualFold(args[0], "hook") && strings.EqualFold(args[1], "uninstall") {
			return true
		}

		// Inspect explicit output redirection targets ONLY (`> file`, `>> file`), NEVER input args on `cat x 2>/dev/null`!
		for _, target := range seg.redirTargets {
			if matchToken(target) {
				return true
			}
		}

		// Inline interpreter writers (`python3 -c`, `node -e`, `ruby -e`): require BOTH a protected path AND a write/delete op!
		if cmd0 == "python" || cmd0 == "python3" || cmd0 == "py" || cmd0 == "node" || cmd0 == "deno" || cmd0 == "bun" || cmd0 == "ruby" {
			if script := extractInlineInterpreterCode(cmd0, args); script != "" {
				if inlineScriptMutatesProtectedPath(script, extraPolicy, hookConfigOnly) {
					return true
				}
			}
		}

		// Explicitly mutating commands targeting protected files (read-only rg/grep/cat/git commit -m never match!)
		mutating := false
		switch cmd0 {
		case "rm", "mv", "cp", "tee", "truncate", "chmod", "ln", "install", "unlink",
			"set-content", "sc", "out-file", "add-content", "ac", "clear-content", "clc",
			"remove-item", "ri", "del", "erase", "move-item", "mi", "copy-item", "cpi", "rename-item", "rni":
			mutating = true
		case "sed", "perl":
			for _, a := range args {
				if a == "-i" || strings.HasPrefix(a, "-i") || a == "--in-place" || strings.HasPrefix(a, "--in-place=") {
					mutating = true
					break
				}
			}
		case "awk", "gawk":
			for _, a := range args {
				if a == "-i" || strings.HasPrefix(a, "-i") {
					mutating = true
					break
				}
			}
		case "dd":
			for _, a := range args {
				if strings.HasPrefix(strings.ToLower(a), "of=") && matchToken(a[3:]) {
					return true
				}
			}
		case "curl", "wget":
			for i := 0; i < len(args); i++ {
				a := args[i]
				if (a == "-o" || a == "--output" || a == "-O" || a == "--output-document") && i+1 < len(args) {
					if matchToken(args[i+1]) {
						return true
					}
					i++
				}
			}
		case "git":
			sub, subArgs := parseGitSubcommand(args)
			switch sub {
			case "checkout", "restore", "rm", "mv", "apply":
				args = subArgs
				mutating = true
			case "config":
				for _, a := range subArgs {
					if strings.Contains(strings.ToLower(a), "core.hookspath") {
						return true
					}
				}
			}
		}
		if mutating {
			for _, a := range args {
				if strings.HasPrefix(a, "-") {
					continue
				}
				if matchToken(a) {
					return true
				}
			}
		}
	}
	return false
}

func extractInlineInterpreterCode(cmd0 string, args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if (cmd0 == "python" || cmd0 == "python3" || cmd0 == "py") && a == "-c" && i+1 < len(args) {
			return args[i+1]
		}
		if (cmd0 == "node" || cmd0 == "deno" || cmd0 == "bun" || cmd0 == "ruby") && (a == "-e" || a == "--eval") && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func inlineScriptMutatesProtectedPath(script string, extraPolicy []string, hookConfigOnly bool) bool {
	low := strings.ToLower(strings.ReplaceAll(script, `\`, "/"))
	hasWriteOp := false
	for _, needle := range []string{
		"writefile", "appendfile", "writealltext", "writeallbytes", "writealllines", "write_text", "write_bytes", "writelines", ".write(",
		"unlink", "rmsync", "remove(", "os.replace", "os.rename", "shutil.", "truncate",
		"set-content", "out-file", "remove-item", "move-item", "clear-content",
		"'w'", `"w"`, "'w+'", `"w+"`, "'wb'", `"wb"`, "'a'", `"a"`,
	} {
		if strings.Contains(low, needle) {
			hasWriteOp = true
			break
		}
	}
	if !hasWriteOp {
		return false
	}
	checkList := []string{
		".claude/settings.json", ".claude/settings.local.json",
		".codex/hooks.json", ".cursor/hooks.json", ".agents/hooks.json",
		".gemini/settings.json", ".windsurf/hooks.json", ".grok/hooks/loup.json",
		".opencode/plugins/loup-hook.js", ".git/hooks/",
	}
	if !hookConfigOnly {
		checkList = append(checkList,
			"loup.toml", "sgconfig.yml", "sgconfig.yaml",
			".loup/rules/", ".loup/sg-rules/", ".loup/languages/",
			".loup/baseline.json", ".loup/filters.toml",
			".github/workflows/loup-check.yml", ".gitlab-ci.loup.yml",
			".gitleaksignore", ".trivyignore",
		)
		for _, ep := range extraPolicy {
			if n := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(ep, `\`, "/"))); n != "" {
				checkList = append(checkList, n)
			}
		}
	}
	for _, needle := range checkList {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func isAgentHookConfigShellToken(raw string) bool {
	p := strings.TrimRight(strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"), "./")), "/")
	if p == "" {
		return false
	}
	switch {
	case p == ".claude" || strings.HasSuffix(p, "/.claude"),
		p == ".claude/settings.json" || strings.HasSuffix(p, "/.claude/settings.json"),
		p == ".claude/settings.local.json" || strings.HasSuffix(p, "/.claude/settings.local.json"),
		p == ".codex/hooks.json" || strings.HasSuffix(p, "/.codex/hooks.json"),
		p == ".cursor/hooks.json" || strings.HasSuffix(p, "/.cursor/hooks.json"),
		p == ".agents/hooks.json" || strings.HasSuffix(p, "/.agents/hooks.json"),
		p == ".gemini/settings.json" || strings.HasSuffix(p, "/.gemini/settings.json"),
		p == ".windsurf/hooks.json" || strings.HasSuffix(p, "/.windsurf/hooks.json"),
		p == ".grok/hooks/loup.json" || strings.HasSuffix(p, "/.grok/hooks/loup.json"),
		p == ".opencode/plugins/loup-hook.js" || strings.HasSuffix(p, "/.opencode/plugins/loup-hook.js"),
		p == ".git/hooks" || strings.HasSuffix(p, "/.git/hooks") || strings.Contains(p, ".git/hooks/"):
		return true
	}
	return false
}

// isPureReadOnlyShellCommand returns true strictly when EVERY segment of a shell command is a
// pure read-only inspection command with zero output redirections, zero expansions, and zero mutating flags.
func isPureReadOnlyShellCommand(cmdStr string) bool {
	segs := tokenizePOSIXShell(cmdStr)
	if len(segs) == 0 {
		return true
	}
	for _, seg := range segs {
		if len(seg.redirTargets) > 0 || seg.hasRedir || seg.hasExpansion || seg.hasSubprocess {
			return false
		}
		ct := commandTokens(seg.tokens)
		if len(ct) == 0 {
			continue
		}
		cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(ct[0])), ".exe")
		args := ct[1:]
		switch cmd0 {
		case "ls", "dir", "pwd", "cat", "head", "tail", "wc", "rg", "grep", "egrep", "fgrep",
			"stat", "file", "which", "where", "type", "echo", "printf", "true", "false",
			"get-childitem", "gci", "get-content", "gc", "select-string", "sls", "test-path",
			"get-item", "gi", "get-location", "gl", "measure-object", "select-object", "where-object", "sort-object", "format-table":
			continue
		case "find":
			for _, a := range args {
				if a == "-delete" || a == "-exec" || a == "-execdir" || a == "-ok" {
					return false
				}
			}
			continue
		case "git":
			for _, a := range args {
				if a == "-c" || strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "--config") {
					return false
				}
				if !strings.HasPrefix(a, "-") {
					break
				}
			}
			sub, subArgs := parseGitSubcommand(args)
			for _, a := range subArgs {
				la := strings.ToLower(a)
				if la == "--output" || strings.HasPrefix(la, "--output=") || la == "-o" {
					return false
				}
			}
			switch sub {
			case "status", "diff", "log", "show", "blame", "rev-parse", "ls-files", "ls-tree", "grep", "shortlog", "describe":
				continue
			case "branch", "tag":
				// Only pure listing (`git branch`, `git branch -a`, `git tag -l`) is read-only.
				for _, a := range subArgs {
					if !strings.HasPrefix(a, "-") || a == "-d" || a == "-D" || a == "-m" || a == "-M" || a == "-f" || a == "--delete" {
						return false
					}
				}
				continue
			}
			return false
		case "loup":
			for _, a := range args {
				la := strings.ToLower(a)
				if la == "--out" || strings.HasPrefix(la, "--out=") ||
					la == "--export" || strings.HasPrefix(la, "--export=") ||
					la == "--apply" || la == "--record" || la == "--fix" || la == "--open" {
					return false
				}
			}
			if len(args) > 0 {
				switch strings.ToLower(args[0]) {
				case "ctx", "search", "doctor", "stats", "review", "version", "help", "view":
					continue
				}
			}
			return false
		case "go":
			if len(args) == 0 || strings.ToLower(args[0]) != "vet" {
				return false
			}
			for i := 1; i < len(args); i++ {
				la := strings.ToLower(args[i])
				norm := "-" + strings.TrimLeft(la, "-")
				if strings.HasPrefix(norm, "-vettool") || strings.HasPrefix(norm, "-toolexec") ||
					norm == "-mod=mod" || (norm == "-mod" && i+1 < len(args) && strings.EqualFold(args[i+1], "mod")) {
					return false
				}
			}
			continue
		case "tsc":
			hasNoEmit := false
			for i := 0; i < len(args); i++ {
				la := strings.ToLower(args[i])
				if la == "--noemit=false" || (la == "--noemit" && i+1 < len(args) && strings.EqualFold(args[i+1], "false")) {
					return false
				}
				if la == "--noemit" || la == "--noemit=true" {
					hasNoEmit = true
				}
				if la == "--build" || la == "-b" || la == "--init" || la == "--incremental" || la == "-i" ||
					la == "--declaration" || la == "-d" || la == "--emitdeclarationonly" ||
					la == "--out" || strings.HasPrefix(la, "--out=") ||
					la == "--outdir" || strings.HasPrefix(la, "--outdir=") ||
					la == "--outfile" || strings.HasPrefix(la, "--outfile=") ||
					la == "--tsbuildinfofile" || strings.HasPrefix(la, "--tsbuildinfofile=") ||
					la == "--generatetrace" || strings.HasPrefix(la, "--generatetrace=") {
					return false
				}
			}
			if !hasNoEmit {
				return false
			}
			continue
		case "ruff":
			if len(args) == 0 || strings.ToLower(args[0]) != "check" {
				return false
			}
			for _, a := range args[1:] {
				la := strings.ToLower(a)
				if la == "--fix" || strings.HasPrefix(la, "--fix=") ||
					la == "--fix-only" || strings.HasPrefix(la, "--fix-only=") ||
					la == "--unsafe-fixes" || strings.HasPrefix(la, "--unsafe-fixes=") ||
					la == "--add-noqa" || strings.HasPrefix(la, "--add-noqa=") ||
					la == "--output-file" || strings.HasPrefix(la, "--output-file=") ||
					la == "--cache-dir" || strings.HasPrefix(la, "--cache-dir=") ||
					strings.HasPrefix(la, "-o") {
					return false
				}
			}
			continue
		case "pyright", "basedpyright":
			for _, a := range args {
				la := strings.ToLower(a)
				if la == "--createstub" || strings.HasPrefix(la, "--createstub=") ||
					la == "--writebaseline" || strings.HasPrefix(la, "--writebaseline=") ||
					la == "-w" || la == "--watch" {
					return false
				}
			}
			continue
		case "gh":
			if len(args) < 2 {
				return false
			}
			res, act := strings.ToLower(args[0]), strings.ToLower(args[1])
			switch res {
			case "pr", "issue", "run", "release", "repo":
				switch act {
				case "view", "list", "status", "diff", "checks":
					continue
				}
			}
			return false
		case "docker":
			if len(args) == 0 {
				return false
			}
			switch strings.ToLower(args[0]) {
			case "ps", "images", "inspect", "version", "info":
				continue
			case "logs":
				for _, a := range args[1:] {
					la := strings.ToLower(a)
					if la == "-f" || la == "--follow" {
						return false
					}
				}
				continue
			}
			return false
		case "kubectl":
			if len(args) == 0 {
				return false
			}
			sub := strings.ToLower(args[0])
			switch sub {
			case "get", "describe", "logs", "top", "version", "cluster-info":
				for _, a := range args[1:] {
					la := strings.ToLower(a)
					if (sub == "cluster-info" && la == "dump") ||
						la == "-f" || la == "--follow" || la == "-w" || la == "--watch" ||
						la == "--raw" || strings.HasPrefix(la, "--raw=") ||
						kubectlSensitiveResourceRe.MatchString(la) {
						return false
					}
				}
				continue
			}
			return false
		default:
			return false
		}
	}
	return true
}

func isProtectedShellPolicyToken(raw string, extraPolicy []string) bool {
	p := strings.TrimRight(strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"), "./")), "/")
	if p == "" {
		return false
	}
	if isAgentHookConfigShellToken(p) {
		return true
	}
	for _, ep := range extraPolicy {
		n := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(ep), `\`, "/"), "./"))
		if n != "" && (p == n || strings.HasSuffix(p, "/"+n)) {
			return true
		}
	}
	switch {
	case p == "loup.toml" || strings.HasSuffix(p, "/loup.toml"),
		p == "sgconfig.yml" || strings.HasSuffix(p, "/sgconfig.yml"),
		p == "sgconfig.yaml" || strings.HasSuffix(p, "/sgconfig.yaml"),
		p == ".loup/rules" || strings.HasSuffix(p, "/.loup/rules") || strings.Contains(p, ".loup/rules/"),
		p == ".loup/sg-rules" || strings.HasSuffix(p, "/.loup/sg-rules") || strings.Contains(p, ".loup/sg-rules/"),
		p == ".loup/languages" || strings.HasSuffix(p, "/.loup/languages") || strings.Contains(p, ".loup/languages/"),
		p == ".loup/baseline.json" || strings.HasSuffix(p, "/.loup/baseline.json"),
		p == ".loup/filters.toml" || strings.HasSuffix(p, "/.loup/filters.toml"),
		p == ".github/workflows/loup-check.yml" || strings.HasSuffix(p, "/.github/workflows/loup-check.yml"),
		p == ".gitlab-ci.loup.yml" || strings.HasSuffix(p, "/.gitlab-ci.loup.yml"),
		p == ".gitleaksignore" || strings.HasSuffix(p, "/.gitleaksignore"),
		p == ".trivyignore" || strings.HasSuffix(p, "/.trivyignore"):
		return true
	}
	return false
}
