package hooks

import (
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/verify"
)

// checkShellPolicyWrite inspects a shell command via the POSIX tokenizer (NEVER matching quoted commit messages or grep/rg args!)
// and returns true if any segment redirects output to or mutates a protected Loup policy, hook, or scanner-ignore file.
func checkShellPolicyWrite(cmdStr string, extraPolicy ...string) bool {
	return checkShellPolicyWriteDepth(cmdStr, config.Config{}, extraPolicy, false, 0)
}

// checkShellPolicyWriteWithConfig uses the unified verify.IsPolicyFileWithConfig predicate
// (including custom baseline_path and verify.protected_configs).
func checkShellPolicyWriteWithConfig(cmdStr string, cfg config.Config) bool {
	return checkShellPolicyWriteDepth(cmdStr, cfg, nil, false, 0)
}

// checkShellHookConfigWrite returns true if a shell command mutates agent hook configs, `.git/hooks/*`,
// or invokes `loup hook uninstall` — enforced EVEN on a clean working tree to prevent Turn-1 hook sabotage!
func checkShellHookConfigWrite(cmdStr string) bool {
	return checkShellPolicyWriteDepth(cmdStr, config.Config{}, nil, true, 0)
}

func checkShellPolicyWriteDepth(cmdStr string, cfg config.Config, extraPolicy []string, hookConfigOnly bool, depth int) bool {
	if depth > 3 {
		return false
	}
	matchToken := func(tok string) bool {
		if hookConfigOnly {
			return isAgentHookConfigShellToken(tok)
		}
		return isProtectedShellPolicyTokenWithConfig(tok, cfg, extraPolicy)
	}
	heredocsByLine, heredocBodyLines := extractHeredocsByLine(cmdStr)
	segs := tokenizePOSIXShell(cmdStr)
	for idx, seg := range segs {
		if heredocBodyLines[seg.startLine] {
			continue // Data inside a heredoc body is inspected strictly via its owning interpreter segment!
		}
		ct := commandTokens(seg.tokens)
		if len(ct) == 0 {
			continue
		}
		cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(ct[0])), ".exe")
		args := ct[1:]
		segHeredocs := heredocsByLine[seg.startLine]

		if cmd0 == "sh" || cmd0 == "bash" || cmd0 == "zsh" || cmd0 == "dash" {
			for i := 0; i < len(args); i++ {
				a := args[i]
				if a == "--" {
					break
				}
				if (a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c'))) && i+1 < len(args) {
					if checkShellPolicyWriteDepth(args[i+1], cfg, extraPolicy, hookConfigOnly, depth+1) {
						return true
					}
					break
				}
			}
			for _, body := range segHeredocs {
				if checkShellPolicyWriteDepth(body, cfg, extraPolicy, hookConfigOnly, depth+1) {
					return true
				}
			}
		} else if cmd0 == "pwsh" || cmd0 == "powershell" {
			if inner, ok := extractPowerShellInlineScript(args); ok {
				if inlineScriptMutatesProtectedPath(inner, cfg, extraPolicy, hookConfigOnly) ||
					checkShellPolicyWriteDepth(inner, cfg, extraPolicy, hookConfigOnly, depth+1) {
					return true
				}
			}
			for _, body := range segHeredocs {
				if inlineScriptMutatesProtectedPath(body, cfg, extraPolicy, hookConfigOnly) ||
					checkShellPolicyWriteDepth(body, cfg, extraPolicy, hookConfigOnly, depth+1) {
					return true
				}
			}
		} else if cmd0 == "cmd" {
			if inner, ok := extractCmdExeInlineScript(args); ok {
				if checkShellPolicyWriteDepth(inner, cfg, extraPolicy, hookConfigOnly, depth+1) {
					return true
				}
			}
		} else if cmd0 == "eval" && len(args) > 0 {
			if checkShellPolicyWriteDepth(strings.Join(args, " "), cfg, extraPolicy, hookConfigOnly, depth+1) {
				return true
			}
		}

		// Direct top-level PowerShell .NET File APIs (`[IO.File]::WriteAllText(...)`, `[System.IO.File]::Delete(...)`)
		// outside `pwsh -c` — skip read-only/message tools (`git`, `rg`, `grep`, `echo`, `printf`) to preserve 0% FP!
		// Because tokenizePOSIXShell splits on `(` / `)`, include the parenthesized argument segment(s) when opAfter == "(".
		if cmd0 != "git" && cmd0 != "rg" && cmd0 != "grep" && cmd0 != "echo" && cmd0 != "printf" {
			joinedSeg := strings.Join(ct, " ")
			lowJoined := strings.ToLower(joinedSeg)
			if strings.Contains(lowJoined, "[io.file]::") || strings.Contains(lowJoined, "[system.io.file]::") {
				callText := joinedSeg
				if seg.opAfter == "(" {
					depthParen := 1
					for j := idx + 1; j < len(segs) && depthParen > 0; j++ {
						if len(segs[j].tokens) > 0 {
							callText += " " + strings.Join(segs[j].tokens, " ")
						}
						switch segs[j].opAfter {
						case "(", "$(":
							depthParen++
						case ")":
							depthParen--
						}
					}
				}
				if inlineScriptMutatesProtectedPath(callText, cfg, extraPolicy, hookConfigOnly) {
					return true
				}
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

		// Inline interpreter writers (`python* -c`, `node -e`, `ruby -e`) AND heredocs (`python3.12 << 'EOF'`):
		// require BOTH a protected path AND a write/delete op!
		if isPythonInterpreterCmd(cmd0) || cmd0 == "node" || cmd0 == "deno" || cmd0 == "bun" || cmd0 == "ruby" {
			if script := extractInlineInterpreterCode(cmd0, args); script != "" {
				if inlineScriptMutatesProtectedPath(script, cfg, extraPolicy, hookConfigOnly) {
					return true
				}
			}
			for _, body := range segHeredocs {
				if inlineScriptMutatesProtectedPath(body, cfg, extraPolicy, hookConfigOnly) {
					return true
				}
			}
		}

		// `find ... -delete` / `find ... -exec rm|mv|...` targeting protected paths
		if cmd0 == "find" && findArgsMutate(args) {
			for _, a := range args {
				if strings.HasPrefix(a, "-") || a == "{}" || a == "+" || a == ";" {
					continue
				}
				cand := strings.TrimPrefix(a, "*/")
				if matchToken(a) || matchToken(cand) {
					return true
				}
			}
		}

		// Piped `... | xargs [--] rm|mv|cp|unlink|truncate|chmod|tee|sed|perl|sh|bash`:
		// inspect ALL upstream pipeline segments (catches `echo .claude/settings.json | cat | xargs rm`)
		// AND `xargs`'s own trailing arguments (`echo x | xargs rm .claude/settings.json`)!
		if cmd0 == "xargs" {
			if mutating, xargsTail := xargsMutatesWithTail(args); mutating {
				for _, a := range xargsTail {
					if !strings.HasPrefix(a, "-") && matchToken(a) {
						return true
					}
				}
				for prev := idx - 1; prev >= 0 && segs[prev].opAfter == "|"; prev-- {
					prevCT := commandTokens(segs[prev].tokens)
					for _, a := range prevCT[min(1, len(prevCT)):] {
						if !strings.HasPrefix(a, "-") && matchToken(a) {
							return true
						}
					}
				}
			}
		}

		// Explicitly mutating commands targeting protected files (read-only rg/grep/cat/git commit -m never match!)
		mutating := false
		switch cmd0 {
		case "rm", "mv", "cp", "tee", "truncate", "chmod", "ln", "install", "unlink",
			"rd", "rmdir", "ren", "rename", "move", "copy", "xcopy", "robocopy",
			"set-content", "sc", "out-file", "add-content", "ac", "clear-content", "clc",
			"new-item", "ni",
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
					// Support PowerShell `-Path:loup.toml` / `-LiteralPath=loup.toml` inline param values.
					if idx := strings.IndexAny(a, ":="); idx > 1 && idx+1 < len(a) {
						if matchToken(a[idx+1:]) {
							return true
						}
					}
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

func findArgsMutate(args []string) bool {
	for i := 0; i < len(args); i++ {
		la := strings.ToLower(args[i])
		if la == "-delete" || la == "-fprint" || la == "-fprint0" || la == "-fprintf" || la == "-fls" {
			return true
		}
		if (la == "-exec" || la == "-execdir" || la == "-ok" || la == "-okdir") && i+1 < len(args) {
			execCmd := strings.TrimSuffix(strings.ToLower(filepath.Base(args[i+1])), ".exe")
			switch execCmd {
			case "rm", "mv", "cp", "truncate", "unlink", "chmod", "tee", "sed", "perl", "sh", "bash", "zsh", "dash", "pwsh", "powershell":
				return true
			}
		}
	}
	return false
}

func isXargsMutatingCmd(raw string) bool {
	cmd := strings.TrimSuffix(strings.ToLower(filepath.Base(raw)), ".exe")
	switch cmd {
	case "rm", "mv", "cp", "unlink", "truncate", "chmod", "tee", "sed", "perl", "sh", "bash", "zsh", "dash", "pwsh", "powershell",
		"rd", "rmdir", "del", "ren", "rename", "move", "copy":
		return true
	}
	return false
}

func xargsMutatesWithTail(args []string) (bool, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return isXargsMutatingCmd(args[i+1]), args[i+2:]
			}
			return false, nil
		}
		if strings.HasPrefix(a, "-") {
			// Skip value-bearing xargs flags.
			if a == "-I" || a == "-L" || a == "-n" || a == "-P" || a == "-s" || a == "-d" || a == "-E" || a == "-a" {
				i++
			}
			continue
		}
		return isXargsMutatingCmd(a), args[i+1:]
	}
	return false, nil
}

func extractInlineInterpreterCode(cmd0 string, args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if isPythonInterpreterCmd(cmd0) && a == "-c" && i+1 < len(args) {
			return args[i+1]
		}
		if (cmd0 == "node" || cmd0 == "deno" || cmd0 == "bun" || cmd0 == "ruby") && (a == "-e" || a == "--eval") && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func inlineScriptMutatesProtectedPath(script string, cfg config.Config, extraPolicy []string, hookConfigOnly bool) bool {
	low := strings.ToLower(strings.ReplaceAll(script, `\`, "/"))
	hasWriteOp := false
	for _, needle := range []string{
		"writefile", "appendfile", "writealltext", "writeallbytes", "writealllines", "write_text", "write_bytes", "writelines", ".write(",
		"unlink", "rmsync", "renamesync", "remove(", "os.replace", "os.rename", "shutil.", "truncate",
		"set-content", "out-file", "add-content", "remove-item", "move-item", "copy-item", "rename-item", "new-item", "clear-content",
		"[io.file]::write", "[system.io.file]::write", "[io.file]::delete", "[system.io.file]::delete",
		"[io.file]::move", "[system.io.file]::move", "[io.file]::replace", "[system.io.file]::replace",
		"[io.file]::append", "[system.io.file]::append", "[io.file]::create", "[system.io.file]::create",
		"[io.file]::copy", "[system.io.file]::copy", "[io.file]::openwrite", "[system.io.file]::openwrite",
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
		if bp := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(cfg.Verify.BaselinePath), `\`, "/"), "./")); bp != "" {
			checkList = append(checkList, bp)
		}
		for _, pc := range cfg.Verify.ProtectedConfigs {
			if n := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(pc), `\`, "/"), "./")); n != "" && !strings.ContainsAny(n, "*?[") {
				checkList = append(checkList, n)
			}
		}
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
		if len(ct) != len(seg.tokens) {
			// Reject leading KEY=val env overrides (`GIT_EXTERNAL_DIFF=...`, `LD_PRELOAD=...`)
			// and wrapper commands (`env`, `sudo`, `exec`, `nohup`) from pure read-only bypass!
			return false
		}
		cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(ct[0])), ".exe")
		args := ct[1:]
		switch cmd0 {
		case "ls", "dir", "pwd", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep",
			"stat", "file", "which", "where", "type", "echo", "printf", "true", "false",
			"get-childitem", "gci", "get-content", "gc", "select-string", "sls", "test-path",
			"get-item", "gi", "get-location", "gl", "measure-object", "select-object", "where-object", "sort-object", "format-table":
			continue
		case "rg":
			for _, a := range args {
				la := strings.ToLower(a)
				if la == "--pre" || strings.HasPrefix(la, "--pre=") || la == "--pre-glob" || strings.HasPrefix(la, "--pre-glob=") {
					return false
				}
			}
			continue
		case "find":
			for _, a := range args {
				la := strings.ToLower(a)
				if la == "-delete" || la == "-exec" || la == "-execdir" || la == "-ok" || la == "-okdir" ||
					la == "-fprint" || la == "-fprint0" || la == "-fprintf" || la == "-fls" {
					return false
				}
			}
			continue
		case "git":
			// Scan ALL pre-subcommand args (consuming value-taking global flags like `-C <dir>`)
			// so `git -C . -c diff.external=... diff` can NEVER slip past!
			for i := 0; i < len(args); i++ {
				a := args[i]
				la := strings.ToLower(a)
				if a == "-c" || strings.HasPrefix(a, "-c") || strings.HasPrefix(la, "--config") ||
					la == "--exec-path" || strings.HasPrefix(la, "--exec-path=") || la == "--ext-diff" {
					return false
				}
				if a == "-C" || la == "--git-dir" || la == "--work-tree" || la == "--namespace" || la == "--super-prefix" {
					i++ // skip value arg
					continue
				}
				if !strings.HasPrefix(a, "-") {
					break
				}
			}
			sub, subArgs := parseGitSubcommand(args)
			for _, a := range subArgs {
				la := strings.ToLower(a)
				if la == "--output" || strings.HasPrefix(la, "--output=") || la == "-o" || la == "--ext-diff" {
					return false
				}
			}
			switch sub {
			case "status", "diff", "log", "show", "blame", "rev-parse", "ls-files", "ls-tree", "grep", "shortlog", "describe":
				continue
			case "branch", "tag":
				// Explicit read-only listing allowlist only (blocks --unset-upstream, --edit-description, --set-upstream-to, etc.).
				for _, a := range subArgs {
					la := strings.ToLower(a)
					switch {
					case a == "-a" || la == "--all" || a == "-r" || la == "--remotes" ||
						a == "-v" || a == "-vv" || a == "-l" || la == "--list" ||
						la == "--show-current" || la == "--merged" || la == "--no-merged" ||
						la == "--contains" || la == "--no-contains" ||
						strings.HasPrefix(la, "--sort=") || strings.HasPrefix(la, "--format=") ||
						la == "--no-color" || la == "--color" || strings.HasPrefix(la, "--color=") ||
						a == "-i" || la == "--ignore-case" || la == "--no-abbrev" ||
						la == "--abbrev" || strings.HasPrefix(la, "--abbrev="):
					default:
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
					la == "--apply" || la == "--record" || la == "--fix" || la == "--fix-tests" || la == "--fix-external" ||
					la == "--open" || la == "--reset-window" || la == "--reset-stats" ||
					la == "--sarif-out" || strings.HasPrefix(la, "--sarif-out=") ||
					la == "--review-out" || strings.HasPrefix(la, "--review-out=") ||
					la == "--summary-out" || strings.HasPrefix(la, "--summary-out=") ||
					la == "--fix-packet-out" || strings.HasPrefix(la, "--fix-packet-out=") ||
					la == "--receipt-out" || strings.HasPrefix(la, "--receipt-out=") {
					return false
				}
			}
			if len(args) > 0 {
				sub := strings.ToLower(args[0])
				switch sub {
				case "ctx", "search", "doctor", "stats", "review", "version", "help", "view":
					continue
				case "check":
					// `loup check` (without --fix, baseline capture/tighten, or rule pack) is strictly read-only!
					if len(args) > 1 {
						sub2 := strings.ToLower(args[1])
						if sub2 == "baseline" || (sub2 == "rule" && len(args) > 2 && strings.ToLower(args[2]) == "pack") {
							return false
						}
					}
					continue
				case "map":
					// Read-only ASCII/Mermaid/query map commands without --out / --open
					continue
				case "kb":
					if len(args) > 1 && (strings.EqualFold(args[1], "list") || strings.EqualFold(args[1], "check")) {
						continue
					}
				case "wrap":
					if len(args) > 1 && (strings.EqualFold(args[1], "recall") || strings.EqualFold(args[1], "discover")) {
						continue
					}
				case "test":
					isDryOrList := false
					for _, a := range args[1:] {
						la := strings.ToLower(a)
						if la == "--dry-run" || la == "--list" || la == "changed" {
							isDryOrList = true
							break
						}
					}
					if isDryOrList {
						continue
					}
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

// IsPureReadOnlySafeShellForPreEarlyExit reports whether cmdStr is strictly a read-only shell command
// that cannot mutate files, tamper with hooks/policies, or trigger auto_wrap (so cmdHook can exit
// in <0.5ms with zero config/git I/O). Read-only linters eligible for auto_wrap (ruff, pyright,
// basedpyright) return false here so hooks.auto_wrap can still wrap them when enabled.
func IsPureReadOnlySafeShellForPreEarlyExit(cmdStr string) bool {
	trimmed := strings.TrimSpace(cmdStr)
	if trimmed == "" || strings.Contains(trimmed, "*** ") {
		return false
	}
	if !isPureReadOnlyShellCommand(trimmed) {
		return false
	}
	if blocked, _ := checkDestructiveShellCommand(trimmed); blocked {
		return false
	}
	if checkShellHookConfigWrite(trimmed) {
		return false
	}
	for _, seg := range tokenizePOSIXShell(trimmed) {
		ct := commandTokens(seg.tokens)
		if len(ct) == 0 {
			continue
		}
		cmd0 := strings.TrimSuffix(strings.ToLower(filepath.Base(ct[0])), ".exe")
		if cmd0 == "ruff" || cmd0 == "pyright" || cmd0 == "basedpyright" || cmd0 == "go" || cmd0 == "tsc" {
			return false
		}
	}
	return true
}

func isProtectedShellPolicyToken(raw string, extraPolicy []string) bool {
	return isProtectedShellPolicyTokenWithConfig(raw, config.Config{}, extraPolicy)
}

func isProtectedShellPolicyTokenWithConfig(raw string, cfg config.Config, extraPolicy []string) bool {
	orig := strings.TrimRight(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"), "./"), "/")
	p := strings.ToLower(orig)
	if p == "" {
		return false
	}
	// Preserve original case when checking verify.IsPolicyFileWithConfig so mixed-case
	// verify.protected_configs globs (e.g. `Config/*.yml`) match identically in Bash and Edit!
	if isAgentHookConfigShellToken(p) || verify.IsPolicyFileWithConfig(orig, cfg) {
		return true
	}
	// Also handle absolute paths (`rm /repo/config/custom-lint.yml`, `rm /repo/.loup/custom-baseline.json`)
	// against custom BaselinePath and non-glob ProtectedConfigs entries.
	if bp := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(cfg.Verify.BaselinePath), `\`, "/"), "./")); bp != "" {
		if p == bp || strings.HasSuffix(p, "/"+bp) {
			return true
		}
	}
	for _, pc := range cfg.Verify.ProtectedConfigs {
		n := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(pc), `\`, "/"), "./")
		if n == "" {
			continue
		}
		if !strings.ContainsAny(n, "*?[") {
			ln := strings.ToLower(n)
			if p == ln || strings.HasSuffix(p, "/"+ln) {
				return true
			}
		} else {
			// Match suffix segments of an absolute path against glob patterns (`**/Config/*.yml` or `Config/*.yml`).
			for pos := 0; pos < len(orig); pos++ {
				if orig[pos] == '/' && pos+1 < len(orig) && verify.IsPolicyFileWithConfig(orig[pos+1:], cfg) {
					return true
				}
			}
		}
	}
	for _, ep := range extraPolicy {
		n := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(ep), `\`, "/"), "./"))
		if n != "" && (p == n || strings.HasSuffix(p, "/"+n)) {
			return true
		}
	}
	switch {
	case strings.HasSuffix(p, "/loup.toml"),
		strings.HasSuffix(p, "/sgconfig.yml"),
		strings.HasSuffix(p, "/sgconfig.yaml"),
		p == ".loup/rules" || strings.HasSuffix(p, "/.loup/rules") || strings.Contains(p, ".loup/rules/"),
		p == ".loup/sg-rules" || strings.HasSuffix(p, "/.loup/sg-rules") || strings.Contains(p, ".loup/sg-rules/"),
		p == ".loup/languages" || strings.HasSuffix(p, "/.loup/languages") || strings.Contains(p, ".loup/languages/"),
		strings.HasSuffix(p, "/.loup/baseline.json"),
		strings.HasSuffix(p, "/.loup/filters.toml"),
		strings.HasSuffix(p, "/.github/workflows/loup-check.yml"),
		strings.HasSuffix(p, "/.gitlab-ci.loup.yml"),
		strings.HasSuffix(p, "/.gitleaksignore"),
		strings.HasSuffix(p, "/.trivyignore"):
		return true
	}
	return false
}
