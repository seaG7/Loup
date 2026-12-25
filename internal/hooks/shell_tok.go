package hooks

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/seaG7/Loup/internal/model"
)

// shellSegment is one simple command extracted from a POSIX shell command line.
type shellSegment struct {
	tokens        []string // Unquoted argument tokens in exact order
	redirTargets  []string // Explicit output redirection destination tokens (`> file`, `>> file`)
	opAfter       string   // Operator following this segment: "", ";", "&&", "||", "|", "&", "\n", "(", ")", "{", "}"
	hasRedir      bool
	hasExpansion  bool
	hasSubprocess bool
}

// tokenizePOSIXShell splits a POSIX shell command string into simple command segments,
// tracking single/double quotes, backslash escapes, operators (`;`, `&&`, `||`, `|`, `&`, `\n`, `(`, `)`, `{`, `}`),
// redirections (`>`, `<`), and expansions (`$(...)`, `` `...` ``, `$VAR`, `<(...)`).
func tokenizePOSIXShell(input string) []shellSegment {
	var segs []shellSegment
	var cur shellSegment
	var tok strings.Builder
	inTok := false
	inSingle := false
	inDouble := false
	escaped := false
	expectRedirTarget := false

	flushTok := func() {
		if inTok {
			s := tok.String()
			cur.tokens = append(cur.tokens, s)
			if expectRedirTarget {
				cur.redirTargets = append(cur.redirTargets, s)
				expectRedirTarget = false
			}
			tok.Reset()
			inTok = false
		}
	}
	flushSeg := func(op string) {
		flushTok()
		expectRedirTarget = false
		if len(cur.tokens) > 0 || cur.hasRedir || cur.hasExpansion || cur.hasSubprocess {
			cur.opAfter = op
			segs = append(segs, cur)
			cur = shellSegment{}
		}
	}

	n := len(input)
	for i := 0; i < n; i++ {
		c := input[i]
		if escaped {
			tok.WriteByte(c)
			inTok = true
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				tok.WriteByte(c)
				inTok = true
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < n {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '$' || c == '`' {
				cur.hasExpansion = true
			}
			tok.WriteByte(c)
			inTok = true
			continue
		}

		// Unquoted state
		switch c {
		case '\\':
			// Preserve Windows path separators (`.\.claude\settings.json`, `..\foo`, `C:\dir`) when `\`
			// precedes path characters instead of POSIX shell metacharacters/whitespace.
			if i+1 < n {
				nxt := input[i+1]
				if nxt == ' ' || nxt == '\t' || nxt == '\'' || nxt == '"' || nxt == '\\' ||
					nxt == '$' || nxt == '`' || nxt == ';' || nxt == '|' || nxt == '&' ||
					nxt == '<' || nxt == '>' || nxt == '(' || nxt == ')' || nxt == '{' || nxt == '}' {
					escaped = true
					continue
				}
			}
			tok.WriteByte('\\')
			inTok = true
			continue
		case '\'':
			inSingle = true
			inTok = true
			continue
		case '"':
			inDouble = true
			inTok = true
			continue
		case '#':
			if !inTok {
				for i < n && input[i] != '\n' {
					i++
				}
				if i < n && input[i] == '\n' {
					flushSeg("\n")
				}
				continue
			}
		case ' ', '\t', '\r':
			flushTok()
			continue
		case '\n':
			flushSeg("\n")
			continue
		case ';':
			flushSeg(";")
			continue
		case '(', ')', '{', '}':
			// Subshell / group delimiters split segments so `(git push --force)` is inspected in command position!
			flushSeg(string(c))
			continue
		case '|':
			if i+1 < n && input[i+1] == '|' {
				i++
				flushSeg("||")
			} else {
				flushSeg("|")
			}
			continue
		case '&':
			if i+1 < n && input[i+1] == '&' {
				i++
				flushSeg("&&")
			} else {
				flushSeg("&")
			}
			continue
		case '<', '>':
			if i+1 < n && input[i+1] == '(' {
				cur.hasSubprocess = true
				flushSeg(string(c) + "(")
				i++
				continue
			}
			cur.hasRedir = true
			flushTok()
			isOutputRedir := c == '>'
			if i+1 < n && (input[i+1] == c || input[i+1] == '&' || (c == '>' && input[i+1] == '|')) {
				if c == '>' && input[i+1] == '&' {
					// `2>&1` / `>&-` duplicates/closes an fd; `>& file` redirects stdout+stderr to a file!
					j := i + 2
					for j < n && (input[j] == ' ' || input[j] == '\t') {
						j++
					}
					if j < n && ((input[j] >= '0' && input[j] <= '9') || input[j] == '-') {
						isOutputRedir = false
					}
				}
				i++
			}
			if isOutputRedir {
				expectRedirTarget = true
			}
			continue
		case '`':
			cur.hasExpansion = true
			cur.hasSubprocess = true
			flushSeg("`")
			continue
		case '$':
			cur.hasExpansion = true
			if i+1 < n && input[i+1] == '(' {
				cur.hasSubprocess = true
				flushSeg("$(")
				i++
				continue
			}
		}
		tok.WriteByte(c)
		inTok = true
	}
	flushSeg("")
	return segs
}

// commandTokens strips leading env assignments (`FOO=bar`), `sudo`, `env`, `command`, `nohup`, `time`, `nice`
// (including option-value arguments like `sudo -u root` / `env -u FOO`) to isolate command position!
func commandTokens(tokens []string) []string {
	i := 0
	for i < len(tokens) {
		t := tokens[i]
		if eq := strings.IndexByte(t, '='); eq > 0 && isShellIdent(t[:eq]) {
			i++
			continue
		}
		base := strings.ToLower(filepath.Base(t))
		switch base {
		case "sudo":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				fl := tokens[i]
				i++
				if fl == "--" {
					break
				}
				if fl == "-u" || fl == "-g" || fl == "-C" || fl == "-h" || fl == "-p" || fl == "-r" || fl == "-t" || fl == "-U" {
					if i < len(tokens) {
						i++
					}
				}
			}
			continue
		case "env":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				fl := tokens[i]
				i++
				if fl == "--" {
					break
				}
				if fl == "-u" || fl == "-C" || fl == "-S" || fl == "--unset" || fl == "--chdir" {
					if i < len(tokens) {
						i++
					}
				}
			}
			continue
		case "nice":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				fl := tokens[i]
				i++
				if fl == "-n" && i < len(tokens) {
					i++
				}
			}
			continue
		case "command", "nohup", "time", "builtin":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				fl := tokens[i]
				i++
				if fl == "--" {
					break
				}
			}
			continue
		}
		break
	}
	if i >= len(tokens) {
		return nil
	}
	return tokens[i:]
}

func isShellIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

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

func parseGitSubcommand(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" || a == "--config-env" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return strings.ToLower(a), args[i+1:]
	}
	return "", nil
}

// parseSafeCDCompound validates `cd <dir> && <single-cmd>` with ZERO shell expansions, redirections,
// or pipes so AutoWrapCommand can safely wrap only the RHS: `cd <dir> && loup wrap -- <cmd>`!
func parseSafeCDCompound(cmdStr string) (cdPrefix, cdDir, rhsCmd, op string, ok bool) {
	segs := tokenizePOSIXShell(cmdStr)
	if len(segs) != 2 || (segs[0].opAfter != "&&" && segs[0].opAfter != ";") || segs[1].opAfter != "" {
		return "", "", "", "", false
	}
	if segs[0].hasExpansion || segs[0].hasRedir || segs[0].hasSubprocess ||
		segs[1].hasExpansion || segs[1].hasRedir || segs[1].hasSubprocess {
		return "", "", "", "", false
	}
	if len(segs[0].tokens) != 2 || !strings.EqualFold(segs[0].tokens[0], "cd") {
		return "", "", "", "", false
	}
	sep := segs[0].opAfter
	lhs, rhs, found := strings.Cut(cmdStr, sep)
	if !found {
		return "", "", "", "", false
	}
	lhs = strings.TrimSpace(lhs)
	rhs = strings.TrimSpace(rhs)
	if lhs == "" || rhs == "" || strings.ContainsAny(rhs, "|&;><`\n\r(){}") || strings.Contains(rhs, "$") {
		return "", "", "", "", false
	}
	if !isSafeCDTarget(segs[0].tokens[1]) {
		return "", "", "", "", false
	}
	return lhs, segs[0].tokens[1], rhs, sep, true
}

var (
	// Strictly allow quoted values OR pure numeric unquoted literals (`-?\d+`) — NEVER barewords!
	// In PowerShell, an unquoted bareword like `$env:FOO=whoami` executes `whoami` as a CommandAst!
	psEnvAssignRe = model.NewLazyRegexp(`^(?i:\$env:)([A-Za-z_][A-Za-z0-9_]{0,63})\s*=\s*(?:"([^"$\x60;|&><(){}\r\n]*)"|'([^'$\x60;|&><(){}\r\n]*)'|(-?\d+))$`)
)

// isSafePowerShellEnvVar enforces a strict allowlist of benign build/test env vars (preventing
// PATH/PATHEXT/NODE_OPTIONS/PYTHONPATH/RUSTC_WRAPPER/LD_PRELOAD/GIT_SSH_COMMAND/LOUP_IN_WRAP hijacks!).
func isSafePowerShellEnvVar(name, val string) bool {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "CGO_ENABLED", "GOOS", "GOARCH", "CI", "NO_COLOR", "FORCE_COLOR",
		"TERM", "TZ", "LANG", "LC_ALL", "NODE_ENV", "RUST_BACKTRACE", "RUST_LOG":
		return true
	case "GOFLAGS":
		low := strings.ToLower(val)
		return !strings.Contains(low, "-exec") && !strings.Contains(low, "-toolexec")
	default:
		return false
	}
}

// parseSafePowerShellPrefix recognizes 1..3 safe semicolon-separated PowerShell prefix statements
// (allowlisted `$env:NAME="val"`, at most one `Set-Location`/`sl`/`cd <dir>`) preceding a single allowlisted command.
// Strictly rejects pipes, `&`, redirections, subshells `$()`, backticks, bareword assignments, and non-allowlisted env vars.
func parseSafePowerShellPrefix(cmdStr string) (prefix, cdDir, rhsCmd, op string, ok bool) {
	if !strings.Contains(cmdStr, ";") || strings.ContainsAny(cmdStr, "|`\n\r(){}") {
		return "", "", "", "", false
	}
	parts := splitTopLevelSemicolons(cmdStr)
	if len(parts) < 2 || len(parts) > 4 {
		return "", "", "", "", false
	}
	var safePrefixes []string
	sawCD := false
	for _, rawSeg := range parts[:len(parts)-1] {
		seg := strings.TrimSpace(rawSeg)
		if seg == "" || strings.ContainsAny(seg, "&|><`\r\n(){}") {
			return "", "", "", "", false
		}
		if m := psEnvAssignRe.FindStringSubmatch(seg); len(m) > 1 {
			val := m[2]
			if val == "" {
				val = m[3]
			}
			if val == "" {
				val = m[4]
			}
			if !isSafePowerShellEnvVar(m[1], val) {
				return "", "", "", "", false
			}
			safePrefixes = append(safePrefixes, seg)
			continue
		}
		if dir, isCD := parseSafePowerShellCD(seg); isCD {
			if sawCD {
				return "", "", "", "", false // Never allow stacked `cd a; cd b` to desync wrapper verification!
			}
			sawCD = true
			cdDir = dir
			safePrefixes = append(safePrefixes, seg)
			continue
		}
		return "", "", "", "", false
	}
	rhs := strings.TrimSpace(parts[len(parts)-1])
	for _, redir := range []string{" 2>&1", " *>&1"} {
		if strings.HasSuffix(rhs, redir) {
			rhs = strings.TrimSpace(strings.TrimSuffix(rhs, redir))
		}
	}
	if rhs == "" || strings.ContainsAny(rhs, "|&;><`\n\r(){}$") {
		return "", "", "", "", false
	}
	return strings.Join(safePrefixes, "; "), cdDir, rhs, ";", true
}

func splitTopLevelSemicolons(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ';' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if quote != 0 {
		return nil // Unclosed quote -> reject fail-closed!
	}
	out = append(out, cur.String())
	return out
}

func parseSafePowerShellCD(seg string) (string, bool) {
	if strings.ContainsAny(seg, "$><|&`\r\n(){}") {
		return "", false
	}
	first, rest, found := strings.Cut(strings.TrimSpace(seg), " ")
	if !found {
		return "", false
	}
	cmd := strings.ToLower(strings.TrimSpace(first))
	if cmd != "cd" && cmd != "set-location" && cmd != "sl" {
		return "", false
	}
	arg := strings.TrimSpace(rest)
	if arg == "" {
		return "", false
	}
	// Allow optional `-Path` / `-LiteralPath` flag
	if low := strings.ToLower(arg); strings.HasPrefix(low, "-path ") || strings.HasPrefix(low, "-literalpath ") {
		_, after, _ := strings.Cut(arg, " ")
		arg = strings.TrimSpace(after)
	}
	if arg == "" {
		return "", false
	}
	if (strings.HasPrefix(arg, `"`) && strings.HasSuffix(arg, `"`)) || (strings.HasPrefix(arg, `'`) && strings.HasSuffix(arg, `'`)) {
		if len(arg) < 2 {
			return "", false
		}
		inner := arg[1 : len(arg)-1]
		if strings.ContainsAny(inner, `"'`) || !isSafeCDTarget(inner) {
			return "", false
		}
		return inner, true
	}
	if strings.ContainsAny(arg, " \t") || !isSafeCDTarget(arg) {
		return "", false
	}
	return arg, true
}

// isSafeCDTarget rejects empty paths and Windows drive-relative/rooted-relative paths (`\evil`, `/evil`, `D:sub`)
// that filepath.Join would mis-resolve relative to repo root!
func isSafeCDTarget(p string) bool {
	if p == "" {
		return false
	}
	if (strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "/")) && !filepath.IsAbs(p) {
		return false
	}
	if len(p) >= 2 && p[1] == ':' && (len(p) == 2 || (p[2] != '\\' && p[2] != '/')) {
		return false
	}
	return true
}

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

func gitArgsBypassHooksPath(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		la := strings.ToLower(a)
		if a == "-c" || la == "--config" || la == "--config-env" {
			if i+1 < len(args) && strings.Contains(strings.ToLower(args[i+1]), "core.hookspath") {
				return true
			}
			i++
			continue
		}
		if (strings.HasPrefix(la, "-c") || strings.HasPrefix(la, "--config=") || strings.HasPrefix(la, "--config-env=")) &&
			strings.Contains(la, "core.hookspath") {
			return true
		}
		if a == "-C" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" {
			i++
			continue
		}
		if !strings.HasPrefix(a, "-") {
			break // reached git subcommand
		}
	}
	return false
}

func extractPowerShellInlineScript(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		la := strings.ToLower(args[i])
		if (la == "-c" || la == "-cmd" || (strings.HasPrefix(la, "-co") && strings.HasPrefix("-command", la))) && i+1 < len(args) {
			return strings.Join(args[i+1:], " "), true
		}
		if (la == "-e" || la == "-ec" || (strings.HasPrefix(la, "-en") && strings.HasPrefix("-encodedcommand", la))) && i+1 < len(args) {
			if decoded, ok := decodeUTF16LEBase64(args[i+1]); ok {
				return decoded, true
			}
		}
	}
	return "", false
}

func decodeUTF16LEBase64(s string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) < 2 || len(raw)%2 != 0 {
		return "", false
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u16)), true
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
			"loup.toml", ".loup/rules/", ".loup/sg-rules/", ".loup/languages/",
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
