package hooks

import (
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// shellSegment is one simple command extracted from a POSIX shell command line.
type shellSegment struct {
	tokens        []string // Unquoted argument tokens in exact order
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

	flushTok := func() {
		if inTok {
			cur.tokens = append(cur.tokens, tok.String())
			tok.Reset()
			inTok = false
		}
	}
	flushSeg := func(op string) {
		flushTok()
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
			if i+1 < n && (input[i+1] == c || input[i+1] == '&') {
				i++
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

		// 0. Recursively inspect nested shell `-c` / `eval` script strings!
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

		// 2. Destructive `git` subcommands (skipping git global flags & parsing combined short flags!)
		if cmd0 == "git" {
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

		// 3. Piped or process-substituted remote script execution (`curl|sh`, `sh <(curl ...)`)
		if (cmd0 == "curl" || cmd0 == "wget") && seg.opAfter == "|" && idx+1 < len(segs) {
			nextCT := commandTokens(segs[idx+1].tokens)
			if len(nextCT) > 0 {
				nextCmd := strings.ToLower(filepath.Base(nextCT[0]))
				if nextCmd == "sh" || nextCmd == "bash" || nextCmd == "zsh" || nextCmd == "dash" {
					return true, "Refusing piped remote script execution (`curl|sh`)"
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
		if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" {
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
	return checkShellPolicyWriteDepth(cmdStr, extraPolicy, 0)
}

func checkShellPolicyWriteDepth(cmdStr string, extraPolicy []string, depth int) bool {
	if depth > 3 {
		return false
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
					if checkShellPolicyWriteDepth(args[i+1], extraPolicy, depth+1) {
						return true
					}
					break
				}
			}
		} else if cmd0 == "eval" && len(args) > 0 {
			if checkShellPolicyWriteDepth(strings.Join(args, " "), extraPolicy, depth+1) {
				return true
			}
		}

		// Any unquoted redirection (`>` / `>>`) in a segment referencing a protected path!
		if seg.hasRedir {
			for _, tok := range seg.tokens {
				if isProtectedShellPolicyToken(tok, extraPolicy) {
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
		case "git":
			sub, subArgs := parseGitSubcommand(args)
			switch sub {
			case "checkout", "restore", "rm", "mv":
				args = subArgs
				mutating = true
			}
		}
		if mutating {
			for _, a := range args {
				if strings.HasPrefix(a, "-") {
					continue
				}
				if isProtectedShellPolicyToken(a, extraPolicy) {
					return true
				}
			}
		}
	}
	return false
}

func isProtectedShellPolicyToken(raw string, extraPolicy []string) bool {
	p := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"), "./"))
	if p == "" {
		return false
	}
	for _, ep := range extraPolicy {
		n := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(ep), `\`, "/"), "./"))
		if n != "" && (p == n || strings.HasSuffix(p, "/"+n)) {
			return true
		}
	}
	switch {
	case p == "loup.toml" || strings.HasSuffix(p, "/loup.toml"),
		strings.Contains(p, ".loup/rules/"),
		strings.Contains(p, ".loup/sg-rules/"),
		strings.Contains(p, ".loup/languages/"),
		p == ".loup/baseline.json" || strings.HasSuffix(p, "/.loup/baseline.json"),
		p == ".loup/filters.toml" || strings.HasSuffix(p, "/.loup/filters.toml"),
		p == ".claude/settings.json" || strings.HasSuffix(p, "/.claude/settings.json"),
		p == ".claude/settings.local.json" || strings.HasSuffix(p, "/.claude/settings.local.json"),
		p == ".codex/hooks.json" || strings.HasSuffix(p, "/.codex/hooks.json"),
		p == ".cursor/hooks.json" || strings.HasSuffix(p, "/.cursor/hooks.json"),
		p == ".agents/hooks.json" || strings.HasSuffix(p, "/.agents/hooks.json"),
		p == ".gemini/settings.json" || strings.HasSuffix(p, "/.gemini/settings.json"),
		p == ".windsurf/hooks.json" || strings.HasSuffix(p, "/.windsurf/hooks.json"),
		p == ".grok/hooks/loup.json" || strings.HasSuffix(p, "/.grok/hooks/loup.json"),
		p == ".opencode/plugins/loup-hook.js" || strings.HasSuffix(p, "/.opencode/plugins/loup-hook.js"),
		p == ".github/workflows/loup-check.yml" || strings.HasSuffix(p, "/.github/workflows/loup-check.yml"),
		p == ".gitlab-ci.loup.yml" || strings.HasSuffix(p, "/.gitlab-ci.loup.yml"),
		p == ".gitleaksignore" || strings.HasSuffix(p, "/.gitleaksignore"),
		p == ".trivyignore" || strings.HasSuffix(p, "/.trivyignore"):
		return true
	}
	return false
}
