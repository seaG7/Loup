package hooks

import (
	"encoding/base64"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

// tokenSpan records the exact [start, end) byte offsets of a token in the original shell command string.
type tokenSpan struct {
	start int
	end   int
}

// shellSegment is one simple command extracted from a POSIX shell command line.
type shellSegment struct {
	tokens        []string    // Unquoted argument tokens in exact order
	spans         []tokenSpan // Exact [start, end) byte spans in original input parallel to tokens
	redirTargets  []string    // Explicit output redirection destination tokens (`> file`, `>> file`)
	opAfter       string      // Operator following this segment: "", ";", "&&", "||", "|", "&", "\n", "(", ")", "{", "}"
	startLine     int         // 0-based line number in input where this segment began
	hasRedir      bool
	hasExpansion  bool
	hasSubprocess bool
}

// tokenizePOSIXShell splits a POSIX shell command string into simple command segments,
// tracking single/double quotes, backslash escapes, exact token byte spans, operators
// (`;`, `&&`, `||`, `|`, `&`, `\n`, `(`, `)`, `{`, `}`), redirections (`>`, `<`),
// and expansions (`$(...)`, `` `...` ``, `$VAR`, `<(...)`).
func tokenizePOSIXShell(input string) []shellSegment {
	var segs []shellSegment
	var cur shellSegment
	var tok strings.Builder
	inTok := false
	tokStart := -1
	inSingle := false
	inDouble := false
	escaped := false
	expectRedirTarget := false
	curLine := 0
	segHasStart := false

	startTok := func(pos int) {
		if !segHasStart {
			cur.startLine = curLine
			segHasStart = true
		}
		if !inTok {
			tokStart = pos
			inTok = true
		}
	}
	flushTok := func(endPos int) {
		if inTok {
			s := tok.String()
			cur.tokens = append(cur.tokens, s)
			cur.spans = append(cur.spans, tokenSpan{start: tokStart, end: endPos})
			if expectRedirTarget {
				cur.redirTargets = append(cur.redirTargets, s)
				expectRedirTarget = false
			}
			tok.Reset()
			inTok = false
			tokStart = -1
		}
	}
	flushSeg := func(op string, endPos int) {
		flushTok(endPos)
		expectRedirTarget = false
		if len(cur.tokens) > 0 || cur.hasRedir || cur.hasExpansion || cur.hasSubprocess {
			cur.opAfter = op
			segs = append(segs, cur)
			cur = shellSegment{}
			segHasStart = false
		}
	}

	n := len(input)
	for i := 0; i < n; i++ {
		c := input[i]
		if escaped {
			if c == '\n' {
				curLine++
			}
			startTok(i)
			tok.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\n' {
				curLine++
			}
			if c == '\'' {
				inSingle = false
			} else {
				startTok(i)
				tok.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '\n' {
				curLine++
			}
			// Per POSIX sh rules, `\` inside double quotes escapes ONLY `"`, `\`, `$`, `` ` ``, `\n`.
			// Preserves Windows paths like `rm ".claude\settings.json"` so policy/hook guards cannot be bypassed!
			if c == '\\' && i+1 < n {
				nxt := input[i+1]
				if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
					startTok(i)
					escaped = true
					continue
				}
			}
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '$' || c == '`' {
				cur.hasExpansion = true
			}
			startTok(i)
			tok.WriteByte(c)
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
					startTok(i)
					escaped = true
					continue
				}
			}
			startTok(i)
			tok.WriteByte('\\')
			continue
		case '\'':
			startTok(i)
			inSingle = true
			continue
		case '"':
			startTok(i)
			inDouble = true
			continue
		case '#':
			if !inTok {
				for i < n && input[i] != '\n' {
					i++
				}
				if i < n && input[i] == '\n' {
					flushSeg("\n", i)
					curLine++
				}
				continue
			}
		case ' ', '\t', '\r':
			flushTok(i)
			continue
		case '\n':
			flushSeg("\n", i)
			curLine++
			continue
		case ';':
			flushSeg(";", i)
			continue
		case '(', ')', '{', '}':
			// Subshell / group delimiters split segments so `(git push --force)` is inspected in command position!
			flushSeg(string(c), i)
			continue
		case '|':
			if i+1 < n && input[i+1] == '|' {
				flushSeg("||", i)
				i++
			} else {
				flushSeg("|", i)
			}
			continue
		case '&':
			if i+1 < n && input[i+1] == '&' {
				flushSeg("&&", i)
				i++
			} else {
				flushSeg("&", i)
			}
			continue
		case '<', '>':
			if i+1 < n && input[i+1] == '(' {
				cur.hasSubprocess = true
				flushSeg(string(c)+"(", i)
				i++
				continue
			}
			cur.hasRedir = true
			flushTok(i)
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
			flushSeg("`", i)
			continue
		case '$':
			cur.hasExpansion = true
			if i+1 < n && input[i+1] == '(' {
				cur.hasSubprocess = true
				flushSeg("$(", i)
				i++
				continue
			}
		}
		startTok(i)
		tok.WriteByte(c)
	}
	flushSeg("", n)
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
		case "exec":
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				fl := tokens[i]
				i++
				if fl == "--" {
					break
				}
				if fl == "-a" && i < len(tokens) {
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

// extractCmdExeInlineScript extracts the inline payload after `cmd /c`, `cmd /k`,
// or attached `cmd /c"..."` / `cmd /k"..."` (which POSIX tokenization collapses into `/c...`).
func extractCmdExeInlineScript(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		la := strings.ToLower(a)
		if (la == "/c" || la == "/k") && i+1 < len(args) {
			return strings.Join(args[i+1:], " "), true
		}
		if len(a) > 2 && (strings.HasPrefix(la, "/c") || strings.HasPrefix(la, "/k")) {
			rest := a[2:]
			if i+1 < len(args) {
				rest = rest + " " + strings.Join(args[i+1:], " ")
			}
			return strings.TrimSpace(rest), true
		}
	}
	return "", false
}

// extractHeredocsByLine parses quote-aware POSIX heredocs (`<< 'EOF'`, `<< ''EOF`, `<<-EOF`)
// and returns:
//   - byOpenerLine: opener 0-based line index -> heredoc body strings
//   - bodyLines: set of 0-based line indices belonging to heredoc bodies (so top-level segment
//     tokenization never mistakes data inside `cat << 'EOF'` for executed shell commands!).
func extractHeredocsByLine(cmdStr string) (map[int][]string, map[int]bool) {
	if !strings.Contains(cmdStr, "<<") {
		return nil, nil
	}
	norm := strings.ReplaceAll(cmdStr, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	out := make(map[int][]string)
	bodyLines := make(map[int]bool)
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		type hdSpec struct {
			delim     string
			stripTabs bool
		}
		var specs []hdSpec
		inSingle := false
		inDouble := false
		for k := 0; k < len(ln); k++ {
			c := ln[k]
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				if c == '\\' && k+1 < len(ln) {
					k++
					continue
				}
				if c == '"' {
					inDouble = false
				}
				continue
			}
			if c == '\\' && k+1 < len(ln) {
				k++
				continue
			}
			if c == '\'' {
				inSingle = true
				continue
			}
			if c == '"' {
				inDouble = true
				continue
			}
			if c == '#' && (k == 0 || ln[k-1] == ' ' || ln[k-1] == '\t') {
				break
			}
			if c == '<' && k+1 < len(ln) && ln[k+1] == '<' {
				// Skip `<<<` here-strings (single-line, already tokenized as args).
				if k+2 < len(ln) && ln[k+2] == '<' {
					k += 2
					continue
				}
				j := k + 2
				stripTabs := false
				if j < len(ln) && ln[j] == '-' {
					stripTabs = true
					j++
				}
				for j < len(ln) && (ln[j] == ' ' || ln[j] == '\t') {
					j++
				}
				var delim strings.Builder
				q := byte(0)
				for ; j < len(ln); j++ {
					ch := ln[j]
					if q != 0 {
						if ch == q {
							q = 0
							continue // POSIX allows mixed quotes like `<< ''EOF` or `<< 'E'OF`!
						}
						if q == '"' && ch == '\\' && j+1 < len(ln) {
							j++
							delim.WriteByte(ln[j])
							continue
						}
						delim.WriteByte(ch)
						continue
					}
					if ch == '\'' || ch == '"' {
						q = ch
						continue
					}
					if ch == '\\' && j+1 < len(ln) {
						j++
						delim.WriteByte(ln[j])
						continue
					}
					if ch == ' ' || ch == '\t' || ch == ';' || ch == '&' || ch == '|' || ch == '>' || ch == '<' || ch == ')' || ch == '#' {
						break
					}
					delim.WriteByte(ch)
				}
				if d := delim.String(); d != "" {
					specs = append(specs, hdSpec{delim: d, stripTabs: stripTabs})
				}
				k = j - 1
			}
		}
		if len(specs) == 0 {
			continue
		}
		openerLine := i
		j := i + 1
		for _, sp := range specs {
			var body strings.Builder
			for ; j < len(lines); j++ {
				bodyLines[j] = true
				cand := lines[j]
				if sp.stripTabs {
					cand = strings.TrimLeft(cand, "\t")
				}
				if cand == sp.delim {
					j++
					break
				}
				if body.Len() > 0 {
					body.WriteByte('\n')
				}
				body.WriteString(lines[j])
			}
			if body.Len() > 0 {
				out[openerLine] = append(out[openerLine], body.String())
			}
		}
		i = j - 1
	}
	return out, bodyLines
}

func isPythonInterpreterCmd(cmd0 string) bool {
	if cmd0 == "python" || cmd0 == "py" {
		return true
	}
	if strings.HasPrefix(cmd0, "python") && len(cmd0) > 6 && cmd0[6] >= '0' && cmd0[6] <= '9' {
		return true
	}
	return false
}

// isShellIdent reports whether s is a valid POSIX shell identifier.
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
