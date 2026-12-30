package hooks

import (
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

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
func parseSafePowerShellPrefix(cmdStr string) (prefix, cdDir, rhsCmd, op string, hasCIEnv bool, ok bool) {
	if !strings.Contains(cmdStr, ";") || strings.ContainsAny(cmdStr, "|`\n\r(){}") {
		return "", "", "", "", false, false
	}
	parts := splitTopLevelSemicolons(cmdStr)
	if len(parts) < 2 || len(parts) > 4 {
		return "", "", "", "", false, false
	}
	var safePrefixes []string
	sawCD := false
	for _, rawSeg := range parts[:len(parts)-1] {
		seg := strings.TrimSpace(rawSeg)
		if seg == "" || strings.ContainsAny(seg, "&|><`\r\n(){}") {
			return "", "", "", "", false, false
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
				return "", "", "", "", false, false
			}
			if strings.EqualFold(strings.TrimSpace(m[1]), "CI") && (val == "1" || strings.EqualFold(val, "true")) {
				hasCIEnv = true
			}
			safePrefixes = append(safePrefixes, seg)
			continue
		}
		if dir, isCD := parseSafePowerShellCD(seg); isCD {
			if sawCD {
				return "", "", "", "", false, false // Never allow stacked `cd a; cd b` to desync wrapper verification!
			}
			sawCD = true
			cdDir = dir
			safePrefixes = append(safePrefixes, seg)
			continue
		}
		return "", "", "", "", false, false
	}
	rhs := strings.TrimSpace(parts[len(parts)-1])
	for _, redir := range []string{" 2>&1", " *>&1"} {
		if strings.HasSuffix(rhs, redir) {
			rhs = strings.TrimSpace(strings.TrimSuffix(rhs, redir))
		}
	}
	if rhs == "" || strings.ContainsAny(rhs, "|&;><`\n\r(){}$") {
		return "", "", "", "", false, false
	}
	return strings.Join(safePrefixes, "; "), cdDir, rhs, ";", hasCIEnv, true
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
