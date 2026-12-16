package verify

import (
	"encoding/json"
	"path/filepath"

	"github.com/seaG7/Loup/internal/model"
	"strings"
)

var mcpConcretePinRe = model.NewLazyRegexp(`(?:@\d|==\s*\d)`)

// hasUnpinnedMCPServerJSON parses MCP JSON server definitions (`mcpServers` and VS Code `servers`)
// so pinned multi-line configs (`"command": "npx"`, `"args": ["-y", "@scope/pkg@1.2.3"]`) have 0% FP
// while unpinned, floating (`@latest`/`@next`), or path-qualified `npx.cmd`/`uvx.exe` configs are always caught!
func hasUnpinnedMCPServerJSON(raw []byte) bool {
	type mcpSrv struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}
	type openCodeSrv struct {
		Type    string   `json:"type"`
		Command []string `json:"command"`
	}
	var doc struct {
		MCPServers map[string]mcpSrv      `json:"mcpServers"`
		Servers    map[string]mcpSrv      `json:"servers"`
		MCP        map[string]openCodeSrv `json:"mcp"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || (len(doc.MCPServers) == 0 && len(doc.Servers) == 0 && len(doc.MCP) == 0) {
		return mcpUnpinnedRe.Match(raw) && !mcpConcretePinRe.Match(raw)
	}
	checkCmdArgs := func(cmd string, args []string) bool {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(cmd), `\`, "/")))
		base = strings.TrimSuffix(strings.TrimSuffix(base, ".exe"), ".cmd")
		if base != "npx" && base != "uvx" {
			return false
		}
		// Check ONLY the first positional package argument (not trailing `--db user@host` flags!).
		pkgArg := ""
		for i := 0; i < len(args); i++ {
			a := strings.TrimSpace(args[i])
			if a == "" {
				continue
			}
			if a == "-p" || a == "--package" {
				if i+1 < len(args) {
					pkgArg = strings.TrimSpace(args[i+1])
				}
				break
			}
			if strings.HasPrefix(a, "--package=") {
				pkgArg = strings.TrimSpace(strings.TrimPrefix(a, "--package="))
				break
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			pkgArg = a
			break
		}
		return !hasConcreteMCPVersionPin(pkgArg)
	}
	checkMap := func(m map[string]mcpSrv) bool {
		for _, srv := range m {
			if checkCmdArgs(srv.Command, srv.Args) {
				return true
			}
		}
		return false
	}
	for _, srv := range doc.MCP {
		if len(srv.Command) > 0 && checkCmdArgs(srv.Command[0], srv.Command[1:]) {
			return true
		}
	}
	return checkMap(doc.MCPServers) || checkMap(doc.Servers)
}

func hasConcreteMCPVersionPin(pkg string) bool {
	if pkg == "" {
		return false
	}
	if idx := strings.Index(pkg, "=="); idx > 0 {
		ver := strings.TrimSpace(pkg[idx+2:])
		return len(ver) > 0 && ver[0] >= '0' && ver[0] <= '9'
	}
	searchFrom := 0
	if strings.HasPrefix(pkg, "@") {
		searchFrom = 1
	}
	atIdx := strings.IndexByte(pkg[searchFrom:], '@')
	if atIdx <= 0 {
		return false
	}
	ver := strings.TrimSpace(pkg[searchFrom+atIdx+1:])
	return len(ver) > 0 && ver[0] >= '0' && ver[0] <= '9'
}

// stripLineCommentsPreservingStrings strips closed `/* ... */` spans and trailing `//`, `--` (SQL only), `#` comments
// outside string literals so `/* ok */ code()` or `*ptr = "/Users/jdoe"` NEVER bypasses security checks,
// and CLI flags like `jest --updateSnapshot` in YAML/JSON are NEVER truncated!
func stripLineCommentsPreservingStrings(line string, allowHash, allowSQLDash bool) string {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*/") {
		return ""
	}
	if allowSQLDash && strings.HasPrefix(t, "--") {
		return ""
	}
	if allowHash && strings.HasPrefix(t, "#") {
		return ""
	}
	// JSDoc/block-comment continuation line (` * comment text`) without assignment operator
	if (strings.HasPrefix(t, "* ") || strings.HasPrefix(t, "*\t") || t == "*") && !strings.Contains(t, "=") {
		return ""
	}
	var b strings.Builder
	b.Grow(len(line))
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			b.WriteByte(ch)
			if ch == '\\' && quote != '`' && i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' || ch == '`' {
			quote = ch
			b.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			break
		}
		if allowSQLDash && ch == '-' && i+1 < len(line) && line[i+1] == '-' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			break
		}
		if allowHash && ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			break
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '*' {
			end := strings.Index(line[i+2:], "*/")
			if end < 0 {
				break // unclosed block comment starts here -> drop rest of line
			}
			b.WriteByte(' ')
			i = i + 2 + end + 1
			continue
		}
		b.WriteByte(ch)
	}
	return strings.TrimSpace(b.String())
}
