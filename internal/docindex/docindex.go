package docindex

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"

	"github.com/seaG7/Loup/internal/model"
)

var (
	backtickRe   = model.NewLazyRegexp("`([^`\n]{2,120})`")
	scopeHintRe  = model.NewLazyRegexp(`<!--\s*loup:scope\s+([^-]+?)\s*-->`)
	autoMarkerRe = model.NewLazyRegexp(`<!--\s*loup:auto:`)
	negGuardRe   = model.NewLazyRegexp(`(?i)\b(removed|deleted|deprecated|replaced by|do not use|obsolete|legacy|was renamed|alternatives considered|historical|удалено|устарел|не использовать|заменено на)\b`)
	unitNumRe    = model.NewLazyRegexp(`(?i)^(\d+(?:\.\d+)?)\s*(ms|s|m|h|b|kb|mb|gb|kib|mib|gib|%|bps)?$`)
)

// Common short/generic identifiers excluded from symbol drift alerts (01-CORE-AND-DOCS-SPEC §4).
var symbolStopList = map[string]bool{
	"config": true, "client": true, "server": true, "status": true, "result": true,
	"error": true, "errors": true, "string": true, "number": true, "object": true,
	"module": true, "option": true, "options": true, "params": true, "helper": true,
	"context": true, "logger": true, "metric": true, "metrics": true, "default": true,
	"public": true, "private": true, "return": true, "struct": true, "method": true,
	"handler": true, "router": true, "service": true, "engine": true, "parser": true,
	"output": true, "format": true, "report": true, "runner": true, "system": true,
	"readme": true, "github": true, "gitlab": true, "docker": true, "python": true,
	"golang": true, "action": true, "branch": true, "commit": true, "origin": true,
}

// IsExcludedDocPath returns true for archival/historical/generated docs exempt from code-drift/dup checks.
// Never excludes active `docs/kb/` notes or domain READMEs under code packages (e.g. `packages/billing/plans/README.md`).
func IsExcludedDocPath(relPath string) bool {
	p := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"), "./"))
	base := filepath.Base(p)
	if base == "changelog.md" || strings.HasPrefix(base, "migration") || strings.HasPrefix(base, "loup-") ||
		strings.HasSuffix(base, "-spec.md") || strings.HasSuffix(base, "-rfc.md") || isDatedHistoricalDoc(base) {
		return true
	}
	if strings.HasPrefix(p, "docs/kb/") || strings.Contains(p, "/docs/kb/") {
		return false
	}
	// Generated Loup output anywhere
	if strings.HasPrefix(p, "docs/loup/") || strings.Contains(p, "/docs/loup/") ||
		strings.HasPrefix(p, ".loup/") || strings.Contains(p, "/.loup/") {
		return true
	}
	// Archival/planning directories strictly under top-level or `docs/` / `superpowers/` doc roots
	for _, rootPref := range []string{"", "docs/", "doc/", "docs/superpowers/", ".superpowers/"} {
		for _, sub := range []string{"adr/", "adrs/", "rfcs/", "specs/", "plans/", "proposals/", "archive/", "archived/"} {
			if strings.HasPrefix(p, rootPref+sub) {
				return true
			}
		}
	}
	return false
}

// isDatedHistoricalDoc reports whether base matches an immutable dated plan/spec filename `YYYY-MM-DD-*.md`.
func isDatedHistoricalDoc(base string) bool {
	if len(base) < 15 || !strings.HasSuffix(base, ".md") {
		return false
	}
	if base[4] != '-' || base[7] != '-' || base[10] != '-' {
		return false
	}
	for _, idx := range []int{0, 1, 2, 3, 5, 6, 8, 9} {
		if base[idx] < '0' || base[idx] > '9' {
			return false
		}
	}
	return true
}

// IsRetrievableDoc returns true for human/KB/ADR markdown files and native agent rules
// (`.claude/rules/*.md`, `.cursor/rules/*.mdc`) searchable in `loup ctx`
// (deliberately excludes auto-generated docs/loup/ and .loup/).
func IsRetrievableDoc(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	if strings.HasPrefix(p, ".cursor/rules/") && strings.HasSuffix(p, ".mdc") {
		return true
	}
	if !strings.HasSuffix(p, ".md") {
		return false
	}
	for _, seg := range []string{
		"docs/loup/", ".loup/", "node_modules/", "vendor/",
		".opencode/", ".superpowers/", ".codex/", ".gemini/", ".windsurf/",
		".claude/skills/", ".agents/skills/", ".claude/commands/",
	} {
		if strings.HasPrefix(p, seg) || strings.Contains(p, "/"+seg) {
			return false
		}
	}
	return true
}

// ParseMarkdown splits a Markdown document into heading-delimited DocSections using goldmark AST (H1-H4).
// Strips optional YAML frontmatter before parsing while keeping accurate 1-based source line numbers.
func ParseMarkdown(relPath string, src []byte) []model.DocSection {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	_, bodyBytes, lineOffset := splitFrontmatter(src)

	md := goldmark.New()
	reader := text.NewReader(bodyBytes)
	doc := md.Parser().Parse(reader)

	lines := strings.Split(string(bodyBytes), "\n")
	type headingPos struct {
		title string
		line  int // 1-based inside bodyBytes
	}
	var headings []headingPos

	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		if h, ok := n.(*ast.Heading); ok && h.Level >= 1 && h.Level <= 4 {
			startLine := 1
			if h.Lines().Len() > 0 {
				seg := h.Lines().At(0)
				startLine = 1 + strings.Count(string(bodyBytes[:seg.Start]), "\n")
			}
			var title strings.Builder
			for c := h.FirstChild(); c != nil; c = c.NextSibling() {
				if t, ok := c.(*ast.Text); ok {
					title.Write(t.Segment.Value(bodyBytes))
				} else if cs, ok := c.(*ast.CodeSpan); ok {
					for cc := cs.FirstChild(); cc != nil; cc = cc.NextSibling() {
						if tt, ok := cc.(*ast.Text); ok {
							title.Write(tt.Segment.Value(bodyBytes))
						}
					}
				}
			}
			headings = append(headings, headingPos{title: strings.TrimSpace(title.String()), line: startLine})
		}
		return ast.WalkContinue, nil
	})

	if len(headings) == 0 {
		headings = append(headings, headingPos{title: filepath.Base(relPath), line: 1})
	}

	var sections []model.DocSection
	for i, h := range headings {
		endLine := len(lines)
		if i+1 < len(headings) {
			endLine = max(h.line, headings[i+1].line-1)
		}
		body := strings.Join(lines[h.line-1:endLine], "\n")
		sec := buildSection(relPath, h.title, h.line+lineOffset, endLine+lineOffset, body)
		sections = append(sections, sec)
	}
	return sections
}

func buildSection(relPath, heading string, startLine, endLine int, body string) model.DocSection {
	sum := sha256.Sum256([]byte(body))
	sec := model.DocSection{
		ID:          relPath + "#" + slugify(heading),
		SourceFile:  relPath,
		Heading:     heading,
		StartLine:   startLine,
		EndLine:     endLine,
		Kind:        model.SectionGlobal,
		TokenCount:  estimateTokens(body),
		ContentHash: hex.EncodeToString(sum[:8]),
		Body:        body,
	}

	if autoMarkerRe.MatchString(body) {
		sec.Kind = model.SectionAutoFact
	}
	for _, m := range scopeHintRe.FindAllStringSubmatch(body, -1) {
		for s := range strings.FieldsSeq(m[1]) {
			sec.ExplicitScopes = append(sec.ExplicitScopes, s)
		}
	}

	// Extract referenced paths, symbols, CLI flags, and [[wikilinks]] (skipping fenced code & negative-assertion lines).
	pathSeen := make(map[string]struct{})
	symSeen := make(map[string]struct{})
	cliSeen := make(map[string]struct{})
	linkSeen := make(map[string]struct{})

	inFence := false
	for line := range strings.SplitSeq(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		for _, wl := range extractWikilinksFromLine(line) {
			if _, ok := linkSeen[wl]; !ok {
				linkSeen[wl] = struct{}{}
				sec.Links = append(sec.Links, wl)
			}
		}
		if HasNegativeAssertion(line) {
			continue
		}
		for _, m := range backtickRe.FindAllStringSubmatch(line, -1) {
			tok := strings.TrimSpace(m[1])
			if tok == "" || strings.ContainsAny(tok, "<>*| ") {
				continue
			}
			switch {
			case strings.HasPrefix(tok, "--"):
				if _, ok := cliSeen[tok]; !ok {
					cliSeen[tok] = struct{}{}
					sec.ReferencedCLIs = append(sec.ReferencedCLIs, tok)
				}
			case strings.Contains(tok, "/") && !strings.HasPrefix(tok, "http") && !strings.HasPrefix(tok, "/") && !isNonPathSlashToken(tok):
				clean := strings.TrimRight(tok, ".,:;")
				if _, ok := pathSeen[clean]; !ok {
					pathSeen[clean] = struct{}{}
					sec.ReferencedPath = append(sec.ReferencedPath, clean)
				}
			case isDriftCandidateSymbol(tok):
				if _, ok := symSeen[tok]; !ok {
					symSeen[tok] = struct{}{}
					sec.ReferencedSyms = append(sec.ReferencedSyms, tok)
				}
			}
		}
	}
	slices.Sort(sec.ReferencedPath)
	slices.Sort(sec.ReferencedSyms)
	slices.Sort(sec.ReferencedCLIs)
	slices.Sort(sec.Links)
	return sec
}

// HasNegativeAssertion checks if a line/heading is historical or explicitly marks something removed.
func HasNegativeAssertion(text string) bool {
	return negGuardRe.MatchString(text)
}

// isNonPathSlashToken filters non-filesystem slash tokens commonly written in backticks
// (scoped npm packages `@scope/pkg`, git rev ranges `main..HEAD` / `origin/main` / `refs/...`,
// MIME types `application/json`, `text/plain`, etc.) so doc-drift & context-audit never false-positive.
func isNonPathSlashToken(tok string) bool {
	if tok == "" {
		return true
	}
	// Scoped npm/workspace package (`@scope/pkg`, `@nestjs/common`)
	if strings.HasPrefix(tok, "@") {
		return true
	}
	// Git revision ranges (`main..HEAD`, `HEAD~1..HEAD`, `a...b`) and remote/ref names (`origin/main`, `refs/heads/...`)
	if strings.Contains(tok, "..") || strings.HasPrefix(tok, "origin/") || strings.HasPrefix(tok, "upstream/") || strings.HasPrefix(tok, "refs/") {
		return true
	}
	// Explicit well-known MIME types (`application/json`, `text/plain`, `image/png`, `multipart/form-data`, etc.)
	// without blindly hiding real repo directories like `model/deleted-dir` or `image/deleted-dir`!
	if slash := strings.IndexByte(tok, '/'); slash > 0 && strings.LastIndexByte(tok, '/') == slash {
		typ := strings.ToLower(tok[:slash])
		sub := strings.ToLower(tok[slash+1:])
		switch typ {
		case "application":
			switch sub {
			case "json", "xml", "pdf", "zip", "gzip", "octet-stream", "javascript", "x-www-form-urlencoded",
				"ld+json", "ndjson", "problem+json", "graphql", "cbor", "msgpack", "protobuf", "yaml", "wasm":
				return true
			}
		case "text":
			switch sub {
			case "plain", "html", "css", "csv", "javascript", "xml", "markdown", "event-stream", "yaml", "tab-separated-values":
				return true
			}
		case "image":
			switch sub {
			case "png", "jpeg", "jpg", "gif", "webp", "svg+xml", "avif", "ico", "x-icon", "bmp", "tiff":
				return true
			}
		case "audio", "video", "font":
			switch sub {
			case "mpeg", "mp4", "webm", "ogg", "wav", "flac", "aac", "woff", "woff2", "ttf", "otf":
				return true
			}
		case "multipart":
			switch sub {
			case "form-data", "mixed", "alternative", "related", "byteranges":
				return true
			}
		}
	}
	return false
}

// NormalizeConfigValue normalizes equivalent units (30s == 30000ms, 25 bps == 0.0025, 10 MB == 10485760).
func NormalizeConfigValue(raw string) (float64, string, bool) {
	m := unitNumRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return 0, "", false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, "", false
	}
	unit := strings.ToLower(m[2])
	switch unit {
	case "ms":
		return v, "ms", true
	case "s":
		return v * 1000, "ms", true
	case "m":
		return v * 60_000, "ms", true
	case "h":
		return v * 3_600_000, "ms", true
	case "b":
		return v, "bytes", true
	case "kb", "kib":
		return v * 1024, "bytes", true
	case "mb", "mib":
		return v * 1024 * 1024, "bytes", true
	case "gb", "gib":
		return v * 1024 * 1024 * 1024, "bytes", true
	case "%":
		return v / 100.0, "ratio", true
	case "bps":
		return v / 10_000.0, "ratio", true
	default:
		return v, "raw", true
	}
}

func isDriftCandidateSymbol(tok string) bool {
	// Strip trailing () from function names
	tok = strings.TrimSuffix(tok, "()")
	if strings.Contains(tok, ".") || strings.Contains(tok, "::") {
		return len(tok) >= 5
	}
	if len(tok) < 6 {
		return false
	}
	if symbolStopList[strings.ToLower(tok)] {
		return false
	}
	// Require identifier-like shape with CamelCase or snake_case
	hasUpper := false
	hasUnder := false
	for _, r := range tok {
		if r == '_' {
			hasUnder = true
			continue
		}
		if r >= 'A' && r <= 'Z' {
			hasUpper = true
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return hasUpper || hasUnder
}

func estimateTokens(s string) int {
	// Fast BPE approximation (~4 chars per token).
	return max(1, len(s)/4)
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevDash := false
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			prevDash = false
		case (r == ' ' || r == '-' || r == '_' || r == '/') && !prevDash && b.Len() > 0:
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}
