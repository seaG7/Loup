package astcore

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

// DefaultParser is Loup's unified parser:
//   - Core-3 native AST/graph/anti-cheat: Go (go/parser), TypeScript/JavaScript/TSX (+ zero-grammar .vue/.svelte), Python
//   - Pure-Go SQL migration table extractor (zero tree-sitter SQL grammar)
//   - Declarative `.loup/languages/*.toml` user extensions
//
// SECURITY: Core built-in extensions ALWAYS take precedence over custom `.loup/languages/*.toml`
// so a custom TOML file can NEVER shadow or blind built-in security/anti-cheat parsers!
type DefaultParser struct {
	customByExt map[string]*compiledCustomLang
	specHash    string
}

// NewParser returns the default multi-language parser.
func NewParser() Parser {
	return &DefaultParser{}
}

// NewParserWithRepo returns the parser with optional repo-local
// `.loup/languages/*.toml` extensions loaded.
func NewParserWithRepo(repoRoot string) Parser {
	customByExt, hash := loadRepoLanguageExtensions(repoRoot)
	return &DefaultParser{
		customByExt: customByExt,
		specHash:    hash,
	}
}

// NewParserFromBlobs builds a trusted parser strictly from BaseRef-loaded `.loup/languages/*.toml` blobs
// so an AI commit cannot tamper with custom language specs to blind `verify.Run`!
func NewParserFromBlobs(tomlBlobs map[string][]byte) Parser {
	customByExt, hash := compileLanguageBlobs(tomlBlobs)
	return &DefaultParser{
		customByExt: customByExt,
		specHash:    hash,
	}
}

// SpecFingerprint returns a deterministic hash of loaded `.loup/languages/*.toml` specs for cache invalidation.
func (p *DefaultParser) SpecFingerprint() string {
	return p.specHash
}

// ParserSpecHash extracts the custom-language fingerprint from any Parser implementation.
func ParserSpecHash(p Parser) string {
	if dp, ok := p.(*DefaultParser); ok {
		return dp.SpecFingerprint()
	}
	return ""
}

func computeSpecHash(tomlBlobs map[string][]byte) string {
	if len(tomlBlobs) == 0 {
		return ""
	}
	h := sha256.New()
	keys := make([]string, 0, len(tomlBlobs))
	for k := range tomlBlobs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		_, _ = h.Write([]byte("toml:" + k + "\x00"))
		_, _ = h.Write(tomlBlobs[k])
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func coreBuiltinLang(ext string) (Language, bool) {
	switch ext {
	case ".go":
		return LangGo, true
	case ".ts", ".mts", ".cts":
		return LangTypeScript, true
	case ".tsx":
		return LangTSX, true
	case ".js", ".mjs", ".cjs", ".jsx":
		return LangJavaScript, true
	case ".py":
		return LangPython, true
	case ".sql":
		return LangSQL, true
	default:
		return "", false
	}
}

func isNonSourceAssetOrLockPath(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(path), `\`, "/"))
	if norm == ".opencode/plugins/loup-hook.js" || strings.HasSuffix(norm, "/.opencode/plugins/loup-hook.js") {
		return true
	}
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "mix.lock", "rebar.lock", "packages-lock.json", "packages.lock.json",
		"podfile.lock", "gemfile.lock", "poetry.lock", "uv.lock", "composer.lock",
		"flake.lock", "gradlew", "mvnw", "gradlew.bat", "mvnw.cmd", "project.godot":
		return true
	}
	for _, suf := range []string{".min.js", ".min.mjs", ".min.cjs", ".min.css", ".bundle.js", ".map", ".snap"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".meta", ".unity", ".prefab", ".asset", ".mat", ".anim", ".controller",
		".overridecontroller", ".shadergraph", ".shadersubgraph", ".rendertexture",
		".lighting", ".preset", ".shader", ".cginc", ".tscn", ".tres", ".import",
		".uid", ".uasset", ".umap", ".uproject", ".uplugin", ".csproj", ".sln",
		".conf", ".pem",
		".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tga", ".psd", ".tif", ".tiff", ".webp", ".ico", ".exr", ".hdr",
		".mp3", ".wav", ".ogg", ".flac", ".aif", ".aiff", ".mp4", ".mov", ".avi", ".webm",
		".fbx", ".obj", ".blend", ".dae", ".3ds", ".glb", ".gltf", ".vox",
		".dds", ".ktx", ".ktx2", ".astc", ".mesh", ".raw", ".r16", ".bytes", ".bank", ".fsb",
		".ttf", ".otf", ".woff", ".woff2", ".eot",
		".zip", ".gz", ".tar", ".tgz", ".7z", ".rar", ".bz2", ".xz", ".pdf",
		".dll", ".so", ".dylib", ".exe", ".a", ".lib", ".bin", ".dat", ".pak", ".bundle", ".pdb":
		return true
	}
	return false
}

func (p *DefaultParser) Supports(path string) (Language, bool) {
	if isNonSourceAssetOrLockPath(path) {
		return "", false
	}
	ext := strings.ToLower(filepath.Ext(path))
	// Core built-in deep parsers NEVER get shadowed by custom TOML!
	if lang, ok := coreBuiltinLang(ext); ok {
		return lang, true
	}
	if ext == ".vue" || ext == ".svelte" {
		return LangTypeScript, true
	}
	if ext == ".prisma" {
		return LangSQL, true
	}
	if cl, ok := p.customByExt[ext]; ok {
		return Language(strings.ToLower(cl.spec.Name)), true
	}
	return "", false
}

// IsCoreBuiltinPath reports whether relPath uses a built-in core parser (no custom .loup/languages or Unity marker needed).
func IsCoreBuiltinPath(relPath string) bool {
	_, ok := coreBuiltinLang(strings.ToLower(filepath.Ext(relPath)))
	return ok
}

// ParseFileLight invokes a lightweight AST parse (skipping MinHash, Cognitive Complexity, CallSites,
// symbol refs, code invariants, and framework routes) for latency-critical paths (`Stop` hook & `loup ctx file#Symbol`).
// GUARDRAIL: NEVER persist ParseFileLight outputs into `facts.cbor.zst`!
func ParseFileLight(p Parser, path string, src []byte) (*FileFacts, error) {
	if dp, ok := p.(*DefaultParser); ok && dp != nil {
		return dp.parseFileMode(path, src, true)
	}
	return p.ParseFile(path, src)
}

func (p *DefaultParser) ParseFile(path string, src []byte) (*FileFacts, error) {
	return p.parseFileMode(path, src, false)
}

func (p *DefaultParser) parseFileMode(path string, src []byte, light bool) (*FileFacts, error) {
	var (
		ff  *FileFacts
		err error
	)
	ext := strings.ToLower(filepath.Ext(path))
	if lang, ok := coreBuiltinLang(ext); ok {
		switch lang {
		case LangGo:
			ff, err = parseGoFileWithMode(path, src, light)
		case LangTypeScript, LangTSX, LangJavaScript, LangPython:
			ff, err = parseTreeSitterFileWithMode(path, lang, src, light)
		case LangSQL:
			ff, err = parseSQLFile(path, src)
		}
		if ff != nil && !light {
			enrichSymbolMetrics(ff, src)
			enrichRefsAndMeta(ff, src)
			extractCodeInvariants(src, ff)
			extractFrameworkRoutes(ff, src)
		}
		return ff, err
	}
	if ext == ".vue" || ext == ".svelte" {
		lineCount := strings.Count(string(src), "\n") + 1
		scriptSrc, scriptLang := extractSFCScriptBlock(src)
		if len(scriptSrc) == 0 {
			ff = &FileFacts{
				SchemaVersion: model.CacheSchemaVersion,
				Path:          filepath.ToSlash(path),
				Lang:          scriptLang,
				LineCount:     lineCount,
				DeclaredConst: make(map[string]bool),
			}
			ensureSFCDefaultComponentSymbol(path, ff)
			return ff, nil
		}
		ff, err = parseTreeSitterFileWithMode(path, scriptLang, scriptSrc, light)
		if ff != nil {
			ff.LineCount = lineCount
			ensureSFCDefaultComponentSymbol(path, ff)
			if !light {
				extractSFCTemplateComponentRefs(src, ext == ".vue", ff)
				enrichSymbolMetrics(ff, scriptSrc)
				enrichRefsAndMeta(ff, scriptSrc)
				extractCodeInvariants(src, ff)
				extractFrameworkRoutes(ff, scriptSrc)
			}
		}
		return ff, err
	}
	if ext == ".prisma" {
		return parsePrismaFile(path, src)
	}
	if cl, ok := p.customByExt[ext]; ok {
		ff, err = parseCustomLanguageFile(path, cl, src)
		if ff != nil && !light {
			enrichSymbolMetrics(ff, src)
			enrichRefsAndMeta(ff, src)
			extractCodeInvariants(src, ff)
			extractFrameworkRoutes(ff, src)
		}
		return ff, err
	}
	return nil, nil
}

// asciiLowerString returns an ASCII-only lowercased copy of s with guaranteed len(out) == len(s)
// so byte indices from low safely slice s even when s contains UTF-8 characters like İ, K, or ẞ.
func asciiLowerString(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

// findHTMLTagClose scans from start to the unquoted `>` that terminates an HTML start tag,
// safely ignoring `>` inside single/double quotes (e.g. Vue 3.3 `generic="T extends Array<string>"`).
func findHTMLTagClose(s string, start int) int {
	var quote byte
	for i := start; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '>' {
			return i
		}
	}
	return -1
}

// ensureSFCDefaultComponentSymbol synthesizes a default-exported component symbol for `.vue` / `.svelte`
// SFCs that do not explicitly write `export default ...` (e.g. Vue `<script setup>` and Svelte components),
// so `import Card from './Card.vue'` resolves to a real graph node and tracks callers cleanly.
func ensureSFCDefaultComponentSymbol(filePath string, ff *FileFacts) {
	if ff == nil {
		return
	}
	stem := strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
	if stem == "" {
		return
	}
	existingExportedIdx := -1
	for i := range ff.Symbols {
		if ff.Symbols[i].IsDefaultExport {
			return
		}
		if ff.Symbols[i].Exported && ff.Symbols[i].Name == stem && existingExportedIdx < 0 {
			existingExportedIdx = i
		}
	}
	if existingExportedIdx >= 0 {
		ff.Symbols[existingExportedIdx].IsDefaultExport = true
		return
	}
	ff.Symbols = append(ff.Symbols, SymbolDecl{
		Name:            stem,
		Kind:            "component",
		Exported:        true,
		IsDefaultExport: true,
		StartLine:       1,
		EndLine:         max(1, ff.LineCount),
	})
}

// extractSFCScriptBlock extracts `<script ...>...</script>` blocks from `.vue` / `.svelte` single-file
// components with exact 1:1 byte-offset & line/column preservation (non-script bytes replaced with spaces,
// keeping `\n` and `\r` verbatim) so AST parsing AND structural `--fix` byte spans match the original file!
func extractSFCScriptBlock(src []byte) ([]byte, Language) {
	s := string(src)
	low := asciiLowerString(s)
	lang := LangJavaScript
	out := make([]byte, len(src))
	for i, b := range src {
		if b == '\n' || b == '\r' {
			out[i] = b
		} else {
			out[i] = ' '
		}
	}
	pos := 0
	found := false
	prevEndLine := -1
	prevBodyEnd := -1
	for pos < len(s) {
		lt := strings.IndexByte(low[pos:], '<')
		if lt < 0 {
			break
		}
		idx := pos + lt
		// Skip HTML comments (`<!-- ... -->`) so commented-out `<script>` blocks are ignored.
		if strings.HasPrefix(low[idx:], "<!--") {
			endComment := strings.Index(low[idx+4:], "-->")
			if endComment < 0 {
				break
			}
			pos = idx + 4 + endComment + 3
			continue
		}
		if !strings.HasPrefix(low[idx:], "<script") {
			pos = idx + 1
			continue
		}
		// Ensure tag boundary (`<script>`, `<script `, `<script\t`, `<script\n`, `<script\r`, `<script/`)
		afterTag := idx + len("<script")
		if afterTag >= len(s) {
			break
		}
		ch := s[afterTag]
		if ch != '>' && ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r' && ch != '/' {
			pos = afterTag
			continue
		}
		gtIdx := findHTMLTagClose(s, afterTag)
		if gtIdx < 0 {
			break
		}
		// Skip self-closing `<script src="..." />` tags.
		trimmedBeforeGT := strings.TrimSpace(s[afterTag:gtIdx])
		if strings.HasSuffix(trimmedBeforeGT, "/") {
			pos = gtIdx + 1
			continue
		}
		tagHeader := low[idx : gtIdx+1]
		if strings.Contains(tagHeader, `lang="tsx"`) || strings.Contains(tagHeader, `lang='tsx'`) {
			lang = LangTSX
		} else if lang != LangTSX && (strings.Contains(tagHeader, `lang="ts"`) || strings.Contains(tagHeader, `lang='ts'`)) {
			lang = LangTypeScript
		}
		bodyStart := gtIdx + 1
		// Locate closing `</script...>` tag.
		closeRel := strings.Index(low[bodyStart:], "</script")
		if closeRel < 0 {
			break
		}
		bodyEnd := bodyStart + closeRel
		closeGT := findHTMLTagClose(s, bodyEnd+len("</script"))
		if closeGT < 0 {
			break
		}
		targetLine := strings.Count(s[:bodyStart], "\n") + 1
		if found && prevEndLine == targetLine && prevBodyEnd >= 0 && prevBodyEnd < bodyStart {
			// Two `<script>` blocks on the exact same line: insert `;` in the closing tag gap without shifting bytes!
			out[prevBodyEnd] = ';'
		}
		copy(out[bodyStart:bodyEnd], src[bodyStart:bodyEnd])
		prevEndLine = targetLine + strings.Count(s[bodyStart:bodyEnd], "\n")
		prevBodyEnd = bodyEnd
		found = true
		pos = closeGT + 1
	}
	if !found {
		return nil, lang
	}
	return out, lang
}

// extractSFCTemplateComponentRefs scans `<template>` in `.vue` (or markup outside `<script>`/`<style>` in `.svelte`)
// for `<PascalCase>` and `<kebab-case>` tags matching imported local bindings, emitting zero-noise `call` SymbolRefs.
func extractSFCTemplateComponentRefs(src []byte, isVue bool, facts *FileFacts) {
	if facts == nil || len(facts.Imports) == 0 || len(src) == 0 {
		return
	}
	importedByLower := make(map[string]string, len(facts.Imports)*2)
	for _, imp := range facts.Imports {
		for _, b := range imp.Bindings {
			if !b.IsReExport && b.LocalName != "" {
				importedByLower[strings.ToLower(b.LocalName)] = b.LocalName
			}
		}
	}
	if len(importedByLower) == 0 {
		return
	}
	s := string(src)
	low := asciiLowerString(s)
	var regions [][2]int
	if isVue {
		pos := 0
		for pos < len(s) {
			rel := strings.Index(low[pos:], "<template")
			if rel < 0 {
				break
			}
			start := pos + rel
			gt := findHTMLTagClose(s, start+len("<template"))
			if gt < 0 {
				break
			}
			endRel := strings.LastIndex(low[gt+1:], "</template")
			if endRel < 0 {
				break
			}
			regions = append(regions, [2]int{gt + 1, gt + 1 + endRel})
			break
		}
	} else {
		// Svelte: markup is anywhere outside `<script>...</script>` and `<style>...</style>`.
		regions = append(regions, [2]int{0, len(s)})
	}
	if len(regions) == 0 {
		return
	}
	seenRef := make(map[string]bool)
	for _, reg := range regions {
		pos := reg[0]
		end := reg[1]
		for pos < end {
			lt := strings.IndexByte(s[pos:end], '<')
			if lt < 0 {
				break
			}
			idx := pos + lt
			if strings.HasPrefix(low[idx:end], "<!--") {
				if cEnd := strings.Index(low[idx+4:end], "-->"); cEnd >= 0 {
					pos = idx + 4 + cEnd + 3
					continue
				}
				break
			}
			if !isVue {
				if strings.HasPrefix(low[idx:end], "<script") {
					if cEnd := strings.Index(low[idx:end], "</script"); cEnd >= 0 {
						if gt := findHTMLTagClose(s, idx+cEnd+len("</script")); gt >= 0 {
							pos = gt + 1
							continue
						}
					}
				} else if strings.HasPrefix(low[idx:end], "<style") {
					if cEnd := strings.Index(low[idx:end], "</style"); cEnd >= 0 {
						if gt := findHTMLTagClose(s, idx+cEnd+len("</style")); gt >= 0 {
							pos = gt + 1
							continue
						}
					}
				}
			}
			j := idx + 1
			if j >= end || s[j] == '/' || s[j] == '!' {
				pos = j + 1
				continue
			}
			tagStart := j
			for j < end {
				c := s[j]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
					j++
				} else {
					break
				}
			}
			tag := s[tagStart:j]
			pos = j
			if tag == "" {
				continue
			}
			qual := ""
			lookup := tag
			if dot := strings.IndexByte(tag, '.'); dot > 0 && dot+1 < len(tag) {
				qual = tag[:dot]
				lookup = tag[dot+1:]
				if localQ, ok := importedByLower[strings.ToLower(qual)]; ok {
					key := localQ + "." + lookup
					if !seenRef[key] {
						seenRef[key] = true
						ln := strings.Count(s[:idx], "\n") + 1
						facts.Refs = append(facts.Refs, SymbolRef{
							Name:            lookup,
							Qualifier:       localQ,
							Kind:            "call",
							EnclosingSymIdx: -1,
							Line:            ln,
							HasSpread:       true, // Vue/Svelte component tags are not positional call args!
						})
					}
				}
				continue
			}
			// Match either `<PascalCase>` or `<kebab-case>` -> normalized lowercase without `-`
			normTag := strings.ToLower(strings.ReplaceAll(lookup, "-", ""))
			if localName, ok := importedByLower[normTag]; ok && (tag[0] >= 'A' && tag[0] <= 'Z' || strings.ContainsRune(tag, '-')) {
				if !seenRef[localName] {
					seenRef[localName] = true
					ln := strings.Count(s[:idx], "\n") + 1
					facts.Refs = append(facts.Refs, SymbolRef{
						Name:            localName,
						Kind:            "call",
						EnclosingSymIdx: -1,
						Line:            ln,
						HasSpread:       true, // Vue/Svelte component tags are not positional call args!
					})
				}
			}
		}
	}
}

// parsePrismaFile extracts `model X { ... @@map("table_name") }` tables and columns from `schema.prisma`
// in pure Go without any extra tree-sitter grammar.
func parsePrismaFile(path string, src []byte) (*FileFacts, error) {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          LangSQL,
		LineCount:     strings.Count(text, "\n") + 1,
		DeclaredConst: make(map[string]bool),
	}
	extractLineDirectives(text, facts)
	lines := strings.Split(text, "\n")
	var curModel *TableDecl
	braceDepth := 0
	for i, raw := range lines {
		line := raw
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if curModel == nil {
			if strings.HasPrefix(trimmed, "model ") {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 {
					name := strings.TrimSuffix(fields[1], "{")
					if name != "" {
						curModel = &TableDecl{Name: strings.ToLower(name), Line: i + 1}
						braceDepth = strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
						if braceDepth <= 0 && strings.Contains(trimmed, "}") {
							facts.Tables = append(facts.Tables, *curModel)
							curModel = nil
						}
					}
				}
			}
			continue
		}
		braceDepth += strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		if strings.HasPrefix(trimmed, "@@map(") {
			if inner, ok := extractBalancedParens(trimmed[len("@@map"):]); ok {
				s := strings.TrimSpace(inner)
				if after, hasName := strings.CutPrefix(s, "name:"); hasName {
					s = strings.TrimSpace(after)
				}
				mapped := strings.ToLower(strings.Trim(s, `"'`))
				if mapped != "" {
					curModel.Name = mapped
				}
			}
		} else if !strings.HasPrefix(trimmed, "@@") && !strings.HasPrefix(trimmed, "}") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				colName := fields[0]
				colType := fields[1]
				if len(colName) > 0 && ((colName[0] >= 'a' && colName[0] <= 'z') || (colName[0] >= 'A' && colName[0] <= 'Z')) {
					curModel.Columns = append(curModel.Columns, colName+" "+colType)
				}
			}
		}
		if braceDepth <= 0 {
			facts.Tables = append(facts.Tables, *curModel)
			curModel = nil
		}
	}
	if curModel != nil {
		facts.Tables = append(facts.Tables, *curModel)
	}
	return facts, nil
}

// extractLineDirectives extracts `loup:allow` directives strictly from language-appropriate comments
// (`#` ONLY for hash-comment langs, `--` ONLY for SQL/Lua/Haskell, `//` for C-style) while skipping string literals!
func extractLineDirectives(src string, facts *FileFacts) {
	if !strings.Contains(src, "loup:allow") {
		return
	}
	lineNum := 0
	for line := range strings.SplitSeq(src, "\n") {
		lineNum++
		commentText := findLineCommentTail(facts.Lang, line)
		if commentText == "" {
			continue
		}
		if m := allowDirectiveRe.FindStringSubmatch(commentText); m != nil {
			ruleID := strings.TrimRight(strings.ToUpper(m[1]), ":")
			if ruleID == "" {
				continue
			}
			reason := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m[2]), ":"))
			facts.Directives = append(facts.Directives, Directive{
				Kind:   "allow",
				RuleID: ruleID,
				Reason: reason,
				Line:   lineNum,
			})
		}
	}
}

func findLineCommentTail(lang Language, line string) string {
	l := strings.ToLower(string(lang))
	allowHash := l == "" || l == "python" || l == "ruby" || l == "bash" || l == "sh" || l == "yaml" || l == "toml" || l == "elixir" || l == "perl" || l == "r"
	allowDash := l == "" || l == "sql" || l == "lua" || l == "haskell" || l == "elm"
	allowSlash := l == "" || (!allowHash && !allowDash)

	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(line) && inQuote != '`' {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '`' || (c == '\'' && !(l == "rust" && isRustLifetimePos(line, i))) {
			inQuote = c
			continue
		}
		if allowSlash && c == '/' && i+1 < len(line) && line[i+1] == '/' {
			return line[i:]
		}
		if allowDash && c == '-' && i+1 < len(line) && line[i+1] == '-' {
			return line[i:]
		}
		if allowHash && c == '#' {
			return line[i:]
		}
	}
	return ""
}

// parseSQLFile extracts SQL tables, columns, and `loup:allow` directives in pure Go
// without embedding a tree-sitter SQL grammar.
func parseSQLFile(path string, src []byte) (*FileFacts, error) {
	text := string(src)
	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          LangSQL,
		LineCount:     strings.Count(text, "\n") + 1,
		DeclaredConst: make(map[string]bool),
	}
	extractLineDirectives(text, facts)
	facts.Tables = extractSQLTablesAndColumns(src)
	return facts, nil
}

func firstLineTrimmed(s string) string {
	if idx := strings.IndexByte(s, '{'); idx > 0 {
		s = s[:idx]
	}
	collapsed := strings.Join(strings.Fields(s), " ")
	if len(collapsed) > 240 {
		collapsed = collapsed[:240]
	}
	return collapsed
}

func splitTopLevelArgs(inner string) []string {
	var args []string
	depth := 0
	inQuote := byte(0)
	start := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(inner) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				args = append(args, strings.TrimSpace(inner[start:i]))
				start = i + 1
			}
		}
	}
	if start < len(inner) {
		args = append(args, strings.TrimSpace(inner[start:]))
	}
	return args
}
