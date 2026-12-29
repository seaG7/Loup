package astcore

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"

	"github.com/odvcencio/gotreesitter/grammars"
	"github.com/seaG7/Loup/internal/model"
)

// DefaultParser is Loup's unified parser:
//   - Core-3 native AST/graph/anti-cheat: Go (go/parser), TypeScript/JavaScript/TSX (+ zero-grammar .vue/.svelte), Python
//   - Pure-Go SQL migration table extractor (zero tree-sitter SQL grammar)
//   - Declarative `.loup/languages/*.toml` & `.loup/languages/*.scm` user extensions
//   - Optional universal gotreesitter fallback when built with extra grammars
//
// SECURITY: Core built-in extensions ALWAYS take precedence over custom `.loup/languages/*.toml`
// so a custom TOML file can NEVER shadow or blind built-in security/anti-cheat parsers!
type DefaultParser struct {
	customByExt map[string]*compiledCustomLang
	scmByLang   map[string]string
	specHash    string
}

// NewParser returns the default multi-language parser.
func NewParser() Parser {
	return &DefaultParser{}
}

// NewParserWithRepo returns the parser with optional repo-local
// `.loup/languages/*.toml` and `.loup/languages/*.scm` extensions loaded.
func NewParserWithRepo(repoRoot string) Parser {
	customByExt, scmByLang, hash := loadRepoLanguageExtensions(repoRoot)
	return &DefaultParser{
		customByExt: customByExt,
		scmByLang:   scmByLang,
		specHash:    hash,
	}
}

// NewParserFromBlobs builds a trusted parser strictly from BaseRef-loaded `.loup/languages/*` blobs
// so an AI commit cannot tamper with custom language specs to blind `verify.Run`!
func NewParserFromBlobs(tomlBlobs, scmBlobs map[string][]byte) Parser {
	customByExt, scmByLang, hash := compileLanguageBlobs(tomlBlobs, scmBlobs)
	return &DefaultParser{
		customByExt: customByExt,
		scmByLang:   scmByLang,
		specHash:    hash,
	}
}

// SpecFingerprint returns a deterministic hash of loaded `.loup/languages/*` specs for cache invalidation.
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

func computeSpecHash(tomlBlobs, scmBlobs map[string][]byte) string {
	if len(tomlBlobs) == 0 && len(scmBlobs) == 0 {
		return ""
	}
	h := sha256.New()
	writeMap := func(tag string, m map[string][]byte) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			_, _ = h.Write([]byte(tag + ":" + k + "\x00"))
			_, _ = h.Write(m[k])
			_, _ = h.Write([]byte{0})
		}
	}
	writeMap("toml", tomlBlobs)
	writeMap("scm", scmBlobs)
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
	if cl, ok := p.customByExt[ext]; ok {
		return Language(strings.ToLower(cl.spec.Name)), true
	}
	if entry := grammars.DetectLanguage(filepath.Base(path)); isSupportedUniversalEntry(entry) {
		return Language(strings.ToLower(entry.Name)), true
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
			ff, err = parseGoFile(path, src)
		case LangTypeScript, LangTSX, LangJavaScript, LangPython:
			ff, err = parseTreeSitterFile(path, lang, src)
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
		scriptSrc, scriptLang := extractSFCScriptBlock(src)
		if len(scriptSrc) == 0 {
			return &FileFacts{
				SchemaVersion: model.CacheSchemaVersion,
				Path:          filepath.ToSlash(path),
				Lang:          scriptLang,
				LineCount:     strings.Count(string(src), "\n") + 1,
				DeclaredConst: make(map[string]bool),
			}, nil
		}
		ff, err = parseTreeSitterFile(path, scriptLang, scriptSrc)
		if ff != nil {
			ff.LineCount = strings.Count(string(src), "\n") + 1
			if !light {
				enrichSymbolMetrics(ff, scriptSrc)
				enrichRefsAndMeta(ff, scriptSrc)
				extractCodeInvariants(src, ff)
				extractFrameworkRoutes(ff, scriptSrc)
			}
		}
		return ff, err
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
	entry := grammars.DetectLanguage(filepath.Base(path))
	if !isSupportedUniversalEntry(entry) {
		return nil, nil
	}
	scm := p.scmByLang[strings.ToLower(entry.Name)]
	ff, err = parseUniversalTreeSitterFile(path, entry, src, scm)
	if ff != nil && !light {
		enrichSymbolMetrics(ff, src)
		enrichRefsAndMeta(ff, src)
		extractCodeInvariants(src, ff)
		extractFrameworkRoutes(ff, src)
	}
	return ff, err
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

// extractSFCScriptBlock extracts `<script ...>...</script>` blocks from `.vue` / `.svelte` single-file
// components with exact 1-based line-offset padding so existing TS/JS AST parsing works with 0 extra grammar weight!
func extractSFCScriptBlock(src []byte) ([]byte, Language) {
	s := string(src)
	low := asciiLowerString(s)
	lang := LangJavaScript
	var out strings.Builder
	curLine := 1
	pos := 0
	found := false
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
		if found && curLine == targetLine {
			// Two `<script>` blocks on the exact same line: separate statements without shifting line numbers!
			out.WriteString("; ")
		} else {
			for curLine < targetLine {
				out.WriteByte('\n')
				curLine++
			}
		}
		body := s[bodyStart:bodyEnd]
		out.WriteString(body)
		curLine += strings.Count(body, "\n")
		found = true
		pos = closeGT + 1
	}
	if !found {
		return nil, lang
	}
	return []byte(out.String()), lang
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
