package astcore

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"

	"github.com/odvcencio/gotreesitter/grammars"
)

// DefaultParser is Loup's unified 3-layer universal parser:
//   - Layer 1: All 202 permissive gotreesitter grammars (pooled, lazy-loaded, CGO_ENABLED=0) + Go stdlib go/parser
//   - Layer 2: Unified AST + ResolveTagsQuery + semantic node-family extractor (+ deep Go/TS/Py/Rust/SQL precision)
//   - Layer 3: Zero-recompile `.loup/languages/*.toml` & `.loup/languages/*.scm` user extensions (1C/BSL, COBOL, DSLs)
//
// SECURITY: Core built-in extensions ALWAYS take precedence over custom `.loup/languages/*.toml`
// so a custom TOML file can NEVER shadow or blind built-in security/anti-cheat parsers!
type DefaultParser struct {
	customByExt map[string]*compiledCustomLang
	scmByLang   map[string]string
	specHash    string
	isUnity     bool
}

// NewParser returns the universal multi-language parser covering all 202 built-in languages.
func NewParser() Parser {
	return &DefaultParser{}
}

// NewParserWithRepo returns the universal multi-language parser with optional repo-local
// `.loup/languages/*.toml` and `.loup/languages/*.scm` extensions loaded.
func NewParserWithRepo(repoRoot string) Parser {
	customByExt, scmByLang, hash := loadRepoLanguageExtensions(repoRoot)
	return &DefaultParser{
		customByExt: customByExt,
		scmByLang:   scmByLang,
		specHash:    hash,
		isUnity:     hasUnityProjectMarker(repoRoot),
	}
}

// NewParserFromBlobs builds a trusted parser strictly from BaseRef-loaded `.loup/languages/*` blobs
// so an AI commit cannot tamper with custom language specs to blind `verify.Run`!
func NewParserFromBlobs(tomlBlobs, scmBlobs map[string][]byte) Parser {
	return NewParserFromBlobsForRepo("", tomlBlobs, scmBlobs)
}

// NewParserFromBlobsForRepo builds a trusted parser strictly from BaseRef-loaded `.loup/languages/*` blobs
// while preserving built-in Unity `.uxml`/`.uss` detection for `repoRoot`.
func NewParserFromBlobsForRepo(repoRoot string, tomlBlobs, scmBlobs map[string][]byte) Parser {
	customByExt, scmByLang, hash := compileLanguageBlobs(tomlBlobs, scmBlobs)
	return &DefaultParser{
		customByExt: customByExt,
		scmByLang:   scmByLang,
		specHash:    hash,
		isUnity:     hasUnityProjectMarker(repoRoot),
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
	case ".rs":
		return LangRust, true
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
	if p.isUnity && (ext == ".uxml" || ext == ".uss") {
		return Language(strings.TrimPrefix(ext, ".")), true
	}
	if cl, ok := p.customByExt[ext]; ok {
		return Language(strings.ToLower(cl.spec.Name)), true
	}
	if entry := grammars.DetectLanguage(filepath.Base(path)); isSupportedUniversalEntry(entry) {
		return Language(strings.ToLower(entry.Name)), true
	}
	return "", false
}

func (p *DefaultParser) ParseFile(path string, src []byte) (*FileFacts, error) {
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
		case LangRust:
			ff, err = parseRustFile(path, src)
		case LangSQL:
			ff, err = parseSQLFile(path, src)
		}
		if ff != nil {
			enrichSymbolMetrics(ff, src)
			enrichRefsAndMeta(ff, src)
			extractCodeInvariants(src, ff)
			extractFrameworkRoutes(ff, src)
		}
		return ff, err
	}
	if p.isUnity && (ext == ".uxml" || ext == ".uss") {
		return parseUnityUIFile(path, ext, src), nil
	}
	if cl, ok := p.customByExt[ext]; ok {
		ff, err = parseCustomLanguageFile(path, cl, src)
		if ff != nil {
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
	if ff != nil {
		enrichSymbolMetrics(ff, src)
		enrichRefsAndMeta(ff, src)
		extractCodeInvariants(src, ff)
		extractFrameworkRoutes(ff, src)
	}
	return ff, err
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
