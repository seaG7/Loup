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
	case ".rs":
		return LangRust, true
	case ".sql":
		return LangSQL, true
	default:
		return "", false
	}
}

func (p *DefaultParser) Supports(path string) (Language, bool) {
	ext := strings.ToLower(filepath.Ext(path))
	// Core built-in deep parsers NEVER get shadowed by custom TOML!
	if lang, ok := coreBuiltinLang(ext); ok {
		return lang, true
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
		}
		return ff, err
	}
	if cl, ok := p.customByExt[ext]; ok {
		ff, err = parseCustomLanguageFile(path, cl, src)
		if ff != nil {
			enrichSymbolMetrics(ff, src)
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
	}
	return ff, err
}
