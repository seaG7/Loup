package astcore

import (
	"path/filepath"
	"strings"

	gts "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars"
)

// ParsedCST holds a single pooled gotreesitter parse tree for a source file.
// Callers MUST invoke Release() (typically via defer) when done so native/pooled resources are freed.
type ParsedCST struct {
	Path    string
	LangKey string
	Lang    *gts.Language
	Tree    *gts.Tree
	Src     []byte
}

// Release frees the underlying gotreesitter tree cleanly and idempotently.
func (c *ParsedCST) Release() {
	if c == nil || c.Tree == nil {
		return
	}
	c.Tree.Release()
	c.Tree = nil
}

// ParseCST parses `src` once using astcore's per-language pooled gotreesitter parser.
// Supports Core-3 files plus `.vue`/`.svelte` single-file components (via `<script>` extraction).
// Returns nil if no grammar supports `relPath` or parsing fails.
func ParseCST(relPath string, src []byte) *ParsedCST {
	if len(src) == 0 {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	parseSrc := src
	var langKey string
	var tsLang *gts.Language
	var tokenFactory func([]byte, *gts.Language) gts.TokenSource
	if ext == ".vue" || ext == ".svelte" {
		scriptSrc, scriptLang := extractSFCScriptBlock(src)
		if len(scriptSrc) == 0 {
			return nil
		}
		parseSrc = scriptSrc
		switch scriptLang {
		case LangTypeScript:
			langKey, tsLang = "typescript", grammars.TypescriptLanguage()
		case LangTSX:
			langKey, tsLang = "tsx", grammars.TsxLanguage()
		default:
			langKey, tsLang = "tsx", grammars.TsxLanguage()
		}
	} else {
		langKey, tsLang, tokenFactory = resolveCSTGrammar(relPath)
	}
	if tsLang == nil {
		return nil
	}
	tree, err := parsePooled(langKey, tsLang, tokenFactory, parseSrc)
	if err != nil || tree == nil || tree.RootNode() == nil {
		if tree != nil {
			tree.Release()
		}
		return nil
	}
	return &ParsedCST{
		Path:    filepath.ToSlash(relPath),
		LangKey: langKey,
		Lang:    tsLang,
		Tree:    tree,
		Src:     parseSrc,
	}
}

func resolveCSTGrammar(relPath string) (string, *gts.Language, func([]byte, *gts.Language) gts.TokenSource) {
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".go":
		return "go", grammars.GoLanguage(), nil
	case ".ts", ".mts", ".cts":
		return "typescript", grammars.TypescriptLanguage(), nil
	case ".tsx":
		return "tsx", grammars.TsxLanguage(), nil
	case ".js", ".jsx", ".mjs", ".cjs":
		return "tsx", grammars.TsxLanguage(), nil
	case ".py", ".pyi":
		return "python", grammars.PythonLanguage(), nil
	default:
		return "", nil, nil
	}
}
