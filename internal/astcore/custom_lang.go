package astcore

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/seaG7/Loup/internal/model"
)

const CustomLangsDir = ".loup/languages"

// CustomLanguageSpec defines a zero-recompile declarative parser for languages outside
// the 202 built-in gotreesitter grammars (e.g., 1C/BSL, COBOL, ABAP, internal DSLs).
type CustomLanguageSpec struct {
	Name            string             `toml:"name"`
	Extensions      []string           `toml:"extensions"`
	LineComments    []string           `toml:"line_comments"`
	BlockOpen       []string           `toml:"block_open"`
	BlockClose      []string           `toml:"block_close"`
	CaseInsensitive bool               `toml:"case_insensitive"`
	Symbols         []CustomSymbolRule `toml:"symbols"`
	Imports         []CustomImportRule `toml:"imports"`
	Tests           []CustomTestRule   `toml:"tests"`
}

type CustomSymbolRule struct {
	Kind          string `toml:"kind"`
	Pattern       string `toml:"pattern"`
	ExportPattern string `toml:"export_pattern"`
}

type CustomImportRule struct {
	Pattern string `toml:"pattern"`
}

type CustomTestRule struct {
	Pattern       string `toml:"pattern"`
	SkipPattern   string `toml:"skip_pattern"`
	AssertPattern string `toml:"assert_pattern"`
}

type compiledCustomLang struct {
	spec       CustomLanguageSpec
	symbols    []compiledSymRule
	imports    []*regexp.Regexp
	tests      []compiledTestRule
	blockOpen  map[string]bool
	blockClose map[string]bool
}

type compiledSymRule struct {
	kind   string
	re     *regexp.Regexp
	export *regexp.Regexp
}

type compiledTestRule struct {
	re     *regexp.Regexp
	skip   *regexp.Regexp
	assert *regexp.Regexp
}

// loadRepoLanguageExtensions loads optional `.loup/languages/*.toml` and `.loup/languages/*.scm`.
func loadRepoLanguageExtensions(repoRoot string) (map[string]*compiledCustomLang, map[string]string, string) {
	if repoRoot == "" {
		return nil, nil, ""
	}
	dir := filepath.Join(repoRoot, filepath.FromSlash(CustomLangsDir))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, ""
	}

	tomlBlobs := make(map[string][]byte)
	scmBlobs := make(map[string][]byte)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		lower := strings.ToLower(name)
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if strings.HasSuffix(lower, ".scm") {
			scmBlobs[name] = raw
		} else if strings.HasSuffix(lower, ".toml") {
			tomlBlobs[name] = raw
		}
	}
	return compileLanguageBlobs(tomlBlobs, scmBlobs)
}

func compileLanguageBlobs(tomlBlobs, scmBlobs map[string][]byte) (map[string]*compiledCustomLang, map[string]string, string) {
	byExt := make(map[string]*compiledCustomLang)
	scmByLang := make(map[string]string)

	for name, raw := range scmBlobs {
		langKey := strings.TrimSuffix(strings.ToLower(filepath.Base(name)), ".scm")
		scmByLang[langKey] = string(raw)
	}
	for _, raw := range tomlBlobs {
		var spec CustomLanguageSpec
		if err := toml.Unmarshal(raw, &spec); err != nil || spec.Name == "" || len(spec.Extensions) == 0 {
			continue
		}
		compiled := compileCustomLang(spec)
		for _, ext := range spec.Extensions {
			ext = strings.ToLower(strings.TrimSpace(ext))
			if ext != "" {
				if !strings.HasPrefix(ext, ".") {
					ext = "." + ext
				}
				byExt[ext] = compiled
			}
		}
	}
	return byExt, scmByLang, computeSpecHash(tomlBlobs, scmBlobs)
}

func compileCustomLang(spec CustomLanguageSpec) *compiledCustomLang {
	cl := &compiledCustomLang{
		spec:       spec,
		blockOpen:  make(map[string]bool, len(spec.BlockOpen)),
		blockClose: make(map[string]bool, len(spec.BlockClose)),
	}
	norm := func(s string) string {
		if spec.CaseInsensitive {
			return strings.ToLower(s)
		}
		return s
	}
	for _, kw := range spec.BlockOpen {
		cl.blockOpen[norm(kw)] = true
	}
	for _, kw := range spec.BlockClose {
		cl.blockClose[norm(kw)] = true
	}
	for _, sr := range spec.Symbols {
		re, err := regexp.Compile(sr.Pattern)
		if err != nil {
			continue
		}
		var exp *regexp.Regexp
		if sr.ExportPattern != "" {
			exp, _ = regexp.Compile(sr.ExportPattern)
		}
		cl.symbols = append(cl.symbols, compiledSymRule{kind: sr.Kind, re: re, export: exp})
	}
	for _, ir := range spec.Imports {
		if re, err := regexp.Compile(ir.Pattern); err == nil {
			cl.imports = append(cl.imports, re)
		}
	}
	for _, tr := range spec.Tests {
		re, err := regexp.Compile(tr.Pattern)
		if err != nil {
			continue
		}
		var sk, as *regexp.Regexp
		if tr.SkipPattern != "" {
			sk, _ = regexp.Compile(tr.SkipPattern)
		}
		if tr.AssertPattern != "" {
			as, _ = regexp.Compile(tr.AssertPattern)
		}
		cl.tests = append(cl.tests, compiledTestRule{re: re, skip: sk, assert: as})
	}
	return cl
}

// parseCustomLanguageFile runs the deterministic Spacegrep/Optlib structural parser for any
// `.loup/languages/<lang>.toml` definition (e.g. 1C/BSL, COBOL, ABAP, custom DSLs).
func parseCustomLanguageFile(path string, cl *compiledCustomLang, src []byte) (*FileFacts, error) {
	lines := strings.Split(string(src), "\n")
	facts := &FileFacts{
		SchemaVersion: model.CacheSchemaVersion,
		Path:          filepath.ToSlash(path),
		Lang:          Language(strings.ToLower(cl.spec.Name)),
		LineCount:     bytes.Count(src, []byte{'\n'}) + 1,
		DeclaredConst: make(map[string]bool),
	}

	extractLineDirectives(string(src), facts)

	// String-aware line comment stripper (preserves `"https://example.com"` inside string literals!).
	stripComment := func(line string) string {
		if len(cl.spec.LineComments) == 0 {
			return line
		}
		inQuote := byte(0)
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if inQuote != 0 {
				if ch == '\\' && i+1 < len(line) {
					i++
					continue
				}
				if ch == inQuote {
					inQuote = 0
				}
				continue
			}
			if ch == '"' || ch == '\'' {
				inQuote = ch
				continue
			}
			for _, c := range cl.spec.LineComments {
				if c != "" && strings.HasPrefix(line[i:], c) {
					return line[:i]
				}
			}
		}
		return line
	}

	stripBodyComments := func(startIdx, endLine int) string {
		limit := min(endLine, len(lines))
		stripped := make([]string, 0, limit-startIdx)
		for j := startIdx; j < limit; j++ {
			stripped = append(stripped, stripComment(lines[j]))
		}
		return strings.Join(stripped, "\n")
	}

	findBlockEnd := func(startIdx int) int {
		if len(cl.blockOpen) == 0 || len(cl.blockClose) == 0 {
			depth := 0
			opened := false
			for j := startIdx; j < len(lines); j++ {
				code := stripComment(lines[j])
				for _, ch := range code {
					if ch == '{' {
						depth++
						opened = true
					} else if ch == '}' {
						depth--
					}
				}
				if opened && depth <= 0 {
					return j + 1
				}
			}
			return startIdx + 1
		}
		// Start depth at 1 on the declaration line so prefixes like `Асинх Процедура` or `public function` never truncate early!
		depth := 1
		for j := startIdx + 1; j < len(lines); j++ {
			code := strings.TrimSpace(stripComment(lines[j]))
			if code == "" {
				continue
			}
			firstTok := code
			if idx := strings.IndexAny(firstTok, " \t(;"); idx > 0 {
				firstTok = firstTok[:idx]
			}
			if cl.spec.CaseInsensitive {
				firstTok = strings.ToLower(firstTok)
			}
			if cl.blockOpen[firstTok] {
				depth++
			}
			if cl.blockClose[firstTok] {
				depth--
				if depth <= 0 {
					return j + 1
				}
			}
		}
		return len(lines)
	}

	for i, rawLine := range lines {
		lineNum := i + 1
		code := stripComment(rawLine)
		if strings.TrimSpace(code) == "" {
			continue
		}

		for _, ir := range cl.imports {
			if m := ir.FindStringSubmatch(code); len(m) >= 2 {
				facts.Imports = append(facts.Imports, ImportSpec{Target: strings.TrimSpace(m[1]), Line: lineNum})
			}
		}

		for _, sr := range cl.symbols {
			if m := sr.re.FindStringSubmatch(code); len(m) >= 2 {
				endLine := findBlockEnd(i)
				body := strings.Join(lines[i:min(endLine, len(lines))], "\n")
				exported := true
				if sr.export != nil {
					exported = sr.export.MatchString(code)
				}
				sym := SymbolDecl{
					Name:      strings.TrimSpace(m[1]),
					Kind:      sr.kind,
					Exported:  exported,
					Signature: strings.TrimSpace(code),
					StartLine: lineNum,
					EndLine:   endLine,
					LineCount: max(1, endLine-lineNum+1),
				}
				if sym.LineCount >= 5 {
					if IsTestFile(facts.Path) {
						sym.BodySig, sym.HasBodySig = ComputeMinHash(body)
					} else {
						sym.BodySig, sym.HasBodySig = ComputeProdMinHashForLang(body, facts.Lang)
					}
				}
				facts.Symbols = append(facts.Symbols, sym)
				break
			}
		}

		for _, tr := range cl.tests {
			if m := tr.re.FindStringSubmatch(code); len(m) >= 2 {
				endLine := findBlockEnd(i)
				// Match skip/assert strictly on comment-stripped body (prevents `// AssertEquals(1,1)` spoofing!).
				cleanBody := stripBodyComments(i, endLine)
				tc := TestCaseAST{
					Name:      strings.TrimSpace(m[1]),
					StartLine: lineNum,
					EndLine:   endLine,
				}
				tc.BodySig, _ = ComputeMinHash(cleanBody)
				if tr.skip != nil && tr.skip.MatchString(cleanBody) {
					tc.HasUncondSkip = true
				}
				if tr.assert != nil {
					matches := tr.assert.FindAllString(cleanBody, -1)
					tc.AssertCount = len(matches)
					if tc.AssertCount > 0 {
						tc.MaxStrength = StrengthL3
					}
				}
				facts.Tests = append(facts.Tests, tc)
				break
			}
		}
	}
	return facts, nil
}
