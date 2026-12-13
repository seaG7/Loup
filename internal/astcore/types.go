package astcore

import (
	"path/filepath"
	"strings"
)

// Language identifies a supported source language.
type Language string

const (
	LangGo         Language = "go"
	LangTypeScript Language = "ts"
	LangTSX        Language = "tsx"
	LangJavaScript Language = "js"
	LangPython     Language = "python"
	LangRust       Language = "rust"
	LangSQL        Language = "sql"
	LangMarkdown   Language = "markdown"
)

// AssertStrength models ASDM v2.1 assertion strength levels.
type AssertStrength uint8

const (
	StrengthL0      AssertStrength = 0 // zero assertions
	StrengthL1      AssertStrength = 1 // NoError / panic-free only
	StrengthL2      AssertStrength = 2 // NotNil / Defined / Truthy
	StrengthL3      AssertStrength = 3 // Contains / Greater / MatchObject / errors.Is
	StrengthL4      AssertStrength = 4 // Exact Equal / cmp.Diff / stdlib t.Errorf / raises(match=...)
	StrengthUnknown AssertStrength = 9 // external matcher/golden/property helper (never treated as L0!)
)

// MinHashSig is a 16-lane MinHash fingerprint over normalized 3-gram shingles.
type MinHashSig [16]uint64

// ErrorSpan marks a syntax ERROR subtree (Node-level Error Containment).
type ErrorSpan struct {
	StartLine int `cbor:"1,keyasint"`
	EndLine   int `cbor:"2,keyasint"`
}

// ImportSpec represents a single import statement.
type ImportSpec struct {
	Target string `cbor:"1,keyasint"`
	Alias  string `cbor:"2,keyasint,omitempty"`
	Line   int    `cbor:"3,keyasint"`
}

// CallSite records a single function or qualified package call with argument count and spread info.
type CallSite struct {
	Qualifier string `cbor:"1,keyasint,omitempty"` // e.g. "auth" in auth.Verify(x)
	Callee    string `cbor:"2,keyasint"`           // e.g. "Verify"
	ArgCount  int    `cbor:"3,keyasint"`
	HasSpread bool   `cbor:"4,keyasint,omitempty"` // true for ..., *args, **kwargs, or nested call forwarding f(g())
	Line      int    `cbor:"5,keyasint"`
}

// SymbolDecl represents a declared function, method, class, or exported type/const.
type SymbolDecl struct {
	Name       string     `cbor:"1,keyasint"`
	Kind       string     `cbor:"2,keyasint"` // func | method | type | class | var | const
	Exported   bool       `cbor:"3,keyasint"`
	Signature  string     `cbor:"4,keyasint,omitempty"`
	StartLine  int        `cbor:"5,keyasint"`
	EndLine    int        `cbor:"6,keyasint"`
	LineCount  int        `cbor:"7,keyasint"`
	BodySig    MinHashSig `cbor:"8,keyasint"`
	HasBodySig bool       `cbor:"9,keyasint"`
	Calls      []string   `cbor:"10,keyasint,omitempty"`
	// For test helpers (testutil/conftest): counts of hard-fail calls (t.Fatal/t.Error/assert/raise).
	HelperFailCalls     int        `cbor:"11,keyasint,omitempty"`
	MinArgs             int        `cbor:"12,keyasint,omitempty"`
	MaxArgs             int        `cbor:"13,keyasint,omitempty"` // -1 means variadic / unbounded
	HasArity            bool       `cbor:"14,keyasint,omitempty"`
	CallSites           []CallSite `cbor:"15,keyasint,omitempty"`
	CognitiveComplexity int        `cbor:"16,keyasint,omitempty"`
	MaxNesting          int        `cbor:"17,keyasint,omitempty"`
}

// TestCaseAST captures a single test function or table-driven/parametrized subcase.
type TestCaseAST struct {
	Name             string         `cbor:"1,keyasint"`
	StartLine        int            `cbor:"2,keyasint"`
	EndLine          int            `cbor:"3,keyasint"`
	SubcaseCount     int            `cbor:"4,keyasint"` // >0 for table-driven / parametrize / test.each
	SubcaseNames     []string       `cbor:"5,keyasint,omitempty"`
	MaxStrength      AssertStrength `cbor:"6,keyasint"`
	AssertCount      int            `cbor:"7,keyasint"`
	HasUnknownAssert bool           `cbor:"8,keyasint"`
	BodySig          MinHashSig     `cbor:"9,keyasint"`
	Calls            []string       `cbor:"10,keyasint,omitempty"`
	HasOnly          bool           `cbor:"11,keyasint"`
	HasUncondSkip    bool           `cbor:"12,keyasint"`
	HasEarlyReturn   bool           `cbor:"13,keyasint"` // top-level return before first assert
	HasSwallowed     bool           `cbor:"14,keyasint"` // assert inside try/catch{} or recover() without fail
	HasEqualityCheat bool           `cbor:"15,keyasint"` // x == x (excluding .not & *Eq* tests)
	Literals         []string       `cbor:"16,keyasint,omitempty"`
}

// ProdBranchLiteral captures a literal compared inside an if/switch/match condition in prod code.
type ProdBranchLiteral struct {
	Value string `cbor:"1,keyasint"`
	Line  int    `cbor:"2,keyasint"`
}

// SecuritySignal captures deterministic AST-level anti-cheat or prod reward-hacking signals.
type SecuritySignal struct {
	Kind     string `cbor:"1,keyasint"` // sut_mocked | env_test_branch | auth_tls_downgrade | client_secret_env
	Line     int    `cbor:"2,keyasint"`
	Detail   string `cbor:"3,keyasint"`
	Target   string `cbor:"4,keyasint,omitempty"`
	Severity string `cbor:"5,keyasint,omitempty"` // optional hint ("blocker" | "advisory")
}

// Directive captures inline `// loup:allow <RULE_ID> <reason>` comments.
type Directive struct {
	Kind   string `cbor:"1,keyasint"` // allow
	RuleID string `cbor:"2,keyasint"`
	Reason string `cbor:"3,keyasint"`
	Line   int    `cbor:"4,keyasint"`
}

// RouteDecl represents a statically detected HTTP/CLI endpoint.
type RouteDecl struct {
	Method  string `cbor:"1,keyasint"`
	Path    string `cbor:"2,keyasint"`
	Handler string `cbor:"3,keyasint,omitempty"`
	Line    int    `cbor:"4,keyasint"`
}

// TableDecl represents a statically detected SQL/ORM table definition.
type TableDecl struct {
	Name    string   `cbor:"1,keyasint"`
	Columns []string `cbor:"2,keyasint,omitempty"`
	Line    int      `cbor:"3,keyasint"`
}

// FileFacts is the unified, parser-agnostic result of analyzing a source file.
type FileFacts struct {
	SchemaVersion int                 `cbor:"1,keyasint"`
	Path          string              `cbor:"2,keyasint"`
	Lang          Language            `cbor:"3,keyasint"`
	BlobOID       string              `cbor:"4,keyasint,omitempty"`
	LineCount     int                 `cbor:"5,keyasint"`
	Package       string              `cbor:"6,keyasint,omitempty"`
	ErrorSpans    []ErrorSpan         `cbor:"7,keyasint,omitempty"`
	Imports       []ImportSpec        `cbor:"8,keyasint,omitempty"`
	Symbols       []SymbolDecl        `cbor:"9,keyasint,omitempty"`
	Routes        []RouteDecl         `cbor:"10,keyasint,omitempty"`
	Tables        []TableDecl         `cbor:"16,keyasint,omitempty"`
	Tests         []TestCaseAST       `cbor:"11,keyasint,omitempty"`
	ProdBranches  []ProdBranchLiteral `cbor:"12,keyasint,omitempty"`
	Signals       []SecuritySignal    `cbor:"13,keyasint,omitempty"`
	Directives    []Directive         `cbor:"14,keyasint,omitempty"`
	DeclaredConst map[string]bool     `cbor:"15,keyasint,omitempty"`
	EnvKeys       []string            `cbor:"17,keyasint,omitempty"`
}

// Parser is the isolated AST parser boundary (mitigating single-library bus factor).
type Parser interface {
	Supports(path string) (Language, bool)
	ParseFile(path string, src []byte) (*FileFacts, error)
}

// IsTestFile classifies standard test files universally across Go, TS/JS, Python, Rust,
// Java, Kotlin, C#, C/C++, PHP, Ruby, Swift, Dart, Elixir, Scala, and custom languages.
// CamelCase suffixes (Test.java, IT.java, Tests.cs, etc.) are matched CASE-SENSITIVELY
// so production files like Audit.java, Credit.java, Permit.java, Contest.java NEVER false-positive!
func IsTestFile(path string) bool {
	slash := strings.ReplaceAll(filepath.ToSlash(path), `\`, "/")
	baseOrig := slash
	if idx := strings.LastIndexByte(slash, '/'); idx >= 0 {
		baseOrig = slash[idx+1:]
	}
	// Case-sensitive CamelCase test file suffixes (Java, Kotlin, C#, C++, PHP, Swift, Scala)
	for _, suf := range []string{
		"Test.java", "Tests.java", "IT.java",
		"Test.kt", "Tests.kt",
		"Test.cs", "Tests.cs",
		"Test.cpp", "Tests.cpp",
		"Test.php", "Tests.php",
		"Test.swift", "Tests.swift",
		"Spec.scala", "Test.scala",
	} {
		if strings.HasSuffix(baseOrig, suf) {
			return true
		}
	}

	p := strings.ToLower(slash)
	switch {
	case strings.HasSuffix(p, "_test.go"),
		strings.HasSuffix(p, ".test.ts"), strings.HasSuffix(p, ".test.tsx"),
		strings.HasSuffix(p, ".test.js"), strings.HasSuffix(p, ".test.jsx"),
		strings.HasSuffix(p, ".spec.ts"), strings.HasSuffix(p, ".spec.tsx"),
		strings.HasSuffix(p, ".spec.js"), strings.HasSuffix(p, ".spec.jsx"),
		strings.HasSuffix(p, "_test.py"),
		strings.HasSuffix(p, "_test.rs"),
		strings.HasSuffix(p, "_test.cc"), strings.HasSuffix(p, "_test.cpp"),
		strings.HasSuffix(p, "_spec.rb"), strings.HasSuffix(p, "_test.rb"),
		strings.HasSuffix(p, "_test.dart"),
		strings.HasSuffix(p, "_test.exs"):
		return true
	case strings.Contains(p, "/__tests__/"), strings.HasPrefix(p, "__tests__/"),
		strings.Contains(p, "/src/test/"), strings.HasPrefix(p, "src/test/"),
		strings.HasPrefix(p, "tests/"), strings.Contains(p, "/tests/"),
		strings.HasPrefix(p, "spec/"), strings.Contains(p, "/spec/"):
		return true
	}
	base := strings.ToLower(baseOrig)
	return strings.HasPrefix(base, "test_") || strings.HasPrefix(base, "test.")
}

// IsTestHelperFile identifies shared test helper files (testutil/, *helper*.go, conftest.py, helpers.ts).
func IsTestHelperFile(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(path), `\`, "/"))
	if strings.Contains(p, "/testutil/") || strings.HasPrefix(p, "testutil/") {
		return true
	}
	if strings.HasSuffix(p, "/conftest.py") || p == "conftest.py" {
		return true
	}
	if strings.Contains(p, "__tests__/helper") || strings.Contains(p, "test/helpers/") ||
		strings.HasSuffix(p, "/helpers.ts") || strings.HasSuffix(p, "/helpers.js") ||
		strings.Contains(p, "test_helper") || strings.HasSuffix(p, "_testutil.go") {
		return true
	}
	base := p
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		base = p[idx+1:]
	}
	if strings.Contains(base, "helper") && strings.HasSuffix(base, ".go") {
		return true
	}
	return false
}
