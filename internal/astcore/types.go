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

// MinHashSig is a compact 64-lane MinHash fingerprint (256 bytes) over normalized 5-gram shingles.
type MinHashSig [64]uint32

// ErrorSpan marks a syntax ERROR subtree (Node-level Error Containment).
type ErrorSpan struct {
	StartLine int `cbor:"1,keyasint"`
	EndLine   int `cbor:"2,keyasint"`
}

// ImportBinding captures one named, default, namespace, or re-exported symbol binding in an import statement.
type ImportBinding struct {
	LocalName    string `cbor:"1,keyasint,omitempty" json:"local_name,omitempty"`
	ImportedName string `cbor:"2,keyasint,omitempty" json:"imported_name,omitempty"`
	IsDefault    bool   `cbor:"3,keyasint,omitempty" json:"is_default,omitempty"`
	IsNamespace  bool   `cbor:"4,keyasint,omitempty" json:"is_namespace,omitempty"`
	IsReExport   bool   `cbor:"5,keyasint,omitempty" json:"is_reexport,omitempty"`
}

// ImportSpec represents a single import statement.
type ImportSpec struct {
	Target   string          `cbor:"1,keyasint"`
	Alias    string          `cbor:"2,keyasint,omitempty"`
	Line     int             `cbor:"3,keyasint"`
	TypeOnly bool            `cbor:"4,keyasint,omitempty"`
	Bindings []ImportBinding `cbor:"5,keyasint,omitempty"`
	Deferred bool            `cbor:"6,keyasint,omitempty"` // Function-body lazy import (Python cycle-breaker, still counts for arch rules!)
}

// SymbolRef is a compact AST-extracted symbol reference (call, type ref, value ref, extends/implements).
// Uses EnclosingSymIdx (index into FileFacts.Symbols, -1 for file scope) to keep facts.cbor.zst lean (<512 KiB).
type SymbolRef struct {
	Name            string `cbor:"1,keyasint" json:"name"`
	Qualifier       string `cbor:"2,keyasint,omitempty" json:"qualifier,omitempty"`
	Kind            string `cbor:"3,keyasint" json:"kind"` // call | type | value | extends | implements
	EnclosingSymIdx int16  `cbor:"4,keyasint" json:"enclosing_sym_idx"`
	Line            int    `cbor:"5,keyasint" json:"line"`
	ArgCount        int    `cbor:"6,keyasint,omitempty" json:"arg_count,omitempty"`
	HasSpread       bool   `cbor:"7,keyasint,omitempty" json:"has_spread,omitempty"`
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
	BodySig    *MinHashSig `cbor:"8,keyasint,omitempty"`
	HasBodySig bool        `cbor:"9,keyasint"`
	Calls      []string   `cbor:"10,keyasint,omitempty"`
	// For test helpers (testutil/conftest): counts of hard-fail calls (t.Fatal/t.Error/assert/raise).
	HelperFailCalls     int        `cbor:"11,keyasint,omitempty"`
	MinArgs             int        `cbor:"12,keyasint,omitempty"`
	MaxArgs             int        `cbor:"13,keyasint,omitempty"` // -1 means variadic / unbounded
	HasArity            bool       `cbor:"14,keyasint,omitempty"`
	CallSites           []CallSite `cbor:"15,keyasint,omitempty"`
	CognitiveComplexity int        `cbor:"16,keyasint,omitempty"`
	MaxNesting          int        `cbor:"17,keyasint,omitempty"`
	ParentSym           string     `cbor:"18,keyasint,omitempty"`
	DocSummary          string     `cbor:"19,keyasint,omitempty"`
	Deprecated          bool       `cbor:"20,keyasint,omitempty"`
	BranchCount         int        `cbor:"21,keyasint,omitempty"`
	ParamCount          int        `cbor:"22,keyasint,omitempty"`
	IsDefaultExport     bool       `cbor:"23,keyasint,omitempty"`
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
	BodySig          *MinHashSig    `cbor:"9,keyasint,omitempty"`
	Calls            []string       `cbor:"10,keyasint,omitempty"`
	HasOnly          bool           `cbor:"11,keyasint"`
	HasUncondSkip    bool           `cbor:"12,keyasint"`
	HasReasonedSkip  bool           `cbor:"17,keyasint,omitempty"` // #[ignore = "reason"], @pytest.mark.xfail (Blocker on existing tests, Advisory on new)
	HasCondEnvSkip   bool           `cbor:"21,keyasint,omitempty"` // conditional env skip (os.Getenv / process.env / os.getenv): strictly AdvisoryOnly on existing tests!
	HasEarlyReturn   bool           `cbor:"13,keyasint"`           // top-level return before first assert
	HasSwallowed     bool           `cbor:"14,keyasint"` // assert inside try/catch{} or recover() without fail
	HasEqualityCheat bool           `cbor:"15,keyasint"` // x == x (excluding .not & *Eq* tests)
	Literals           []string `cbor:"16,keyasint,omitempty"`
	StrengthCounts     [5]int   `cbor:"18,keyasint,omitempty"` // [L0, L1, L2, L3, L4] histogram for ASDM weakening detection
	UnknownAssertCount int      `cbor:"19,keyasint,omitempty"` // count of unknown/snapshot/property asserts (prevents 1 unknown hiding dropped L4s!)
	HasProdRef         bool     `cbor:"20,keyasint,omitempty"` // true when test body directly references an imported/same-package production binding (e.g. constants/schemas)
	SkipLine           int      `cbor:"22,keyasint,omitempty"` // exact 1-based line of skip call/decorator for `--fix --fix-tests`
}

func recordAssertStrength(tc *TestCaseAST, st AssertStrength, isUnknown bool) {
	tc.AssertCount++
	if isUnknown {
		tc.HasUnknownAssert = true
		tc.UnknownAssertCount++
		if tc.MaxStrength == StrengthL0 {
			tc.MaxStrength = StrengthUnknown
		}
		return
	}
	if int(st) >= 0 && int(st) < len(tc.StrengthCounts) {
		tc.StrengthCounts[st]++
	}
	if st > tc.MaxStrength && tc.MaxStrength != StrengthUnknown {
		tc.MaxStrength = st
	}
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

// InvariantNote captures a code-anchored `// loup:invariant: <text>` decision note.
type InvariantNote struct {
	Text   string `cbor:"1,keyasint"`
	Line   int    `cbor:"2,keyasint"`
	Symbol string `cbor:"3,keyasint,omitempty"`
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
	EnvKeys        []string            `cbor:"17,keyasint,omitempty"`
	JWTVerifyCount int                 `cbor:"18,keyasint,omitempty"`
	Invariants     []InvariantNote              `cbor:"19,keyasint,omitempty"`
	Refs           []SymbolRef                  `cbor:"20,keyasint,omitempty"`
	BuildTag       string                       `cbor:"21,keyasint,omitempty"`
	StructFields   map[string]map[string]string `cbor:"22,keyasint,omitempty"`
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
	// Reject non-source engine/IDE/doc/binary files even when placed inside a `/Tests/` directory
	// (e.g. Unity `*.cs.meta`, `*.asmdef`, `*.prefab`, `*.unity`, `*.asset`, `README.md`),
	// while preserving JSON/YAML/XML test fixtures for downstream mechanical-LOC & secret exemptions.
	switch strings.ToLower(filepath.Ext(baseOrig)) {
	case ".meta", ".asmdef", ".asmref", ".asset", ".prefab", ".unity", ".mat", ".anim",
		".controller", ".overridecontroller", ".shadergraph", ".rendertexture", ".preset",
		".csproj", ".sln", ".md", ".mdx", ".txt", ".rst",
		".png", ".jpg", ".jpeg", ".gif", ".webp", ".vox", ".fbx", ".ogg", ".wav", ".mp3":
		return false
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
		strings.HasSuffix(p, ".test.mts"), strings.HasSuffix(p, ".test.cts"),
		strings.HasSuffix(p, ".test.mjs"), strings.HasSuffix(p, ".test.cjs"),
		strings.HasSuffix(p, ".spec.ts"), strings.HasSuffix(p, ".spec.tsx"),
		strings.HasSuffix(p, ".spec.js"), strings.HasSuffix(p, ".spec.jsx"),
		strings.HasSuffix(p, ".spec.mts"), strings.HasSuffix(p, ".spec.cts"),
		strings.HasSuffix(p, ".spec.mjs"), strings.HasSuffix(p, ".spec.cjs"),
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

// IsTestHelperFile identifies shared test helper files strictly on exact test-directory segment boundaries
// or explicit test-helper filenames so production files like `src/utils/helpers.ts` or `pkg/http/response_helper.go`
// are NEVER misclassified and skipped by security/integrity checks!
func IsTestHelperFile(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(path), `\`, "/"))
	hasSeg := func(seg string) bool {
		return strings.HasPrefix(p, seg) || strings.Contains(p, "/"+seg)
	}
	base := p
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		base = p[idx+1:]
	}

	// Explicit test-helper filenames (anywhere in repo).
	switch base {
	case "conftest.py", "setuptests.ts", "setuptests.tsx", "setuptests.js", "setuptests.jsx",
		"vitest.setup.ts", "vitest.setup.js", "jest.setup.ts", "jest.setup.js":
		return true
	}
	if strings.HasPrefix(base, "test_helper.") || strings.HasPrefix(base, "test_helpers.") ||
		strings.HasPrefix(base, "testutil.") || strings.HasPrefix(base, "testutils.") ||
		strings.HasPrefix(base, "test_utils.") || strings.HasSuffix(base, "_test_helper.go") ||
		strings.HasSuffix(base, "_testutil.go") || strings.Contains(base, "testhelper") {
		return true
	}

	// Dedicated test-utility directories (exact segment match — never matches contest/, attest/, inspect/).
	for _, seg := range []string{"testutil/", "testutils/", "testhelpers/", "test_helpers/", "testing/"} {
		if hasSeg(seg) {
			return true
		}
	}
	// Helper/fixture files specifically inside a test/spec directory.
	inTestDir := hasSeg("test/") || hasSeg("tests/") || hasSeg("__tests__/") || hasSeg("spec/") || hasSeg("fixtures/")
	if inTestDir && (strings.Contains(base, "helper") || strings.Contains(base, "fixture") || strings.Contains(base, "factory") || strings.Contains(base, "setup")) {
		return true
	}
	return false
}
