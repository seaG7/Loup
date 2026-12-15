package model

import "time"

// Stable CLI exit codes (00-SYSTEM-ARCHITECTURE.md §1).
const (
	ExitOK             = 0
	ExitBlocker        = 1
	ExitWaiverRequired = 2
	ExitRuntimeError   = 3
)

// CacheSchemaVersion bumps whenever the on-disk CBOR facts cache format changes.
// Older caches are silently rebuilt rather than failing.
const CacheSchemaVersion = 10

// SearchCacheSchemaVersion bumps whenever the on-disk BM25F+Trigram search index format changes.
const SearchCacheSchemaVersion = 3

// DocsCacheSchemaVersion bumps whenever the on-disk CBOR docs/KB cache format changes.
const DocsCacheSchemaVersion = 1

// NodeKind classifies nodes in the export-only CSR graph.
type NodeKind uint8

const (
	NodeFile NodeKind = iota + 1
	NodeModule
	NodeExportedSymbol
	NodeInternalSymbol
	NodeRoute
	NodeTable
	NodeDocSection
)

// EdgeKind classifies directed edges in the CSR graph.
type EdgeKind uint8

const (
	EdgeImports EdgeKind = iota + 1
	EdgeTypeImports // Compile-time-only type import (e.g. TS `import type`): included in blast radius, excluded from runtime cycles!
	EdgeCalls
	EdgeHandles   // Route -> File/Symbol
	EdgeQueries   // File/Symbol -> Table
	EdgeDocuments // DocSection -> File/Module/Symbol/Route
	EdgeDefines   // File -> ExportedSymbol
	EdgeExtends   // Symbol -> BaseSymbol / Interface
)

// EdgeConfidence tracks how a graph edge was resolved (compact uint8).
type EdgeConfidence uint8

const (
	ConfHeuristic EdgeConfidence = 1 // unambiguous single-def repo-wide match
	ConfAST       EdgeConfidence = 2 // local AST call / barrel pass-through / Markdown reference
	ConfManifest  EdgeConfidence = 3 // go.mod, tsconfig paths, relative import
	ConfExact     EdgeConfidence = 4 // go/parser same-package, explicit import binding, schema
	ConfCompiler  EdgeConfidence = 5 // static SCIP compiler-emitted cross-file definition/reference
)

// Weight returns the normalized [0..1] confidence weight for ranking & impact scoring.
func (c EdgeConfidence) Weight() float64 {
	switch c {
	case ConfCompiler:
		return 1.0
	case ConfExact:
		return 0.95
	case ConfManifest:
		return 0.90
	case ConfAST:
		return 0.80
	default:
		return 0.45
	}
}

// Label returns a human-readable confidence tier tag.
func (c EdgeConfidence) Label() string {
	switch c {
	case ConfCompiler:
		return "compiler"
	case ConfExact:
		return "exact"
	case ConfManifest:
		return "manifest"
	case ConfAST:
		return "ast"
	default:
		return "heuristic"
	}
}

// Node is a compact vertex stored in the CSR graph.
type Node struct {
	ID          uint32   `cbor:"1,keyasint" json:"id"`
	CanonicalID string   `cbor:"2,keyasint" json:"cid"`
	Kind        NodeKind `cbor:"3,keyasint" json:"kind"`
	Name        string   `cbor:"4,keyasint" json:"name"`
	File        string   `cbor:"5,keyasint" json:"file,omitempty"`
	StartLine   uint32   `cbor:"6,keyasint" json:"sl,omitempty"`
	EndLine     uint32   `cbor:"7,keyasint" json:"el,omitempty"`
	Domain      string   `cbor:"8,keyasint" json:"domain,omitempty"`
}

// Edge is a compact directed relation between two graph nodes.
type Edge struct {
	From       uint32         `cbor:"1,keyasint" json:"s"`
	To         uint32         `cbor:"2,keyasint" json:"t"`
	Kind       EdgeKind       `cbor:"3,keyasint" json:"k"`
	Confidence EdgeConfidence `cbor:"4,keyasint" json:"c"`
}

// DocSectionKind classifies parsed Markdown sections.
type DocSectionKind string

const (
	SectionGlobal   DocSectionKind = "global"
	SectionDomain   DocSectionKind = "domain"
	SectionAutoFact DocSectionKind = "auto_fact"
)

// DocSection represents a single heading section inside a Markdown document.
type DocSection struct {
	ID             string         `cbor:"1,keyasint" json:"id"`
	SourceFile     string         `cbor:"2,keyasint" json:"source_file"`
	Heading        string         `cbor:"3,keyasint" json:"heading"`
	StartLine      int            `cbor:"4,keyasint" json:"start_line"`
	EndLine        int            `cbor:"5,keyasint" json:"end_line"`
	Kind           DocSectionKind `cbor:"6,keyasint" json:"kind"`
	InferredScopes []string       `cbor:"7,keyasint,omitempty" json:"inferred_scopes,omitzero"`
	ExplicitScopes []string       `cbor:"8,keyasint,omitempty" json:"explicit_scopes,omitzero"`
	ReferencedSyms []string       `cbor:"9,keyasint,omitempty" json:"referenced_syms,omitzero"`
	ReferencedPath []string       `cbor:"10,keyasint,omitempty" json:"referenced_paths,omitzero"`
	ReferencedCLIs []string       `cbor:"11,keyasint,omitempty" json:"referenced_clis,omitzero"`
	Links          []string       `cbor:"12,keyasint,omitempty" json:"links,omitzero"`
	Tags           []string       `cbor:"13,keyasint,omitempty" json:"tags,omitzero"`
	Status         string         `cbor:"14,keyasint,omitempty" json:"status,omitzero"`
	NoteID         string         `cbor:"15,keyasint,omitempty" json:"note_id,omitzero"`
	TokenCount     int            `cbor:"16,keyasint" json:"token_count"`
	ContentHash    string         `cbor:"17,keyasint" json:"content_hash"`
	Body           string         `cbor:"18,keyasint,omitempty" json:"-"`
}

// KBNote represents a zero-config or frontmatter-annotated Obsidian-style knowledge note
// (e.g. docs/kb/*.md or docs/adr/*.md). Lives in Layer 0 so Layer 3 graph can attach notes
// cleanly without importing Layer 4 docindex.
type KBNote struct {
	ID            string   `cbor:"1,keyasint" json:"id"`
	File          string   `cbor:"2,keyasint" json:"file"`
	Title         string   `cbor:"3,keyasint" json:"title"`
	Summary       string   `cbor:"4,keyasint,omitempty" json:"summary,omitzero"`
	Status        string   `cbor:"5,keyasint" json:"status"` // active | deprecated | superseded | archival
	AppliesPaths  []string `cbor:"6,keyasint,omitempty" json:"applies_paths,omitzero"`
	AppliesSyms   []string `cbor:"7,keyasint,omitempty" json:"applies_symbols,omitzero"`
	AppliesRoutes []string `cbor:"8,keyasint,omitempty" json:"applies_routes,omitzero"`
	AppliesTables []string `cbor:"9,keyasint,omitempty" json:"applies_tables,omitzero"`
	AppliesEnv    []string `cbor:"10,keyasint,omitempty" json:"applies_env,omitzero"`
	Tags          []string `cbor:"11,keyasint,omitempty" json:"tags,omitzero"`
	Links         []string `cbor:"12,keyasint,omitempty" json:"links,omitzero"`
	Backlinks     []string `cbor:"-" json:"backlinks,omitzero"` // computed O(N) in memory on load (never stale!)
	TokenCount      int      `cbor:"13,keyasint" json:"token_count"`
	ContentHash     string   `cbor:"14,keyasint" json:"content_hash"`
	Body            string   `cbor:"15,keyasint,omitempty" json:"-"`
	ExplicitApplies bool     `cbor:"16,keyasint,omitempty" json:"-"` // true when applies_to came from explicit YAML frontmatter (not backtick inference)
	ParseError      string   `cbor:"17,keyasint,omitempty" json:"parse_error,omitzero"`
}

// Severity levels for verification findings.
type Severity string

const (
	SevBlocker  Severity = "blocker"
	SevAdvisory Severity = "advisory"
)

// RiskSummary captures a deterministic, zero-config 0..100 change risk score shared across verify & review.
type RiskSummary struct {
	Score         int      `json:"score"`
	Tier          string   `json:"tier"` // low | medium | high | critical
	Reasons       []string `json:"reasons,omitzero"`
	BehavioralLOC int      `json:"behavioral_loc,omitzero"`
	MechanicalLOC int      `json:"mechanical_loc,omitzero"`
}

// Finding is a single deterministic verification diagnostic.
type Finding struct {
	RuleID         string   `json:"rule_id"`
	Category       string   `json:"category"` // test-integrity | prod-integrity | doc-integrity | agent-sec | custom-rule | parse-degradation
	Severity       Severity `json:"severity"`
	HardBlocker    bool     `json:"hard_blocker,omitzero"`     // Tier A: immune to disabled_rules, [scopes], // loup:allow, and baseline.json
	NoInlineWaiver bool     `json:"no_inline_waiver,omitzero"` // Tier B: respects BaseRef disabled_rules/[scopes]/baseline, rejects AI inline // loup:allow
	AdvisoryOnly   bool     `json:"advisory_only,omitzero"`    // true => strict mode never promotes to blocker
	File           string   `json:"file"`
	Line           int      `json:"line"`
	EndLine        int      `json:"end_line,omitzero"`
	Message        string   `json:"message"`
	Evidence       string   `json:"evidence,omitzero"`
	ReproCmd       string    `json:"repro_cmd,omitzero"`
	FixHint        string    `json:"fix_hint,omitzero"`
	Fix            *TextEdit `json:"fix,omitzero"`
	OverriddenBy   string    `json:"overridden_by,omitzero"` // "" | "inline-advisory" | "ci-allow-once" | "baseline" | "tty-waive"
	External       bool      `json:"external,omitzero"`      // true when ingested from an external linter/scanner (--ingest / [[adapters]])
	DedupDomain    string    `json:"dedup_domain,omitzero"`  // canonical semantic domain for Control Plane dedup: secret | sql | openapi | sast | lint
}

// RuleKind defines the native declarative rule primitives in .loup/rules/*.toml.
type RuleKind string

const (
	RuleBoundaryDeny    RuleKind = "boundary_deny"
	RuleBoundaryAllow   RuleKind = "boundary_allow"
	RuleLayers          RuleKind = "layers"
	RuleIndependence    RuleKind = "independence"
	RulePublicInterface RuleKind = "public_interface"
	RuleCoChangeGuard   RuleKind = "co_change_guard"
	RulePathGuard       RuleKind = "path_guard"
	RuleASTPattern      RuleKind = "ast_pattern"
)

// RuleSpec is a declarative project rule loaded from .loup/rules/*.toml.
type RuleSpec struct {
	ID               string            `toml:"id" json:"id"`
	Description      string            `toml:"description" json:"description"`
	Kind             RuleKind          `toml:"kind" json:"kind"`
	Scope            []string          `toml:"scope,omitempty" json:"scope,omitzero"`
	DenyTargets      []string          `toml:"deny_targets,omitempty" json:"deny_targets,omitzero"`
	AllowTargets     []string          `toml:"allow_targets,omitempty" json:"allow_targets,omitzero"`
	UnclaimedModules string            `toml:"unclaimed_modules,omitempty" json:"unclaimed_modules,omitzero"` // "" | "allow" | "forbid"
	Layers           [][]string        `toml:"layers,omitempty" json:"layers,omitzero"`                       // ordered top-down layers (lower cannot import higher)
	Modules          []string          `toml:"modules,omitempty" json:"modules,omitzero"`                     // mutually independent module globs
	Entrypoints      []string          `toml:"entrypoints,omitempty" json:"entrypoints,omitzero"`             // allowed public interface files for scope
	Lang             string            `toml:"lang,omitempty" json:"lang,omitzero"`                           // language filter for ast_pattern
	Pattern          string            `toml:"pattern,omitempty" json:"pattern,omitzero"`                     // structural CST pattern ($VAR / $$$ARGS)
	All              []string          `toml:"all,omitempty" json:"all,omitzero"`
	Any              []string          `toml:"any,omitempty" json:"any,omitzero"`
	Not              string            `toml:"not,omitempty" json:"not,omitzero"`
	Inside           string            `toml:"inside,omitempty" json:"inside,omitzero"`
	Has              string            `toml:"has,omitempty" json:"has,omitzero"`
	Follows          string            `toml:"follows,omitempty" json:"follows,omitzero"`
	Precedes         string            `toml:"precedes,omitempty" json:"precedes,omitzero"`
	Constraints      map[string]string `toml:"constraints,omitempty" json:"constraints,omitzero"` // $VAR -> regex constraint
	ScopeMode        string            `toml:"scope_mode,omitempty" json:"scope_mode,omitzero"`   // "" (diff-added lines) | "file"
	ExcludeTests     bool              `toml:"exclude_tests,omitempty" json:"exclude_tests,omitzero"`
	DenyExternal     []string          `toml:"deny_external,omitempty" json:"deny_external,omitzero"`
	AllowTypeOnly    bool              `toml:"allow_type_only,omitempty" json:"allow_type_only,omitzero"`
	Fix              string            `toml:"fix,omitempty" json:"fix,omitzero"` // autofix template with $VAR substitution
	MaxHops          int               `toml:"max_hops,omitempty" json:"max_hops,omitzero"`
	Target           []string          `toml:"target,omitempty" json:"target,omitzero"`
	Trigger          string            `toml:"trigger,omitempty" json:"trigger,omitzero"` // exported_signature | schema | any
	Severity         Severity          `toml:"severity" json:"severity"`
	Message          string            `toml:"message" json:"message"`
	Origin           string            `toml:"origin,omitempty" json:"origin,omitzero"`
	Tests            []RuleTestFixture `toml:"tests,omitempty" json:"tests,omitzero"`
}

// RuleTestFixture is a polymorphic unit test case embedded in a rule file.
type RuleTestFixture struct {
	Name           string   `toml:"name" json:"name"`
	ChangedFiles   []string `toml:"changed_files,omitempty" json:"changed_files,omitzero"`
	ChangedExports []string `toml:"changed_exports,omitempty" json:"changed_exports,omitzero"`
	FromFile       string   `toml:"from_file,omitempty" json:"from_file,omitzero"`
	Imports        []string `toml:"imports,omitempty" json:"imports,omitzero"`
	Code           string   `toml:"code,omitempty" json:"code,omitzero"`
	ShouldMatch    bool     `toml:"should_match" json:"should_match"`
}

// FailureClass categorizes CI and local verification failures (GEPA-Curator taxonomy).
type FailureClass string

const (
	FailInfraFlaky     FailureClass = "infra_flaky"
	FailCompileType    FailureClass = "compile_type"
	FailTestAssertion  FailureClass = "test_assertion"
	FailLintStyle      FailureClass = "lint_style"
	FailIntegrityBlock FailureClass = "integrity_block"
	FailContractBreak  FailureClass = "contract_break"
)

// CommitRunEvent is a commit-first, branch-agnostic telemetry event recorded per run.
type CommitRunEvent struct {
	SchemaVersion       int                  `json:"v"`
	Timestamp           time.Time            `json:"ts"`
	Branch              string               `json:"branch"`
	CommitSHA           string               `json:"sha"`
	ParentSHA           string               `json:"parent,omitzero"`
	Passed              bool                 `json:"passed"`
	FindingsByRule      map[string]int       `json:"findings,omitzero"`
	OverridesByRule     map[string]int       `json:"overrides,omitzero"`
	SuppressionPressure map[string]int       `json:"suppressions,omitzero"`
	FailureClasses      map[FailureClass]int `json:"failures,omitzero"`
	ASTCloneRatio       float64              `json:"ast_clone_ratio,omitzero"`
	LinesChanged        int                  `json:"loc_changed,omitzero"`
	BlastRadiusNodes    int                  `json:"blast_radius,omitzero"`
	DigestRawLines      int                  `json:"digest_raw,omitzero"`
	DigestOutLines      int                  `json:"digest_out,omitzero"`
	Source              string               `json:"src,omitzero"`          // check | ci | wrap | digest | hook
	CmdClass            string               `json:"cmd_class,omitzero"`    // Normalized command class for `loup stats --gain` & `loup wrap discover`
	CmdTarget           string               `json:"cmd_target,omitzero"`   // Exact command target for causal Digest1ShotFixed matching
	TokensSavedEst      int                  `json:"tokens_saved,omitzero"` // Estimated tokens saved via wrap/digest/ctx
	HookBlocked         int                  `json:"hook_blocked,omitzero"` // Count of pre-CI hook blocks
	LoopBreaks          int                  `json:"loop_breaks,omitzero"`  // Count of 3-strike hook retry-loop escalations
}

// Evidence provides transparent statistical grounding for tuning proposals.
type Evidence struct {
	SampleSize      int    `json:"sample_size"`
	RecurrenceCount int    `json:"recurrence_count"`
	WindowDays      int    `json:"window_days"`
	MetricsSummary  string `json:"metrics_summary"`
}

// TuningProposal is a concrete, non-intrusive improvement suggestion for the repo or Loup.
type TuningProposal struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"` // prune_redundant_prose | add_co_change | add_boundary | prune_dead_rule | fix_flaky_harness | rework_hotspot
	Title       string    `json:"title"`
	Evidence    Evidence  `json:"evidence"`
	HumanAction string    `json:"human_action"`
	RulePatch   *RuleSpec `json:"rule_patch,omitzero"`
	TargetFiles []string  `json:"target_files,omitzero"`
	Applicable  bool      `json:"applicable,omitzero"` // true ONLY when `loup tune --apply <id>` can safely auto-apply
	DiffPatch   string    `json:"diff_patch,omitzero"` // optional unified diff preview for safe manual edits
	RuleTarget  string    `json:"rule_target,omitzero"` // rule ID targeted by prune_dead_rule / downgrade_noisy_rule
}

// MemoryRecord represents one merge-safe, typed institutional memory entry stored in `.loup/memory.jsonl`
// (with transparent backwards-compatible loading from legacy `.loup/memory.md`).
// Lives in Layer 0 so Layer 4 docindex, Layer 5 docs/review, Layer 6 hooks, and Layer 8 cmd share one schema cleanly.
type MemoryRecord struct {
	ID           string            `cbor:"1,keyasint" json:"id"`
	Kind         string            `cbor:"2,keyasint" json:"kind"` // invariant | decision | pitfall | convention
	Scope        string            `cbor:"3,keyasint" json:"scope"`
	Text         string            `cbor:"4,keyasint" json:"text"`
	Tags         []string          `cbor:"5,keyasint,omitempty" json:"tags,omitzero"`
	CreatedAt    string            `cbor:"6,keyasint,omitempty" json:"created_at,omitzero"`
	Supersedes   string            `cbor:"7,keyasint,omitempty" json:"supersedes,omitzero"`
	Status       string            `cbor:"8,keyasint,omitempty" json:"status,omitzero"` // active | superseded | decayed
	Anchors      []string          `cbor:"9,keyasint,omitempty" json:"anchors,omitzero"`
	AnchorHashes map[string]string `cbor:"10,keyasint,omitempty" json:"anchor_hashes,omitzero"`
}

// TextEdit represents a deterministic byte-span replacement for `loup check --fix` and SARIF fixes[].
type TextEdit struct {
	File        string `json:"file"`
	StartByte   int    `json:"start_byte"`
	EndByte     int    `json:"end_byte"`
	Replacement string `json:"replacement"`
	RuleID      string `json:"rule_id,omitzero"`
}
