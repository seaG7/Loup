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
const CacheSchemaVersion = 3

// DocsCacheSchemaVersion bumps whenever the on-disk CBOR docs/KB cache format changes.
const DocsCacheSchemaVersion = 1

// NodeKind classifies nodes in the export-only CSR graph.
type NodeKind uint8

const (
	NodeFile NodeKind = iota + 1
	NodeModule
	NodeExportedSymbol
	NodeRoute
	NodeTable
	NodeDocSection
)

// EdgeKind classifies directed edges in the CSR graph.
type EdgeKind uint8

const (
	EdgeImports EdgeKind = iota + 1
	EdgeCalls
	EdgeHandles   // Route -> File/Symbol
	EdgeQueries   // File/Symbol -> Table
	EdgeDocuments // DocSection -> File/Module/Symbol/Route
)

// EdgeConfidence tracks how a graph edge was resolved.
type EdgeConfidence uint8

const (
	ConfAST      EdgeConfidence = 1 // local AST call / Markdown reference
	ConfManifest EdgeConfidence = 2 // go.mod, tsconfig paths, relative import
	ConfExact    EdgeConfidence = 3 // go/parser same-package, explicit schema
)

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

// Finding is a single deterministic verification diagnostic.
type Finding struct {
	RuleID       string   `json:"rule_id"`
	Category     string   `json:"category"` // test-integrity | prod-integrity | doc-integrity | agent-sec | custom-rule | parse-degradation
	Severity     Severity `json:"severity"`
	HardBlocker  bool     `json:"hard_blocker,omitzero"`  // true => inline // loup:allow is rejected
	AdvisoryOnly bool     `json:"advisory_only,omitzero"` // true => verify.blockers="strict" never promotes to blocker
	File         string   `json:"file"`
	Line         int      `json:"line"`
	EndLine      int      `json:"end_line,omitzero"`
	Message      string   `json:"message"`
	Evidence     string   `json:"evidence,omitzero"`
	ReproCmd     string   `json:"repro_cmd,omitzero"`
	FixHint      string   `json:"fix_hint,omitzero"`
	OverriddenBy string   `json:"overridden_by,omitzero"` // "" | "inline-advisory" | "ci-allow-once" | "tty-waive"
}

// RuleKind defines the 3 native declarative rule primitives in .loup/rules/*.toml.
type RuleKind string

const (
	RuleBoundaryDeny  RuleKind = "boundary_deny"
	RuleCoChangeGuard RuleKind = "co_change_guard"
	RulePathGuard     RuleKind = "path_guard"
)

// RuleSpec is a declarative project rule loaded from .loup/rules/*.toml.
type RuleSpec struct {
	ID          string            `toml:"id" json:"id"`
	Description string            `toml:"description" json:"description"`
	Kind        RuleKind          `toml:"kind" json:"kind"`
	Scope       []string          `toml:"scope" json:"scope"`
	DenyTargets []string          `toml:"deny_targets,omitempty" json:"deny_targets,omitzero"`
	MaxHops     int               `toml:"max_hops,omitempty" json:"max_hops,omitzero"`
	Target      []string          `toml:"target,omitempty" json:"target,omitzero"`
	Trigger     string            `toml:"trigger,omitempty" json:"trigger,omitzero"` // exported_signature | schema | any
	Severity    Severity          `toml:"severity" json:"severity"`
	Message     string            `toml:"message" json:"message"`
	Origin      string            `toml:"origin,omitempty" json:"origin,omitzero"`
	Tests       []RuleTestFixture `toml:"tests,omitempty" json:"tests,omitzero"`
}

// RuleTestFixture is a polymorphic unit test case embedded in a rule file.
type RuleTestFixture struct {
	Name           string   `toml:"name" json:"name"`
	ChangedFiles   []string `toml:"changed_files,omitempty" json:"changed_files,omitzero"`
	ChangedExports []string `toml:"changed_exports,omitempty" json:"changed_exports,omitzero"`
	FromFile       string   `toml:"from_file,omitempty" json:"from_file,omitzero"`
	Imports        []string `toml:"imports,omitempty" json:"imports,omitzero"`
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
	TokensSavedEst      int                  `json:"tokens_saved,omitzero"` // Estimated tokens saved via wrap/digest/ctx
	HookBlocked         int                  `json:"hook_blocked,omitzero"` // Count of pre-CI hook blocks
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
