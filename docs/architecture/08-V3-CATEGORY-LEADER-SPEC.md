# Loup v3 — Category-Leader Architecture Specification (Red-Team Hardened)

**Status:** Approved & Hardened (All 25 Red-Team Spec Findings Incorporated)  
**Scope:** 4 sequential implementation blocks closing every structural, algorithmic, visual, and DX gap against category-leading GitHub tools while preserving Loup's core moat (single static pure-Go binary, `CGO_ENABLED=0`, zero daemon, zero CDN, `$0 LLM`, BaseRef zero-trust boundary).

---

## 0. Non-Negotiable Invariants & Constraints

1. **Pure Go, Zero External Runtime Dependencies:** `CGO_ENABLED=0`, `-tags gotreesitter_no_copyleft`, Apache-2.0. Never require `ast-grep`, `ripgrep`, `graphviz`, `node`, or any LSP server to be installed.
2. **Zero Daemon & Zero Network:** Every command runs from warm local caches and exits cleanly (`loup mcp` is an editor-managed stdio server with zero background persistence). `map.html` stays 100% single-file, offline, `file://`-safe, strict CSP (`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;`).
3. **Cache Partitioning (`CacheDir` vs `SharedCacheDir`):**
   - `repo.CacheDir()` (`<git-dir>/loup/`, **per-worktree** — zero cross-branch prune contention or state leakage): `facts.cbor.zst`, `docs.cbor.zst`, `search.cbor.zst`, `jit-index.json`, `head-config-<sha>.json`, `compact-<hash>.json`, `session-state.jsonl`, `local.toml`, `manifest.json`, `map.html`, `wrap-logs/`.
   - `repo.SharedCacheDir()` (`<git-common-dir>/loup/`, **cross-worktree**): `leases.json`, `runs.jsonl`, `worktree-cache.json`. On `loup wt new`, copy-seed `facts.cbor.zst` once into the new worktree's `CacheDir()`.
4. **Strict 8-Layer Acyclic Package DAG (`.loup/rules/loup-dag.toml`):**
   - Layer 0: `internal/model` (includes `MemoryRecord`, `TextEdit`, `EdgeDefines`, `EdgeExtends`, `EdgeConfidence uint8`)
   - Layer 1: `internal/config`, `internal/gitrepo` (includes `OpenFast`, `SharedCacheDir`)
   - Layer 2: `internal/astcore` (includes pure single-file `ComputeFileHealth` — zero git/analytics deps!)
   - Layer 3: `internal/graph`, `internal/layout`
   - Layer 4: `internal/docindex` (canonical `.loup/memory.jsonl` + `.loup/memory.md` loader & BM25F+Trigram search index), `internal/rules` (native `gotreesitter` pattern engine + 7 architectural rule kinds)
   - Layer 5 (strictly mutually isolated siblings): `internal/docs`, `internal/view`, `internal/mapgen` (uses `//go:embed assets/*` to keep `.go` files lean!), `internal/review`, `internal/verify`, `internal/digest`, `internal/worktree`
   - Layer 6: `internal/analytics`, `internal/hooks` (`hooks` MUST NOT import `analytics`, `setup`, `tune`, `cmd`)
   - Layer 7: `internal/tune`, `internal/setup`
   - Layer 8: `cmd/loup` (orchestrates cross-layer wiring: passes `HotspotScoreByFile` into `verify`/`review`, orchestrates `verify.Run` + `worktree.Merge` in `cmd_wt.go`)
5. **File Size Hygiene (`<= 800 LOC`):** Every non-test `.go` file MUST remain `<= 800 LOC`. Proactively split new logic into dedicated files (`refs_ast.go`, `health.go`, `symbol_edges.go`, `leiden.go`, `code_search.go`, `memory.go`, `skeleton.go`, `struct_engine.go`, `taint.go`, `mutate_ast.go`, `simplex.go`, `bk.go`, `ortho.go`, `internal/mapgen/assets/*`, `cmd_wt.go`, `cmd_handoff.go`).
6. **BaseRef / HEAD Zero-Trust Security Boundary:**
   - All verification/filter policy (`loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml`, `.loup/filters.toml`, `.loup/languages/*`, `.loup/baseline.json`) is loaded strictly from `BaseRef` (in `check`/`ci`) or `HEAD` (in `hook`) and protected by `verify.IsPolicyFile()` + `shellPolicyWriteRe`.
   - `local.toml` (`loup init --local`) is strictly restricted to a non-policy UX allowlist (`docs.output_mode`, `view.*`, `analytics.enabled`, `hooks.auto_wrap`, `hooks.jit_context`, `domains.*`); all policy/security fields in `local.toml` are hard-ignored.
   - CI PR target branch env vars (`GITHUB_BASE_REF`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`) always override `loup.toml`.
   - All file writes/deletes/reads from untrusted inputs use `gitrepo.ToRepoRel` + `os.OpenRoot` / `filepath.IsLocal` (rejecting symlinks).
   - Zero shell interpolation on Windows (`ShellExecuteW`) or POSIX (`exec.Command` arg slices).
7. **Schema & Compatibility:**
   - Bump `model.CacheSchemaVersion = 7` for Block 1 `FileFacts` extensions.
   - Keep `model.EdgeConfidence` as `uint8` (`ConfHeuristic=1`, `ConfAST=2`, `ConfManifest=3`, `ConfExact=4`) with `.Weight() float64`.
   - Backwards-compatible reads for `.loup/memory.md` and legacy `baseline.json` fingerprints.
   - Preserve 100% recall on `eval/pr-integrity`, `eval/docs-roi`, `eval/adapt-analytics`.

---

## Block 1 — Symbol-Level Graph, Search/RRF, AST Skeletons, Memory & Micro-MCP v2

### 1.1 Compact AST References, Named Import Bindings & Single-File Health (`internal/astcore/`)
- **Import Bindings (`internal/astcore/types.go`):**
  ```go
  type ImportBinding struct {
      LocalName    string `cbor:"1,keyasint,omitempty" json:"local_name,omitempty"`
      ImportedName string `cbor:"2,keyasint,omitempty" json:"imported_name,omitempty"`
      IsDefault    bool   `cbor:"3,keyasint,omitempty" json:"is_default,omitempty"`
      IsNamespace  bool   `cbor:"4,keyasint,omitempty" json:"is_namespace,omitempty"`
      IsReExport   bool   `cbor:"5,keyasint,omitempty" json:"is_reexport,omitempty"`
  }
  ```
  Populated in Go (`import alias "pkg"`), TS/JS (`import { a as b }`, `import d`, `import * as ns`, `export { a } from`, `export * from`), Python (`from x import a as b`, `import x as y`), Rust (`use a::b as c`, `pub use ...`).
- **Compact `SymbolRef` (keeps `facts.cbor.zst` lean `< 512 KiB`!):**
  ```go
  type SymbolRef struct {
      Name            string `cbor:"1,keyasint" json:"name"`
      Qualifier       string `cbor:"2,keyasint,omitempty" json:"qualifier,omitempty"`
      Kind            string `cbor:"3,keyasint" json:"kind"` // call | type | value | extends | implements
      EnclosingSymIdx int16  `cbor:"4,keyasint" json:"enclosing_sym_idx"` // index into FileFacts.Symbols (-1 for file scope)
      Line            int    `cbor:"5,keyasint" json:"line"`
      ArgCount        int    `cbor:"6,keyasint,omitempty" json:"arg_count,omitempty"`
      HasSpread       bool   `cbor:"7,keyasint,omitempty" json:"has_spread,omitempty"`
  }
  ```
  - Deduplicated per `(Name, Qualifier, Kind, EnclosingSymIdx)` (keeping first `Line`) and capped at `<= 256` refs/file in cache so `facts.cbor.zst` stays compact.
  - Extracted directly during AST walks (`go_parser.go`, `ts_parser.go`, `py_parser.go`, `rust_sql_parser.go`) AND retained from `gotreesitter`'s `reference.*` tags in `universal_parser.go` across 84+ tag-enabled grammars!
  - **Do NOT store `BodyTokens` in `facts.cbor.zst`!** Keep body token extraction streaming into `search.cbor.zst` only.
- **Symbol & Health Metadata on `SymbolDecl`:** `ParentSym string`, `DocSummary string` (exported symbols only, rune-safe `<= 120` chars), `Deprecated bool`, `BranchCount int`, `ParamCount int`.
- **Pure Single-File Health (`internal/astcore/health.go`):** `ComputeFileHealth(f *FileFacts) FileHealth` (1.0–10.0 score from `LineCount`, `MaxNesting`, `BranchCount`, `ParamCount`, `CloneFlag`) lives in Layer 2 so `verify`, `review`, `analytics`, and `mapgen` can all consume it with 0 DAG violations.

### 1.2 Two-Tier CSR Graph (File + Symbol), Go/Barrel Resolution, Aider PPR & Leiden (`internal/graph/`)
- Add `EdgeDefines` and `EdgeExtends` to `model.EdgeKind`; keep `EdgeConfidence uint8` (`ConfHeuristic=1`, `ConfAST=2`, `ConfManifest=3`, `ConfExact=4`).
- In `internal/graph/symbol_edges.go`:
  - Emit `EdgeDefines` (`File -> NodeExportedSymbol`), `EdgeCalls` (`NodeExportedSymbol/File -> NodeExportedSymbol`), and `EdgeExtends`.
  - **Fix Go package fan-out & intra-package blindness:** Resolve `pkgAlias.Sym` to the exact `.go` file in `pkg` defining `Sym`, and resolve unqualified intra-package calls to the sibling `.go` file defining `Sym`. Keep package-level `EdgeImports` strictly for boundary/cycle rules (`rules.go`, `callgraph_check.go`); use symbol-resolved edges for `SymbolBlastRadius`, `CallersOfSymbol`, `RankedBlastRadius`, `loup_impact`, and flow tracing!
  - **Barrel pass-through:** Follow `export { X } from './y'` and `export * from './y'` (max depth 4, cycle-guarded) with `ConfAST`.
  - **Aider Weighted Symbol-Reference PPR (`PersonalizedCentrality`):** Edge weight `sum_r(specificity(r) * sqrt(freq(u,r)) * queryBoost(r))`, `specificity(r) = 1 / log2(2 + numDefs(r))`, down-weighting generic names (`0.15x`).
  - **Pure-Go Deterministic Louvain/Leiden (`internal/graph/leiden.go`, ~180 LOC):** Functional community detection on symbol-weighted undirected graph (`g.FunctionalClusters()`).
  - **Symbol-Ranked Paired Tests (`tests_pair.go`):** Rank tests by `SymbolRef` overlap against target's defined symbols FIRST, then stem match, then directory sibling fallback.

### 1.3 Canonical Memory (`internal/docindex/memory.go`), Persistent BM25F + Trigram Index, RRF & AST Skeletons
- **Layer 0 + Layer 4 Memory (`model.MemoryRecord`, `internal/docindex/memory.go`):**
  - Canonical `.loup/memory.jsonl` (`{id: "m-<6hex>", kind: "invariant|decision|pitfall|convention", scope, text, tags, created_at, supersedes, status}`) + transparent legacy `.loup/memory.md` read fallback — shared cleanly across `docindex`, `docs`, `hooks`, `review`, and `cmd/loup` with ZERO cycles or duplication!
  - Indexed in BM25F; dedicated non-starved slots in `loup ctx` (up to 4 code invariants + up to 4 scope-specificity-sorted memories + up to 2 waivers).
- **Persistent Fielded BM25F + Trigram Index (`internal/docindex/code_search.go`):**
  - Pure-Go lightweight English stemmer (~60 LOC) + ASCII trigram inverted index over `path`, `symbol_name`, `signature`, `doc_invariants`, `memory`, and streaming `body_tokens`.
  - Persisted in `<git-dir>/loup/search.cbor.zst`, invalidated by SHA-256 of `(SearchSchemaVersion, sorted FactsCache content keys, sorted DocsCache content keys, sha256(.loup/memory.jsonl), sha256(.loup/memory.md))` — zero stale results on dirty/untracked edits!
- **Reciprocal Rank Fusion (`RRF`, `k = 60`):** Replaces ad-hoc `BM25 + constant` addition in `ctx.go` and `ctx_kb.go`.
- **AST Skeleton Renderer (`internal/docs/skeleton.go`) + Binary-Search Token Packing:** Groups methods under `ParentSym`, renders `DocSummary` + line ranges + `...` elision, packs globally RRF-ranked `(file, symbol)` entries via binary search using code-aware token ratio (`3.5 chars/tok` code, `4.2 chars/tok` prose).
- **Heading-Aware KB Chunking (`ctx.go`):** Splits KB notes by `##` headings and inlines the highest-BM25 subsection **verbatim (preserving fenced code blocks & tables)** within `kbInlineCap`, listing sibling headings with line ranges & token counts.
- **`REPO_MAP.md` Core Abstractions (`docs.go`):** Adds ~120–150 tok `## Core Abstractions` (top 8–10 PageRank exported types/entrypoints).

### 1.4 Micro-MCP v2 (`cmd/loup/cmd_mcp.go`)
- **6 Orthogonal Tools (`<= 850 tokens` schema):**
  1. `loup_context` (RRF+PPR, AST skeletons, constraints, handoff)
  2. `loup_symbol` (`mode: "find" | "read" | "refs" | "trace"`; `read` confined via `os.OpenRoot`, returns exact symbol body + header)
  3. `loup_search` (2-stage progressive search over code/KB/docs/memory via BM25F+Trigram)
  4. `loup_impact` (file paths AND `file#Symbol` targets; symbol-level 1-hop callers, 2-hop blast, symbol-ranked paired tests, rules/invariants/memory)
  5. `loup_verify` (reuses snapshot `files`/`g` ONLY when `ParserSpecHash(trustedBaseParser) == snap.parserSpecHash`, always loading `Config`/`Rules`/`KBDirs`/`Baseline` strictly from `diffBase`!)
  6. `loup_memory` (`action: "search" | "handoff" | "save"`; repo writes strictly **opt-in via `--allow-memory-write`**, default read-only + ephemeral handoff; confined via `os.OpenRoot` rejecting symlinks, `hasUnsafePromptRunes`, `<= 240` runes, `<= 500` records).
- **Copy-on-Write Incremental `mcpSessionCache`:** Immutable snapshot pointer swapped under `c.mu` (zero concurrent map races); semaphore of 4 concurrent tool calls; re-parses ONLY changed files when `headSHA` unchanged and `<= 15` files changed.
- **Protocol:** Negotiate `2025-06-18` (fallback `2024-11-05`), tool `annotations` (`readOnlyHint`, `idempotentHint`, `destructiveHint`), read-only `resources` (`loup://repo-map`, `loup://handoff`), and `notifications/cancelled`.

---

## Block 2 — Verification Gate, Native Structural Rules, AST Mutation Schemata & Review v2

### 2.1 Native `gotreesitter` Structural Rule Engine + Safe `--fix` (`internal/rules/struct_engine.go`)
- Language-specific parse wrappers (`package _\nfunc _() { <pat> }`, `class _ { void _() { <pat>; } }`, `fn _() { <pat>; }`, bare fallback) with `$VAR` / `$$$ARGS` meta-variable compilation. **Fail closed** on `IsError()`/`IsMissing()` (report error in `loup rule test` or route unsupported YAML rules to a single batched `ast-grep scan --config <tmp> --json=compact`).
- Supports `pattern`, `all`, `any`, `not`, `inside`, `has`, `follows`, `precedes` (`stopBy: end`), and `fix` template `model.TextEdit`.
- **Safe `loup check --fix`:**
  - Local working-tree only (refuse exit 3 if `--ci` or commit range `A..B`).
  - Autofix rules loaded **strictly from `BaseRef`**.
  - Confined via `gitrepo.ToRepoRel` + `os.OpenRoot` (reject symlinks); hard-deny `IsPolicyFile`, `isAIInstructionFile`, generated files, `.git/**`, and test files (unless `--fix-tests`).
  - Sort edits descending by `StartByte`, reject overlapping spans, verify SHA-256 unchanged since parse, re-parse patched bytes and **abort write if new parse errors appear**; support `--fix --dry-run`.

### 2.2 AST `slop_guard.go` Rewrite + Precision-Gated Intrafile Taint (`internal/verify/taint.go`)
- Rewrite `slop_guard.go` over `go/ast` and `gotreesitter` CST nodes (`catch_clause`, `except_clause`, `match_arm`, `if_statement`) across Go, TS/JS, Python, Rust, Java, C#, Kotlin, PHP, Ruby, Swift.
- `internal/verify/taint.go`: Intraprocedural reaching-definitions on added/modified functions only (`<15ms`):
  - `SevBlocker` strictly for **direct** HTTP request inputs (`r.URL.Query()`, `r.FormValue()`, `req.query/body/params`, `request.args`) flowing via string concat/`fmt.Sprintf`/template literal into SQL query 1st arg or `shell=True`/`sh -c` with **zero intervening branch/allowlist/sanitizer**.
  - All indirect/SSRF/path-traversal/CLI-arg flows strictly `SevAdvisory` (`AdvisoryOnly: true`).

### 2.3 Architectural Boundary Rules v2 (`internal/rules/rules.go`, `orphaned_check.go`, `callgraph_check.go`)
- **Fix transitive `boundary_deny`:** Evaluate `affectedSources = ChangedFiles ∪ g.ReverseReachable(ChangedFiles, maxHops-1)`, emitting witness chain `A -> B -> C` and exact `ImportSpec.Line` resolved via `RepoFiles`.
- **7 Declarative Primitives:** `boundary_deny`, `boundary_allow` (with optional `unclaimed_modules = "forbid"`), `layers`, `independence`, `public_interface` (blocking deep imports past declared entrypoints), `co_change_guard`, `path_guard` + `ast_pattern`.
- **`ORPHANED_NEW_FILE` (`SevAdvisory`, `AdvisoryOnly: true`):** Exempts framework routers (`app/**/page.*`, `route.*`), `cmd/**`, `pkg/**`, `migrations/`, `scripts/`, `*.config.*`, `*.d.ts`, `init()`, route/table files, and Go files referenced by same-package siblings.
- **`DEPRECATED_SYMBOL_USED` (`SevAdvisory`):** Flags newly added refs to `Deprecated == true` symbols.
- **Method deletions in `PARTIAL_REFACTOR_BROKEN_CALLER`:** Track `(Type, Method)` deletions (`Advisory` when unambiguous) and cache workspace/tsconfig resolution on `graph.Graph` (eliminating `refactor_types.go:287` loop).

### 2.4 AST Mutation Schemata (`internal/verify/mutate.go`, `mutate_ast.go`)
- Generate AST-valid diff mutants via `go/ast` & `gotreesitter`: boundary/relational, logical/negation, arithmetic, and statement-level return/guard replacement (skipping `const` expressions).
- Coverage-guided pruning via baseline `go test -coverprofile` / pytest / vitest coverage (reporting `UncoveredDiffLines`).
- **Single-Compile Schemata (Go, JS/TS, Python):**
  - Go: generate `000_loup_mutant.go` (sorts before `A*.go` so `init()` sees `LOUP_MUTANT`), wrap boolean expressions as `(__loupMut("id") && (mut)) || (!__loupMut("id") && (orig))` and statement-level returns/guards, compile per-package into `loup-mut.test` + `exeExt` (`.exe` on Windows), run with `cmd.Dir = pkgDir` and isolated per-worker `TMPDIR` across `min(4, GOMAXPROCS)` workers (with serial retry on port/lock errors and `--mutate-jobs=1`; single-mutant fallback on compile error).
  - Strictly distinguish `KILLED`, `SURVIVED`, `TIMED_OUT`, `NOT_VIABLE` (compile fail NEVER counted as killed!), and `UNCOVERED`; emit `MutationScore`.

### 2.5 Gitleaks-Grade Secrets, Squawk SQL & Structured OpenAPI Diff
- **`secrets.go`:** Pure-Go Aho-Corasick prefilter (~150 LOC) over 60+ vendor rules + `stopwordTrie`; `secretGroup`-only Shannon entropy; Base64 PEM/key probe; `HardBlocker: true` strictly on production code/config; **waivable `SevBlocker`** on test/fixture/doc files for Tier-A vendor prefixes & PEM headers (respecting `// loup:allow` and placeholders); generic hardcoded secret assignment strictly `SevAdvisory` (`len >= 20`, entropy `>= 4.3`, mixed classes, non-UUID/non-path).
- **`sql_lint.go`:** Add `SQL_LOCKING_FK`, `SQL_CONCURRENT_IN_TX`, `SQL_BREAKING_RENAME`, `SQL_MISSING_LOCK_TIMEOUT` (advisory), `SQL_VOLATILE_DEFAULT`.
- **`supply_chain.go`:** Add `PACKAGE_LIFECYCLE_SCRIPT_ADDED` (`preinstall`/`install`/`postinstall`/`prepare` in `package.json`).
- **`env_openapi.go`:** Parse OpenAPI with `go.yaml.in/yaml/v3` + `encoding/json`, resolve `servers[].url`, detect `OPENAPI_BREAKING_CHANGE`.

### 2.6 Hardened Anti-Cheat, AST Baseline & Review Packet v2
- **Anti-Cheat:** `StrengthCounts [5]int` (`L0..L4` histogram) instead of `MaxStrength`; graph-backed `NEW_TEST_NO_SUT_CALL` (counting 1-hop prod-linked test helpers & `httptest`/CLI harnesses so integration tests have 0% FP); local copy-propagation alias + constant folding for `EQUALITY_CHEAT`; all test-file helpers covered by `TEST_HELPER_SABOTAGED`; expand `isAIInstructionFile` (`gemini.md`, `.windsurfrules`, `.clinerules`, `.github/instructions/`, `.codex/`, `.claude/commands/`).
- **AST Baseline (`baseline.go`):** Dual-key `(rule_id, file, enclosing_symbol, normalized_token_hash, occurrence_idx)` + legacy line fingerprint.
- **Review v2 (`internal/review/`):** Per-symbol structural walkthrough on `review.Item`; 6 AST Behavioral Deltas (`guard_removed`, `concurrency_delta`, `side_effect_added`, `risk_param_ast`, `error_handling_ast`, `dependency_delta`); deterministic PR Split Suggestions (`BehavioralLOC > 400`); native **SARIF 2.1.0** (with `partialFingerprints` + `fixes[]`) and **GitHub Inline Review JSON**.

---

## Block 3 — Layout Engine v2, Interactive Offline Studio (`map.html`) & `loup view` v2

### 3.1 Sugiyama Layout Engine v2 (`internal/layout/{layout.go,simplex.go,bk.go,ortho.go}`)
- Tight-span layering (Network Simplex / Coffman–Graham width-bounded), Virtual Dummy Nodes for multi-layer edges, Barycenter + Adjacent-Transpose + crossing-count checkpoint, Brandes–Köpf 4-pass horizontal alignment, True Orthogonal Polyline Routing + Left-Edge Channel Assignment (`8px` pitch, rounded `6px` corners, weight scaling), and Anchored Hub Bus connectors.

### 3.2 Interactive `map.html` v2 (`internal/mapgen/` + `//go:embed assets/*`)
- Split frontend JS/CSS into `internal/mapgen/assets/{style.css,app.js,treemap.js,metrics.js}` embedded via `//go:embed` (zero CDN, strict CSP, every `.go` file `< 600 LOC`!).
- Hard-cap `MapIR` JSON `<= 2 MiB` uncompressed (max 12 PageRank-ranked exports/file, max 250 symbol call edges/domain, full symbol edges scoped to `--scope` or diff domains).
- **Core UX:** Persistent SVG DOM (CSS class toggling, zero wipe-rebuild; fix `selectedEdge` bug), dot-grid + layer swimlanes + elevation cards, Directional Focus (Upstream vs Downstream + hop slider), Shift+Click Path Finder + 1-click `boundary_deny` TOML, Minimap, Breadcrumbs, Command-Palette Search (`/` / `Ctrl+K`), pop-stack `Escape`, URL hash persistence, configurable IDE deep-links (`vscode://`/`cursor://`/`zed://`/`idea://`, opt-out `--no-abs-paths`).
- **Compound Containers & Drill-Down:** Collapsible subsystem compound frames (or Leiden clusters), real orthogonal layout in drill-down, External Ghost Boundary Chips, Level-2 Symbol Call-Graph Inspector.
- **Diff, Health & Flows:** Base-vs-Head `+NEW`/`-REMOVED` edges + Diff Focus dimming (`opacity: 0.16`) + impacted tests; Health **Squarified SVG Treemap** (`Area=LOC|Files`, `Color=CodeHealth|Rework|Complexity|BusFactor`) + clickable co-change arcs (`co_change_guard` TOML) + map-linked tuning proposals; Ordered Flow Walkthrough (`FlowStepEdge` numbered pills + stepper).

### 3.3 `loup view` v2 (`internal/view/`)
- 2D Unicode box-and-arrow ASCII (`--format ascii`, `--compact` for dense LLM mode), auto TTY width & `NO_COLOR`-aware ANSI; Mermaid v11 (`layout: elk` for `>= 12` nodes, subsystem subgraphs, fix `55%`/`60%` footnote bug, centrality-ranked `RenderDiff`); `--format d2`; `--reaches <target>`, `--deps-of <source>`, `--path <from> <to>`.

---

## Block 4 — `loup wrap` v2, Hooks v2 (`<5ms`), CodeScene Analytics, Day-1 Tune & `loup wt`

### 4.1 Dual-Mode `loup wrap` v2 + Recall + TOML Filters (`internal/digest/`, `cmd_wrap.go`)
- Gate Mode (tests/build/lint) + Compact-Stream Mode (exit-0 info commands: `git status/diff/log/show`, `gh pr/issue/run`, `ls/tree/find`, `rg/grep`, `docker ps/logs`, `kubectl get/logs`). **Hard invariant:** non-zero exit codes NEVER drop exit status and ALWAYS fall back to Gate Mode.
- Local zstd tee (`<cacheDir>/wrap-logs/<id>.log.zst`, `0o700` dir / `0o600` files, secret scrubbing before write, `^[a-f0-9]{8,16}$` ID validation, secret-bearing commands hard-exempt from tee/auto-wrap) + `loup wrap recall <id> [--lines A:B | --grep <pat> | --tail N]`.
- `.loup/filters.toml` (added to `IsPolicyFile()`, `shellPolicyWriteRe`, BaseRef/HEAD-trusted; max 64 regexes, `<= 512` bytes, reject quantifiers `> 100`) + `~/.config/loup/filters.toml`.
- Safe `cd <dir> && loup wrap -- <allowlisted>` RHS wrapping (validated via POSIX shell tokenizer with zero expansions) + clean-vs-HEAD `./gradlew`/`./mvnw`; `cmd_class` telemetry + `loup stats --gain` + `loup wrap discover`.

### 4.2 Compaction-Proof `<5ms` Hooks v2 (`internal/hooks/`, `gitrepo.OpenFast`)
- `loup hook pre-compact` (deletes `hook-seen-<hash>-*.mark`, saves branch/dirty/blockers/HEAD-memory snapshot to `compact-<hash>.json`), `loup hook session-start` (`<= 300` tok restore with untrusted-data preamble & Unicode stripping), `loup hook subagent-stop` (honors `StopHookActive` and skips read-only subagents with 0 edits!).
- All marker/snapshot filenames strictly keyed by `shortSHA256(sessionKey)[:12]` (zero path traversal).
- Pure-Go POSIX shell tokenizer (~150 LOC) checking destructive commands strictly in command position.
- `<5ms` hot path: `gitrepo.OpenFast(cwd)` pure-Go `.git` + `HEAD`/`packed-refs` resolution (with `reftable` fallback), precomputed `<20 KiB` `<cacheDir>/jit-index.json` (`path -> {hub, dependents[:5], paired_tests[:4], cochange, health}`), `0.1ms` `os.ReadDir(<commonGitDir>/worktrees)` short-circuit, cached `head-config-<sha>.json`.
- `--scope local|repo|global` (default `local` -> `.claude/settings.local.json`, protected by `shellPolicyWriteRe`) + optional `loup hook git-install`.

### 4.3 CodeScene Analytics & Day-1 Self-Tuning (`internal/analytics/`, `internal/tune/`)
- Consumes Layer-2 `astcore.ComputeFileHealth` for repo/domain aggregates + `HotspotScore = decay_churn_90d * (10 - CodeHealth)` + file-level `TopReworkFiles` + rename-aware `--name-status -M40%` co-change.
- Knowledge Distribution (`internal/analytics/knowledge.go`): `.mailmap`-aware primary owner share, Knowledge Islands (`owner >= 85%` on active hotspots), Repo Bus Factor, Coordination Bottlenecks.
- Layer 8 passes `HotspotScoreByFile` into `verify.Options` / `review.BuildOptions` for `CODE_HEALTH_REGRESSION` (advisory) & 1–10 Delivery Risk score.
- Day-1 Self-Tuning: wire `LoopBreaks`, `SuppressionPressure`, `FixedInNextCommit`, `Digest1ShotFixRate` + Day-1 `refactor_hotspot`, `break_domain_cycle`, `add_wrap_filter`/`enable_auto_wrap`; fix `exportsChanged` multiset key; parallel cached `BacktestRules` + `--dry-run` diff preview.

### 4.4 First-Class `loup wt` & Zero-Footprint `loup init --local` (`internal/worktree/`, `internal/setup/`, `cmd/loup/`)
- `loup wt list|new|merge|claim|release` orchestrated in Layer 8 (`cmd_wt.go` — `internal/worktree` never imports `internal/verify`!):
  - `wt list`: branch, dirty count, ahead/behind, true 3-way conflict probe via `git merge-tree --write-tree` (with automatic Git < 2.38 fallback AND separate `dirty_overlap` column for uncommitted edits!) + semantic contract-consumer collisions.
  - `wt new <branch> [--base <ref>] [--copy-ignored] [--exec "<cmd>"]`: validates `<branch>` via `git check-ref-format --branch` (rejects `-`), passes `--` to `git worktree add`, confines `--copy-ignored` via `os.OpenRoot` + `os.Lstat` (skips symlinks, excludes `node_modules`/`.venv`/`target`/`dist`/`.git`, `<= 1 MiB`/file, `<= 50` files, `0o600` on `.env*`, HEAD-trusted custom list), executes `--exec` strictly from CLI flag via `exec.Command` (zero shell), copy-seeds `facts.cbor.zst`.
  - `wt merge`: Layer-8 `verify.Run` + conflict check -> merge -> cleanup.
  - `wt claim/release`: atomic `<git-common-dir>/loup/leases.json` soft leases (TTL 2h, `<1ms` check in `PreToolUse`).
- `loup init --local`: zero tracked files (`<cacheDir>/local.toml` UX allowlist only, `.claude/settings.local.json`, ephemeral docs); global agent detection (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.config/opencode`, `PATH`); `.agents/skills/loup/SKILL.md`; `<cacheDir>/manifest.json`; `loup doctor` warns when working-tree `loup.toml` diverges from `HEAD`.

---

## Mandatory Post-Block Verification Gate
After EVERY block: `go vet` + full `go test -tags gotreesitter_no_copyleft -count=1 ./...` (all 23 packages + all 3 eval suites) + `CGO_ENABLED=0 go build` + `loup doctor` (`0 files > 800 LOC`) + `loup rule test` (100% DAG PASS) + Adversarial Post-Impl Red-Team Audit + fix ALL findings + re-verify!
