# Loup: Production Hardening, Universal Polyglot Parity & CLI Consolidation Specification

> **Document Purpose:** Brutally honest product & engineering audit comparing Loup's *actual implementation and live dogfooding behavior* against 2025–2026 GitHub state-of-the-art tools across all four pillars, followed by the concrete engineering specification required to make every aspect production-grade.
> **Core Invariants (Non-Negotiable):** Pure Go (`CGO_ENABLED=0`), `-tags gotreesitter_no_copyleft`, single static binary, **zero daemons**, **zero external CDNs**, **`$0 LLM`**, **8-layer acyclic package DAG** (`.loup/rules/loup-dag.toml`), **every non-test source file `<= 800 LOC`**, strict `map.html` CSP (`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;`, exact 2 `</script>` tags, zero `innerHTML`, zero `foreignObject`).

---

## 1. Executive Verdict: Is Loup Ready for Ideal Production Use Today?

**Honest answer: No — not yet.**

Loup already contains **four genuine, defensible category moats** that no single open-source GitHub tool combines in a zero-daemon `$0 LLM` binary:
1. **BaseRef-Trusted Anti-Cheat & Policy Integrity Gate:** `RULE_TAMPERING_IN_CODE_COMMIT`, AST test anti-cheat (`TEST_DELETED`, `ASSERTION_WEAKENED`, `EQUALITY_CHEAT`, `TEST_ONLY_ADDED`, `TEST_SKIP_ADDED`, `TEST_HELPER_SABOTAGED`, `TEST_LITERAL_LEAKED_TO_PROD`), contextual Unicode `RULES_FILE_BACKDOOR`, offline `LOCKFILE_HASH_TAMPERING` / `PACKAGE_LIFECYCLE_SCRIPT_ADDED`, polyglot declarative architecture rules (`arch_rules`), and 4-stage risk-tiered enforcement.
2. **1-Shot Shift-Left Context & AST-Verified Team Knowledge:** `loup ctx` assembling active rules + code-anchored `// loup:invariant:` + team-shared git-tracked memory + AST-verified `docs/kb/*.md` + paired test commands + signature-delta handoffs in one budgeted call.
3. **Zero-CDN Offline Architecture & Diff Studio:** Single-file `file://`-safe `map.html` with strict CSP, blast-radius/diff overlays, and one-click `boundary_deny` / `co_change_guard` TOML generation, plus surgical CLI graph queries (`--reaches`, `--deps-of`, `--path`, `--diff`).
4. **Failure-Clustered Test Distillation & Semantic Multi-Worktree Safety:** Root-cause failure clustering with `os.OpenRoot` source snippets + secret-scrubbed zstd recall, plus bidirectional cross-worktree contract-consumer collision detection and integrity-gated `loup wt merge`.

**However, a four-pillar code audit combined with live dogfooding on `D:\Reps\Loup` exposed four systemic blockers that prevent Loup from working ideally in real production repositories:**
1. **Product Sprawl & Native-Tool Overlap:** 21 top-level commands, 27+ subcommands, and 132 flags try to be 7 products at once. Several features actively duplicate what modern coding agents (Claude Code, Codex CLI, Cursor) or dedicated tools already do better — or chase empirically debunked premises (e.g., JetBrains' 2026 SkillsBench A/B study showing RTK-style raw CLI output compression increases session cost by `+7.6%` at low effort and saves `±0%` at high effort).
2. **Self-Defeating P0 Bugs Proven Directly on Loup's Own Repository:**
   - `loup init --local` writes `auto_wrap = true` while `ApplyLocalOverrides` hard-locks `auto_wrap_allow = false` → triggers an interactive Claude Code `"ask"` modal on *every* `go test` / `pytest` / `npm test`.
   - `facts.cbor.zst` on Loup's own 199-file repo is **543,105 bytes** > `maxPostFactsCacheBytes` (`512 KiB`) → `PostToolUse` `SIGNATURE_CHANGED_IMPACT` is **100% dead on Loup itself**.
   - `jit-index.json` is **20,141 / 20,480 bytes (98.3% full on 199 files)**, and Go package-level `EdgeImports` marks almost every file in `internal/*` as `"hub": true`.
   - `loup_memory(action: "handoff")` writes to `<cacheDir>/session-state.jsonl`, which **zero code in the repo ever reads** (write-only black hole).
   - `loup ctx --task` leaks `// loup:invariant` parser doc-comments (`\` comments`) into `[Invariants & Memory]`.
   - `docs/loup/ARCHITECTURE.md` and `loup view` collapse `cmd/loup` into `other (+7)` (which renders `0 files | 0 LOC` in `map.html`), "Top by PageRank" tables sort strictly A–Z (`browser_other.go` outranks `main.go`), `REPO_MAP.md` drops **100% of Go/Rust structs** (`skeleton.go:299` omits `"struct"` and `"trait"`), `loup view --flow cmd/loup` outputs 3 disconnected helpers with 0 edges, and `loup view --format d2` leaves `roots` as an isolated island.
   - `loup baseline capture` omits `factsByPath` (`cmd_ci.go:336,417`) → AST `StructuralFingerprint` is never written.
   - `BuildGitHubInlineReview` checks file membership rather than diff-hunk line membership → **HTTP 422** on real GitHub PRs.
   - `loup check --fix` has zero built-in rules emitting `Finding.Fix`.
   - `loup init` invokes `InstallSkillAuto` *before* `hooks.Install` (`cmd_ops.go:574` vs `610`) → writes 0 skill files on fresh repos; `loup doctor` fails to recognize `.claude/settings.local.json`.
3. **Go-First Skew & Exploitable Verification Bypasses:**
   - TS monorepos break on `tsconfig` precedence (root shadows app), TS 5.0 array `extends`, `import type` omitted from blast radius, zero JSX/type/default-export `SymbolRef`s, and depth-2 `InferDomain` collapsing 1,200-file apps into 1 card.
   - Python and Rust lack AST reference walkers; Rust ignores `mod foo;`; Java/C# hit a hard `<= 6` files/dir cap in `resolver.go:561` that zeros out package graphs.
   - `SymbolBlastRadius` drops 19 of 20 importers whenever 1 `SymbolRef` resolves (`symbol_edges.go:499-504`).
   - 10 concrete AI agent bypasses in Pillar 2 (notably: `if id != ""` downgrades SQLi/CMDi to `AdvisoryOnly` in `taint.go`, `HasUnknownAssert` disables `ASSERTION_WEAKENED`, 12-char comments bypass `SILENT_ERROR_FALLBACK`, empty-body edits bypass `slop_ast`, `fixtures/` hides live `AKIA`/`sk-proj-` tokens, `Docs.Sources` missing from policy tampering check, `struct_engine` ignores relational `$VAR` bindings and lacks diff-line filtering).
4. **Layout, Latency & Multi-Agent Parity Gaps:**
   - `ortho.go` has only 4 side-gutter slots (`slotIdx % 4` collisions above ~8 long edges); subsystem frames are computed post-hoc and overlap unrelated domains; Go drill-downs have 0 edges.
   - `verify.Run` re-parses changed files 4× and rebuilds full-repo `graph.Build` in `checkCircularDepIntroduced`; `PreToolUse`/`PostToolUse` still spawn `git show` per edit; `loup stats` executes 4 separate `git log -M40%` scans (2 uncached) and scores clean Go files `1.0–2.0/10` on Code Health.
   - Multi-agent hook parity is Claude-centric (`--scope local` silently skips Cursor/Codex/OpenCode; OpenCode `session.idle` cannot block; `SubagentStop` passes `nil` graph).

---

## 2. Competitor Benchmark Matrix (2025–2026 State of the Art)

### Pillar 1 — Context, Graph, Search, Memory & MCP
| Tool | Core Strength | Where Loup Wins Today | Where Loup Loses Today |
| :--- | :--- | :--- | :--- |
| **Claude Code Native** (Glob/Grep/Read + LSP + `.claude/rules/` + Auto-Memory) | Zero MCP schema tax, `<5ms` ripgrep, compiler-exact LSP when installed | 1-shot governance + invariants + team-shared git-tracked memory + AST-verified KB + paired test commands | `loup_search` is strictly worse than Grep (96-tok cap, no snippets, full-disk rebuild on dirty edit); Loup doesn't read `.claude/rules/*.md` |
| **Aider Repo-Map** | Tree-sitter tags + PPR that injects top referenced external definitions | Governance, KB, invariants, test pairing, persistent CBOR cache | Loup's PPR only re-ranks `matchedFiles`; never pulls top neighbor contracts |
| **Serena (MCP)** | Full LSP symbol/rename/type accuracy | Zero daemon, zero per-lang LSP setup, ~5× smaller MCP schema | Loup's export-only graph + no intra-file edges cripples `refs`/`trace` on private/internal code |
| **Sourcegraph SCIP / Zoekt** | Compiler-exact SCIP + sub-10ms inverted trigram search with snippets | Single binary, zero server/CI infra | Loup's `CodeSearchIndex` truncates files at 96 tokens / 220 trigrams and returns no line numbers |
| **`codebase-memory-mcp` / GitNexus** | Full AST call graphs including internal/private symbols | Lean binary, zero DB daemon, Apache-2.0, BaseRef security + verify | Loup drops unexported symbols & intra-file edges and caps at 256 refs/file |

### Pillar 2 — Verification Gate, Rules, Security, Mutation & Review
| Tool | Core Strength | Where Loup Wins Today | Where Loup Loses Today |
| :--- | :--- | :--- | :--- |
| **Semgrep / Opengrep** | Cross-file CFG taint, 30+ langs, thousands of rules | Zero-config AI anti-cheat, policy-tampering guard, architecture rules | `taint.go` is line-regex on TS/Py and bypassed by `if id != ""` on Go |
| **ast-grep (`sg`)** | Fast Rust tree-sitter patterns, shared relational metavars, CLI rewrite | Pure-Go single binary, BaseRef-trusted rule loading | `struct_engine.go` drops decl patterns, ignores relational `$VAR` binds, `O(R×F)` re-parse, no diff-line filter |
| **Gitleaks / TruffleHog** | 150–800+ secret detectors, checksums, live verification | Integrated offline lockfile + Unicode + AI anti-cheat in one gate | Short noisy AC keys, `fixtures/` hard-blindness, missing AWS secret/Azure/GCP/BasicAuth |
| **dependency-cruiser / ArchUnit / import-linter** | Mature ecosystem-specific architecture enforcement | Single polyglot TOML config, BaseRef trust, transitive witness paths, embedded fixtures | Missing `!negation` globs, `{a,b}` braces, `exclude_tests`, `deny_external` |
| **Stryker / mutmut / gremlins** | Full AST mutation + coverage filtering | Fast Go boolean schemata + `-cover` inside single binary | Non-Go uses line-regex; ESM Vitest breaks (`NODE_PATH`), Py misses `True`/`False`/`and`/`or`, Rust runs full workspace |
| **CodeRabbit / Qodo / Graphite** | Rich inline PR summaries & suggestions | `$0 LLM`, `<1s`, deterministic contract/blast-radius/waiver packets | Unrendered `DeliveryRisk`/`SplitSuggestions`/`Walkthrough`, regex `deltas_ast`, GitHub HTTP 422 on non-hunk lines, 72 KB uncapped output |

### Pillar 3 — Visualization, CLI Views & Living Docs
| Tool | Core Strength | Where Loup Wins Today | Where Loup Loses Today |
| :--- | :--- | :--- | :--- |
| **D2 + TALA / ELK** | Compound-aware orthogonal routing, whiteboard symmetry | Auto-generated from AST ($0 manual DSL), interactive diff/blast-radius Studio | 4-slot gutter overflow, post-hoc overlapping subsystem boxes, D2 root-edge starvation |
| **CodeScene (CodeCity)** | Multi-level zoomable hotspot treemap + calibrated 1–10 Code Health | Local `$0` single binary + architecture graph + verify gate | 1-level flat treemap, miscalibrated CodeHealth (1.0–2.0 on clean Go files), slow uncached git logs |
| **Swimm / DeepWiki** | Swimm: AST-synced docs; DeepWiki: rich LLM prose | `$0 LLM`, offline CI-verified `docs/kb/*.md` + Obsidian wikilinks | `REPO_MAP.md` omits all `struct`s, alphabetical "PageRank", `other (+7)` erases `cmd/loup`, `Auto-discovered module domain` boilerplate |

### Pillar 4 — Compaction, Hooks, Analytics, Tune, Worktrees & DX
| Tool | Core Strength | Where Loup Wins Today | Where Loup Loses Today |
| :--- | :--- | :--- | :--- |
| **RTK (`rtk-ai/rtk`)** | 125+ CLI output filters | Failure clustering + `os.OpenRoot` snippets + zstd secret-scrubbed recall | `CompactStream` is dead code under AutoWrap (and RTK's raw CLI compression failed JetBrains' 2026 SkillsBench A/B test!) |
| **Claude Code Hooks / Lefthook `ai:`** | Native multi-agent hook orchestration | AST anti-cheat, POSIX `shell_tok` recursion, 3-strike loop breaker, HEAD-trusted policy | `--local` ask-modal storm, 512 KiB/20 KiB dead cache caps, `git show` per edit, broken non-Claude local/stop parity |
| **`claude -w` / `worktrunk` / `gwq`** | Effortless worktree creation, shell switch, dep setup | Cross-worktree semantic contract collision + integrity-gated `wt merge` + soft leases | Missing `wt rm/prune`, invisible in `loup help`/README, shallow `.env*`-only `--copy-ignored` |

---

## 3. Master Feature Verdict Registry (`KEEP` / `UPGRADE` / `REDESIGN` / `CUT`)

| Pillar | Component / Command | Verdict | Action Summary |
| :---: | :--- | :---: | :--- |
| **1** | `loup ctx` & `skeleton.go` | **UPGRADE** | Fix `struct`/`trait` omission, `loup:invariant` doc-comment leak, PPR neighbor injection, lazy search load, monorepo `InferDomain` |
| **1** | `internal/astcore` (Go/TS/Py/Rust/Universal) | **UPGRADE** | Add Py/Rust AST ref walkers, TS JSX/types/default/local exports, Rust `mod`/`impl`, Go 2-param generics, Universal bindings/qualifiers/ParentSym |
| **1** | `internal/graph` (CSR, resolver, manifests, symbol_edges) | **REDESIGN** | Index internal symbols + intra-file edges; fix `tsconfig` order + TS 5.0 array `extends` + `EdgeTypeImports`; remove Java/C# `<=6` dir cap; union-not-replace `SymbolBlastRadius`; blend symbol-calls into `FileCentrality` |
| **1** | `internal/docindex/code_search.go` & `loup_search` | **REDESIGN** | Either build real incremental inverted trigram+BM25 index with line snippets + CLI `loup search` (zero 96-tok cap, zero full-disk rebuild), OR remove `loup_search` from MCP and reserve BM25 strictly for `ctx --task` |
| **1** | `loup kb` + `docs/kb/*.md` + `loup docs audit` | **KEEP / UPGRADE** | Keep AST-verified KB & context bloat audit; natively ingest `.claude/rules/*.md` (`paths:` frontmatter); fix `ParentSym.Name` matching; audit `.cursor/rules/*.mdc` & `GEMINI.md` |
| **1** | `loup remember` (`.loup/memory.jsonl`) | **UPGRADE** | Unify into single `.loup/memory.jsonl` (retire split `.loup/memory.md`), wire `--supersede`/`--forget`, fix write-only `session-state.jsonl` |
| **1** | `loup mcp` | **REDESIGN** | Singleflight snapshot build, incremental search patch, hide `save` when read-only, disambiguate `read`, sync README/help (real tool list) |
| **2** | BaseRef Trust, 4-Stage Policy, `RULES_FILE_BACKDOOR`, Supply Chain | **KEEP** | Close `Docs.Sources` tampering gap, `--worktrees` BaseRef rules, non-AST `loup:allow` directives, private PyPI + pnpm v9 URLs |
| **2** | Test Anti-Cheat & Prod Reward-Hacking (`anticheat.go`) | **UPGRADE** | Close `HasUnknownAssert`, `move-symbol`, table-padding, non-Go alias-cheat, Rust `HelperFailCalls`, Python `sut` hardcode, `switch`/`match` prod branches |
| **2** | `slop_ast.go` & `slop_guard.go` | **UPGRADE** | Catch gutted-body catch/if-err blocks via deleted-line overlap; remove 12-char comment bypass; pool CST parses |
| **2** | `taint.go` | **REDESIGN** | Rewrite on `gotreesitter` CST for TS/Py/Rust/Java/C# + Go; remove `if id != ""` downgrade; require true sanitizers; catch destructuring, multi-line calls, Node `exec()` |
| **2** | `struct_engine.go` & `arch_rules.go` | **REDESIGN / UPGRADE** | Fix decl matching, thread `$VAR` binds into relational ops, pre-compile once, diff-line filter `.loup/rules/*.toml`; add `!negation`, `{a,b}`, `exclude_tests`, `deny_external` |
| **2** | `autofix.go` (`loup check --fix`) | **UPGRADE** | Attach safe built-in `TextEdit`s (`UNUSED_LOUP_ALLOW`, `TEST_ONLY_ADDED`, `RULES_FILE_BACKDOOR`, `SQL_LOCKING_INDEX`, `ENV_VAR_UNDOCUMENTED`) and re-verify post-fix |
| **2** | `mutate.go` / `mutate_ast.go` | **REDESIGN** | Upgrade non-Go to `gotreesitter` CST mutators + symlinked `node_modules` for ESM + per-crate Rust; skip equivalent Go `err != nil`/log mutants |
| **2** | `baseline.go`, `callgraph_check.go`, `orphaned_check.go`, `secrets_ac.go` | **UPGRADE** | Wire `factsByPath` in `baseline capture`; O(Δ) incremental cycle check; resolve `DEPRECATED_SYMBOL_USED` via imports; clean AC short keys + checksums + AWS/Azure/GCP/BasicAuth |
| **2** | `DUPLICATE_HELPER_REUSE` (`minhash.go`) | **REDESIGN** | Retain callee names + 64-lane weighted shingles (fixes 100% false clones on Loup itself), or move to opt-in diagnostics |
| **2** | `OPENAPI_BREAKING_CHANGE` (`env_openapi.go`) | **REDESIGN** | Either real `yaml.Node` + `$ref` + body/response/enum diff, or keep route-drift + optional `oasdiff` bridge |
| **2** | `internal/review` (`review.go`, `deltas_ast.go`, `sarif_github.go`) | **UPGRADE** | Render `DeliveryRisk`/`SplitSuggestions`/`Walkthrough`; add `--budget` cap; CST-based `deltas_ast`; fix GitHub PR HTTP 422 via hunk-line filtering |
| **3** | `internal/layout` + `internal/graph/leiden.go` | **REDESIGN** | Protect roots before Scale Cap; true 2-phase Leiden; compound-aware ordering; real Network Simplex + dummy-preserving BK; dynamic gutter sizing & coordinated channel allocation |
| **3** | `internal/mapgen` (`map.html` Studio) | **UPGRADE / REDESIGN** | Fix `other (+N)` real metrics, zero card text overlap, Go/Java/C# intra-domain `SymbolEdges` in drill-down, `changed > centrality > LOC` 40-file cap, 2-level nested CodeCity treemap, real call-graph Flow Tracer anchored to SVG path midpoints, directed `focusSet` |
| **3** | `loup view` (`--reaches`, `--deps-of`, `--path`, `--diff`, `--format d2`, `--flow`) | **UPGRADE** | Fix D2 hub starvation + D2 in query modes; entrypoint-ranked `--flow`; word-safe ASCII wrapping |
| **3** | `loup view --box` (fake 2D ASCII boxes) | **CUT** | Visually deceptive static column-10 arrows; replace with clean wrapped stratified ASCII + Mermaid/D2 |
| **3** | `loup docs` (`OVERVIEW.md`, `ARCHITECTURE.md`, `DATA.md`, `METRICS.md`) | **UPGRADE** | Auto-extract package/README summaries; non-HTTP CLI/MCP/config surface in `DATA.md`; `n/a` vs `0.0%` in `METRICS.md`; default ephemeral |
| **4** | `loup wrap` Gate Mode (Clustering + Snippets + zstd Recall) | **UPGRADE** | Surface warnings/`0 tests run`/skips on exit 0; support `ENV=val` prefixes & trailing `2>&1` |
| **4** | `loup wrap` `CompactStream` (`git`/`ls`/`rg`/`gh`/`docker`/`kubectl`), `loup digest`, `wrap discover`, `stats --gain` | **CUT** | Dead code / vanity metrics debunked by JetBrains SkillsBench; fold `--sarif/--junit/--stdin` into `loup wrap` only |
| **4** | `loup hook` (Guardrails, Loop Breaker, Compaction Lifecycle, AutoWrap) | **UPGRADE / REDESIGN** | Fix `--local` ask-modal storm; fix 512 KiB / 20 KiB cache caps & Go hub FP; eliminate `git show` on hot path; wire graph into `SubagentStop`; fix multi-agent local/stop parity |
| **4** | `loup stats` & `loup tune` | **REDESIGN / CUT** | Cut standalone vanity BI & Bus Factor/Knowledge Islands; merge 4 `git log` passes into 1 cached pass; recalibrate CodeHealth (1–10) as live anti-slop guardrail in `check`/`ctx`/`map`; move `BacktestRules` to `loup rule backtest` and cut non-applicable `tune` prose proposals |
| **4** | `loup wt` | **REDESIGN** | Reposition as **universal semantic safety & merge gate** automatically protecting `claude -w`, `worktrunk`, and `git worktree`; add `wt rm`/`prune`, nested `.env` copy, and document in `loup help` & `README.md` |
| **4** | CLI Surface & Onboarding (`loup init`, `loup doctor`) | **REDESIGN** | Consolidate 21 commands → **8 core verbs** (+ hidden aliases); make zero-footprint local mode default (`--team` for repo/CI files); fix `InstallSkillAuto` order & `doctor` local hook check; pin GitHub Action tag; print Day-1 Structural Diagnostic |

---

## 4. Detailed Engineering Specification (5 Sequential Blocks)

### Block A — P0 Credibility, Correctness & Self-Defeating Bug Fixes

Zero new concepts — fix every defect empirically proven on `D:\Reps\Loup` and real PRs:

1. **Eliminate the Claude Code `--local` Approval-Prompt Storm (`internal/setup/local_init.go`, `internal/hooks/autowrap_jit.go`):**
   - Set `auto_wrap = false` by default in `InitLocal` (matching `defaultLoupTOML`).
   - Respect Claude Code's actual `PreToolUse` contract (Claude ignores `updatedInput` unless `permissionDecision` is present): for `agent == "claude"`, do **NOT** emit `updatedInput` at all unless `cfg.Hooks.AutoWrapAllow == true` (committed in `HEAD:loup.toml`) OR explicit opt-in `hooks.auto_wrap_mode = "ask"` is set; surface a clear `[RISK]`/`[INFO]` hint in `loup doctor` when `auto_wrap = true` without `auto_wrap_allow = true`.
2. **Eliminate Dead Hook Cache Caps & Go Hub False Positives (`internal/hooks/autowrap.go`, `jit_context.go`, `hook_index.go` — split from 772-LOC `autowrap_jit.go`):**
   - Replace `maxPostFactsCacheBytes = 512 KiB` with a worktree-isolated `<cacheDir>/hook-index.cbor.zst` stamped with `{SchemaVersion, HeadSHA, ParserSpecHash}` storing `{path -> {exports_sig_hash, sym_dependents[:8], paired_tests[:4], invariants[], health, hotspot}}` (Layer 8 passes optional `hotspotByFile map[string]float64` into `hooks.WriteHookIndex` so `dag-hooks-isolation` stays 100% pure — `hooks` NEVER imports `analytics`!). On `HeadSHA` mismatch, treat `invariants` and `exports_sig_hash` as stale.
   - Raise `maxJITIndexJSONBytes` from `20 KiB` to `256 KiB` (or serve from `hook-index.cbor.zst`); compute `Hub` strictly from **symbol-level dependents (`symFileIn`)** while keeping `EdgeImports` fallback for `Dependents` when `symFileIn` is empty (preserves unit-test contracts while eliminating false Go package-level `"hub"` JIT warnings).
   - Fix `internal/astcore/directives.go`: anchor `// loup:invariant:` / `# loup:invariant:` / `-- loup:invariant:` strictly at the start of line-comment bodies (`(?i)^(?://|#|--)\s*loup:invariant\s*:\s*(.+)`) so backticked/mid-sentence documentation comments never leak into `[Invariants & Memory]`.
3. **Close the Write-Only `session-state.jsonl` Black Hole (`cmd/loup/cmd_mcp.go`, `cmd/loup/cmd_docs.go`, `cmd/loup/cmd_mcp_tools.go`):**
   - Implement `readBoundedSessionHandoff(cacheDir, branch string, limit int) []SessionNote` and inject the latest 3–5 branch-matching handoff notes into `loup://handoff`, `buildDiffContextBundle` (`loup ctx --diff`), and `loup_memory(action: "search")`.
4. **Fix Onboarding & Dogfooding Bugs (`cmd/loup/cmd_ops.go`, `internal/setup/init.go`):**
   - In `cmdInit`, execute `hooks.Install` *before* `InstallSkillAuto` (and pass `detectedAgents` explicitly to `InstallSkillAuto`) so fresh repos actually receive `SKILL.md` / `.cursor/rules/loup.mdc`.
   - In `inspectAgentHooks` (`setup/init.go`), recognize `.claude/settings.local.json` and global hooks (`~/.claude/settings.json`) so `loup doctor` reports `[PASS]` for local installs.
   - Pin generated `.github/workflows/loup-check.yml` to a tagged release (`seaG7/Loup/action@v1` / version placeholder) instead of mutable `@main`.
5. **Fix Self-Dogfooding Visualization & Docs Credibility Bugs:**
   - **Protect Entrypoints/Roots Before Scale Cap (`internal/layout/layout.go`):** Identify `inDeg == 0 && outDeg >= 3` roots and manifest entrypoints (`cmd/*`, `apps/*`, `main.*`) *before* Stage 1 Scale Cap so `cmd/loup` is never swallowed into `other (+7)`. Run Transitive Reduction including root edges (or connect roots only to minimal top-layer covers).
   - **Real Metrics on `other (+N)` (`internal/mapgen/mapgen.go`):** Aggregate `FileCount`, `TotalLOC`, weighted `CodeHealth`, `ReworkRate`, and member domain list into any synthetic `other (+N)` card.
   - **Symbol-Weighted `FileCentrality` (`internal/graph/graph.go`):** Blend `0.50 * normImportPR + 0.25 * normImportFanIn + 0.25 * normSymRefFanIn` (with `exportedSymCount` tie-break) so Go/Java/C# intra-package files rank by real architectural importance instead of A–Z (`main.go` beats `browser_other.go`).
   - **Include `"struct"`, `"trait"`, `"enum"` in `REPO_MAP.md` (`internal/docs/skeleton.go:299`):** Rank Core Abstractions by `fileCent * (1 + log2(1 + callerCount))`, truncate doc summaries on word boundaries, and reserve slots for top `inDeg == 0` entrypoints.
   - **Fix `loup view --flow`, `--format d2`, and `--compact`:** Rank `--flow` seeds by entrypoint/out-degree score (never A–Z) traversing `EdgeCalls` first; split D2 hub edge budget cleanly (`<=8` root edges + `<=8` foundation edges) and add D2 output to `--reaches`/`--deps-of`/`--path`/`--flow`/`--diff`; wrap compact ASCII lines on word boundaries (never `i...`) and exclude test files in scoped `view`.
   - **Eliminate Docs Boilerplate (`internal/docs/docs.go`):** Auto-extract Go package comments / Python docstrings / nearest `README.md` first sentence (fallback: `"Key types: ... (N files, M LOC)"`); render CLI/MCP/Config surfaces in `DATA.md` and omit empty HTTP/SQL sections; render `n/a (insufficient history)` instead of `0.0%` in `METRICS.md`.
6. **Fix Broken Verify / Baseline / Review Wiring:**
   - Wire `factsByPath` and `repoHasPostgres` into `cmdBaseline capture` and `tighten` (`cmd/loup/cmd_ci.go:336,408,417`) so AST `StructuralFingerprint` activates.
   - Fix **GitHub PR Review HTTP 422 (`internal/review/sarif_github.go:143`):** Pass actual right-side diff hunk line ranges (`addedLinesByPath` / `diffHunksByPath`) into `BuildGitHubInlineReview`; any finding whose `Line` is outside a PR hunk goes into `outOfDiffNotes` in the review `Body` instead of `Comments[]`.
   - Render `DeliveryRisk`, `SplitSuggestions`, and per-file `Walkthrough` (with `HealthDelta`) in `review.Packet.FormatText()` and `FormatMarkdown()`, and add `--budget` (default `4000` tokens for text/markdown, capping `Items` / `Advisories` cleanly so huge commits don't dump 72 KB).

---

### Block B — CLI Consolidation, Unified Knowledge & Zero-Friction Onboarding

**Goal:** Shrink **21 commands / 132 flags** down to **8 razor-sharp daily verbs** (retaining hidden backwards-compatible aliases for deprecated commands so existing CI scripts never break):

1. **8-Verb Consolidated CLI Surface (`cmd/loup/main.go`):**
   - `loup init [--team] [--ci ...] [--hooks ...] [--skill] [--mcp] [--dry-run] [--uninstall]`:
     - **Default (bare `loup init`) = zero-footprint local mode** (`<cacheDir>/local.toml` + local hooks + ephemeral docs + instant **Day-1 Structural Diagnostic**: cycles, >800 LOC files, high-fan-in hubs, context hygiene). Zero tracked repo files touched!
     - Passing `--team` OR explicit team-scoped flags (`--ci github|gitlab`, `--skill`, `--mcp`) automatically runs team mode (preserves backwards compatibility with existing CI scripts & `main_test.go`!).
   - `loup ctx [--task "<intent>"] [--diff] [--budget N] [targets...]`
   - `loup check [range] [--ci] [--fast|--mode ...] [--uncommitted] [--review] [--fix] [--mutate] [--worktrees] [--baseline capture|tighten] [--changed-tests] [--format ...]` (absorbs `ci`, `review`, `changed`, `baseline`; keep hidden aliases).
   - `loup wrap [recall <id>] [--budget N] [--sarif|--junit|--stdin|--from-gh] -- <cmd>` (absorbs `digest`; **cut** `CompactStream` for `git`/`ls`/`rg`/`gh`/`docker`/`kubectl`, `wrap discover`, and `stats --gain`; update `v3_block4_test.go` and keep `.loup/filters.toml` strictly for custom noisy test/build runners).
     - On Gate Mode exit 0, scan raw output for `[no test files]`, `0 passed`, `SKIP`, and compiler `warning:` lines and append a compact counter (`| 2 warnings, 4 skipped`) so silent regressions are never hidden.
     - In `AutoWrap`, strip leading `ENV=val` assignments via `commandTokens()` and benign trailing `2>&1` redirection before allowlist matching.
   - `loup map [--scope <domain>] [--diff ...] [--open] [--ascii|--mermaid|--d2] [--reaches|--deps-of|--path|--flow]` (absorbs `view`; **cut** fake 2D `--box`).
   - `loup rule <test|backtest [--last N]>` (absorbs `BacktestRules` from `loup tune`; hide `loup tune` and standalone `loup stats` from primary help while preserving `internal/tune.GenerateProposals` API for `eval/adapt-analytics` and surfacing cached hotspots & CodeHealth directly inside `check`, `ctx`, `map`, and `loup_impact`).
   - `loup wt <list|new|merge|rm|prune|claim|release>` (documented in `loup help` and `README.md`; auto-detects `claude -w` and `worktrunk` worktrees).
   - `loup kb` / `loup remember` / `loup doctor` / `loup hook` / `loup mcp` (power & plumbing verbs).
2. **Unified Knowledge Primitive & `.claude/rules/` Native Support:**
   - Standardize writes on **one** machine-readable team memory file (`.loup/memory.jsonl`), **keeping read-only legacy fallback** for `.loup/memory.md` across `docindex` and `hooks` (backwards compatible!), and finish the CLI lifecycle (`loup remember --supersede <id> "<text>"`, `--forget <id>`, `#Symbol` anchor verification in `--prune`).
   - **Killer Interop Feature:** Teach `internal/docindex` + `internal/verify/kb_check.go` + `internal/docs/ctx.go` to natively ingest `.claude/rules/*.md` (`paths:` frontmatter) and `.cursor/rules/*.mdc` (`globs:` frontmatter) with `ExplicitApplies = true`. **Anti-FP Guard:** Downgrade inferred backtick drift inside non-`docs/kb/` native agent rule files to **`SevAdvisory`** (keeping `SevBlocker` strictly for `docs/kb/`), so teams get zero Day-1 PR block storms while gaining cross-agent `loup ctx` delivery and drift visibility!
   - Expand `loup docs audit` to scan `.claude/rules/*.md`, nested `CLAUDE.md`, `.cursor/rules/*.mdc`, `GEMINI.md`, ESLint/`pyproject.toml`/Clippy configs, and camelCase/snake_case symbols; wire `docindex.FindRedundantProse` (Layer 4 — NEVER importing `internal/tune` from `internal/setup`!) into `cmdDoctor`.
3. **True Multi-Agent Hook Parity & Sub-15ms Hot Path:**
   - Eliminate `git show HEAD:<rel>` spawns on hot hooks WITHOUT fragile custom Git packfile parsers:
     1. `hook-index.cbor.zst` (keyed by `headSHA` from `OpenFast`) serves committed-HEAD invariants + exports + dependents in `<3ms` with **0 git forks** on `PreToolUse`.
     2. In `HandlePost`, cache fetched `HEAD:<rel>` blobs in `<cacheDir>/head-blobs/<headSHA[:12]>-<pathHash>.zst` (evicting old SHAs): 1 `git show` on first edit of a file per commit, `<3ms` disk-cache hit with 0 git forks on every subsequent edit.
   - Fix `InstallWithScope(..., "local")`: check `git ls-files --error-unmatch` before touching `.cursor/hooks.json` or `.codex/hooks.json` (never overwrite tracked team files in local mode — print an explicit hint recommending `--scope global` or `loup init --team`); if untracked, support local git-excluded install via `.git/info/exclude`.
   - Fix OpenCode `session.idle` non-blocking behavior (or document exact blocking surface), verify Codex CLI hook event names, and pass `hook-index` / warm graph into `HandleSubagentStop` so subagents cannot bypass `boundary_deny` or broken-caller checks.
   - Dogfood `loup init` (local mode) directly on `D:\Reps\Loup` and synchronize `README.md` + `printUsage*()`.

---

### Block C — Universal Polyglot Graph, Context & Sharp MCP

**Goal:** Eliminate Go-first skew so Loup works with equal precision on TypeScript/Next.js monorepos, Python/FastAPI/Django, Rust Cargo workspaces, and Java/C#/Kotlin repositories.

1. **Multi-Language Resolver & Manifest Fixes (`internal/graph/manifests.go`, `resolver.go`, `graph.go`):**
   - **TSConfig Precedence:** Sort `tsPaths` by `len(scopeDir)` descending so `apps/web/tsconfig.json` ALWAYS overrides root `tsconfig.json`.
   - **TSConfig 5.0+ `extends`:** Unmarshal `Extends` via `json.RawMessage` supporting both `string` and `[]string`, and resolve workspace package extends (`@acme/tsconfig/...`) via `discoverJSWorkspaces`.
   - **TypeScript `import type`:** Emit `model.EdgeTypeImports` — explicitly **included** in `BlastRadius`, `SymbolBlastRadius`, `DirectDependents`, `DomainEdges`, `loup_impact`, `loup view --reaches/--deps-of`, and `arch_rules` (with optional `allow_type_only = true`); explicitly **excluded** from runtime cycle checks (`graphPkgDirSCCs`).
   - **Python Source Roots:** Parse `pyproject.toml` (`[tool.poetry.packages]`, `[tool.setuptools.packages.find]`, `[tool.uv.workspace]`, `[tool.pytest.ini_options].pythonpath`) and auto-discover parent dirs of `__init__.py` packages.
   - **Java / C# / Kotlin Universal Resolution:** Remove the fatal `len(ids) <= 6` cap on `byDirSuf` (`resolver.go:561`); build a language-partitioned `(family, packageDir, symbolName) -> fileID` index and populate `ImportSpec.Bindings` from imported class/type leaf names.
   - **Adaptive Monorepo `InferDomain`:** Detect workspace/package roots (`go.mod`, `package.json`, `Cargo.toml`, `pyproject.toml`, `pom.xml`), strip noise segments (`src/`, `lib/`, `app/`), auto-descend one level when a domain exceeds `>35` prod files and has subdirectories with `>=3` files (e.g., `apps/web/src/features/billing` -> `web/billing`), and allow `[domains]` glob overrides in `loup.toml`.
2. **AST Parity Across All Tier-1/Tier-2 Languages (`internal/astcore/`):**
   - **Go:** Support `*ast.IndexListExpr` in `recvTypeName` (`go_parser.go:692`) for 2+ type-param generic methods.
   - **TS/TSX:** Extract JSX component refs (`jsx_opening_element`, `jsx_self_closing_element`), TS `type_identifier` refs, callback argument identifiers, local `export { a, b }` export flags, anonymous `export default function` (name `"default"`), `enum_declaration`, and normalize `method_definition` -> `"method"` & `function` -> `"func"`.
   - **Python:** Replace line-regex `extractCallSites` with single-pass `extractPyASTRefs` Tree-sitter walk (module-level calls, `@Depends(...)` decorators, class bases -> `EdgeExtends`, type annotations), set `ParentSym = clsName`, and extract Python docstrings into `DocSummary`.
   - **Rust:** Extract `mod foo;` declarations as file imports; add `extractRustASTRefs` (calls, macro calls, `impl Trait for Type` -> `EdgeExtends`, `ParentSym` from enclosing `impl` block); index `type`/`const`/`static`.
   - **Universal (Java/C#/Kotlin/etc.):** Extract `Qualifier` on member calls, populate `ParentSym` from enclosing class/struct/interface, and fix `kb_check.go:739` (`symbolMatchesTarget`) to match `ParentSym + "." + Name`.
3. **Complete Graph Semantics (`internal/graph/graph.go`, `symbol_edges.go`):**
   - Add a **distinct `model.NodeInternalSymbol`** kind (so existing `NodeExportedSymbol` callers in `docs/audit.go`, `doc_drift.go`, `docs_attach.go`, `flow_diff.go` never leak private symbols!), qualify `CanonicalID` with `ParentSym` + line disambiguator for duplicate names (`init`, unexported methods), and index **intra-file edges** so `loup_symbol(refs|trace)` works on private functions, `cmd/*`, and inline Rust `#[cfg(test)]`.
   - Raise `maxCachedRefsPerFile` from `256` to a bounded `512/file` (prioritizing cross-file/qualified refs over bare local builtins so `facts.cbor.zst` stays compact) and bump `model.CacheSchemaVersion`.
   - **Fix `SymbolBlastRadius` Suppression (`symbol_edges.go:499-504`):** Never hide `EdgeImports` dependents just because 1 `SymbolRef` resolved! Union `symFileIn` with `EdgeImports` (ranking symbol-verified callers above import-only callers), restricting Go package-level pruning strictly to files with verified full-coverage AST refs.
4. **Upgrade `loup ctx` PPR, Incremental Search & MCP (`internal/docs/`, `internal/docindex/`, `cmd/loup/cmd_mcp*.go`):**
   - **Aider-Style PPR Neighbor Injection (`ctx_ppr.go`):** Reserve up to 20% of the file-skeleton budget to inject top 2–3 highest-PPR referenced external neighbor contracts (referenced symbols' signatures + line ranges only), eliminating 2–3 follow-up `Read` calls per task. Gate `renderReusableHelpers` by BM25 score threshold. Delete dead functions (`bm25SearchCodeFiles`, `writeFileContextBlock`, `compactKBBody`).
   - **Fix `CodeSearchIndex` (`code_search.go`) & MCP Snapshot (`cmd_mcp.go`):**
     - **Decided Architecture (Bounded Incremental BM25F+Trigram + Lazy Disk Snippets):** Raise caps to bounded `1024` unique tokens/file and `1024` trigrams/file (skipping generated/minified files `>128 KB` so `search.cbor.zst` never balloons on 5k-file repos), store per-doc `ContentHash` for **true incremental patching** on dirty edits (zero full-repo disk re-reads!), bump `SearchCacheSchemaVersion`, fix `HTTPServer` acronym tokenization, remove `"error"`, `"import"`, `"type"`, `"string"`, `"get"`, `"set"` from stopwords, extract `file:line` + enclosing symbol + 1-line snippet lazily from disk **only for the final top-K hits**, and expose `loup search "<query>"` in CLI.
     - Wrap `getSnapshot` in a `sync.Mutex` singleflight gate; lazily load `searchIdx` in `cmd_docs.go` only when `--task` or unresolved targets exist; dynamically omit `"save"` from `loup_memory` schema unless `--allow-memory-write` is set; return a disambiguation list in `loup_symbol(read)` when `file` is omitted and >1 symbol matches.

---

### Block D — Hardened Verify Engine, Single-Parse CST, Real Taint/Struct-Engine & Auto-Fix

**Goal:** Eliminate redundant parsing, close all 10 Red-Team bypasses, achieve near-zero FP discipline, and make `loup check --fix` and `--mutate` genuinely useful across languages.

1. **Single-Parse Shared CST Context & `O(Δ)` Graph Checks (`internal/astcore/`, `internal/verify/engine_pipeline.go`, `callgraph_check.go`):**
   - Add a **Layer-2 (`internal/astcore`)** pooled `ParsedCST` helper (per-grammar `sync.Pool`, explicit `Release()`); parse each changed file **once** inside `verify.Run` with `defer` cleanup, sharing `{Tree, AddedLines, RemovedLines, BaseBytes, HeadBytes}` across `slop_ast`, `taint`, `struct_engine`, and `supply_chain` (zero `verify <-> review` DAG violation, zero `*gts.Tree` leaks!). `review/deltas_ast.go` uses `astcore`'s pooled parser independently only when `loup review` runs.
   - Replace full-repo `graph.Build(repoRoot, baseFiles)` in `checkCircularDepIntroduced` with an **incremental delta overlay** on the existing CSR graph (`O(Δ)`).
   - In `--ci` / `A..B` mode, overlay `headRef` changed files onto `g` (just like `cmd_wt.go` now does!) so `ORPHANED_NEW_FILE` and `PARTIAL_REFACTOR_BROKEN_CALLER` never leak working-tree state.
   - Skip cold `ComputeHotspots` in `loup check` unless `--review` is passed (load warm `<cacheDir>/hotspots-<headSHA[:12]>.json` if present at 0ms cost); merge `ComputeHotspots` + `ComputeCoChanges` + `ComputeCodeSurvival` into a single cached `git log` pass when analytics run.
   - Recalibrate `astcore.ComputeFileHealth`: clean `<400 LOC` files score `8.0–10.0/10` (fixing the `1.0–2.0/10` miscalibration on Loup itself) while preserving `Score < 10.0` whenever `MaxNesting >= 4` or `CC >= 20` (preserving `mapgen/v3_block3_test.go`).
2. **Close All 10 Red-Team Bypasses:**
   - **Trust & Policy:** Add `Docs.Sources` to `loupTOMLPolicyFieldsChanged`; pass BaseRef `trustedRules` to `loup check --worktrees`; run `RULE_TAMPERING_IN_CODE_COMMIT` before HEAD rule fixtures in `cmdCI`; enable `// loup:allow` / `# loup:allow` / `-- loup:allow` on non-AST text files (`.yml`, `.env`, `.sh`, `.sql`, `Dockerfile`) and fix `sql_lint.go` FixHint syntax to `-- loup:allow`; add `SQL_BREAKING_RENAME` & `SQL_CONCURRENT_IN_TX` to `isCoreIntegrityBlocker` and catch `WITH ... DELETE/UPDATE` CTEs + `SET NOT NULL` locks.
   - **Test Anti-Cheat (`anticheat.go`):** Subtract commit-wide `addedExportedSyms` from `deletedExportedProdSyms` (closes move-symbol trick); replace boolean `HasUnknownAssert` bypass with `UnknownAssertCount` delta; port single-assignment alias copy-propagation (`const expected = actual`) to TS, Python, Rust, and Universal test analyzers; populate `HelperFailCalls` in `rust_sql_parser.go`; fix Python `SUT_MOCKED` (replace hardcoded `"sut"` with actual imported SUT module matching + add Go/TS `vi.spyOn` & alias-path coverage); extract `switch`/`match` arms into `ProdBranches` and promote `ENV_TEST_BRANCH_IN_PROD` to `NoInlineWaiver`; tighten `NEW_TEST_NO_SUT_CALL` stdlib allowlist vs project-symbol calls; prevent table-padding from excusing unrelated deleted tests in the same dir.
   - **Slop Guard (`slop_ast.go`, `slop_guard.go`):** Flag catch/except/if-err blocks whose **body span overlaps deleted lines** (catches gutting an existing catch body without touching the header line); remove the 12-char comment bypass (`isTrivialSwallowComment` -> require explicit `// loup:allow`).
   - **Secrets (`secrets_ac.go`, `secrets.go`):** Remove dead `secretTokenPatterns`; replace noisy 2–3 char AC keywords (`"sk"`, `"pat"`, `"re_"`, `"cio"`, `"-us"`) and hardcoded `[128]bool`; add GitHub CRC32 checksum validation + AWS Secret Key, Azure SAS/conn strings, GCP SA JSON, HTTP Basic Auth URLs, `.npmrc` `_authToken`; on `fixtures/`/`mocks/`/`testdata/`, emit Advisory (or Blocker on verified-checksum live keys) instead of complete blindness.
   - **Orphaned, Deprecated & Clones (`orphaned_check.go`, `minhash.go`):** Scope `DEPRECATED_SYMBOL_USED` strictly to resolved import/same-pkg targets (never bare repo-wide leaf names); extend `ORPHANED_EXPORT_INTERNAL` & `PARTIAL_REFACTOR_BROKEN_TYPE` to Python/Rust/Java; reuse `FileFacts.Imports[i].Bindings` instead of single-line `tsNamedImpRe`; keep `MinHashSig` at 128 bytes (`[16]uint64`) and preserve callee names (`CALL:<name>`) strictly in a production-code tokenizer (`ComputeProdMinHash`) so `TestCaseAST.BodySig` stays callee-agnostic for `anticheat.go` while eliminating false 100% prod clones!
3. **Redesign `taint.go` (`taint_go.go` + `taint_cst.go`) & `struct_engine.go` (`+ struct_relational.go`) on `gotreesitter` CST:**
   - **`taint`:** Rewrite TS/Py/Rust/Java/C# taint on the shared `gotreesitter` CST (catching destructuring, multi-line calls, Node `child_process.exec`). **Remove the `if id != ""` / `"validate"` substring downgrade:** only true sanitizers (numeric type cast `int`/`strconv.Atoi`/`Number`, allowlist `switch`/set membership, escaping/quoting, or parameterized query binding) clear taint.
   - **`struct_engine`:** Pre-compile patterns once per rule; fix `extractWrappedPatternNode` (skip only synthetic wrapper spans, never blanket-skip function/method/class declarations); thread `binds` through `inside`/`has`/`not`/`follows`/`precedes`; add regex `constraints` on `$VAR`; filter `.loup/rules/*.toml` `ast_pattern` findings to diff-added lines **ONLY when `AddedLinesByPath != nil`** (preserves full-file `loup rule test` fixtures; `scope_mode = "file"` opt-in for whole-file rules).
   - **`arch_rules.go`:** Add `!negation` globs, `{a,b}` brace expansion, `exclude_tests = true`, and `deny_external = ["..."]` for banning third-party packages per layer.
4. **Make Auto-Fix, Non-Go Mutation, OpenAPI & AST Deltas Real:**
   - **Built-In Auto-Fixes (`autofix.go`):** Keep `autofixDenyReason` hard-denying policy/AI files (`loup.toml`, `AGENTS.md`, `CLAUDE.md`, `.loup/*`)! Allow `StartByte == EndByte` insertions in `autofix.go` with proper CRLF remapping. Attach deterministic `model.TextEdit` fixes to `UNUSED_LOUP_ALLOW`, `SQL_LOCKING_INDEX` (`CREATE INDEX ` -> `CREATE INDEX CONCURRENTLY `), `RULES_FILE_BACKDOOR` (on normal source files only), and `TEST_ONLY_ADDED` (applied only with explicit `--fix-tests`); re-run verification after `--fix` so exit code reflects post-fix state.
   - **Non-Go `--mutate` (`mutate.go`, `mutate_ast.go`, new `mutate_cst.go`):** Replace line-regex swaps with `gotreesitter` CST mutators (adding Python `True`/`False`, `and`/`or`, `is`/`is not`, unary `not`); symlink `node_modules` read-only into temp worktrees so ESM Vitest/pnpm works; scope Rust to `cargo test -p <crate> --lib`; skip equivalent Go `err != nil`/log mutants.
   - **OpenAPI & Review Deltas (Decided Scope):** Rewrite `deltas_ast.go` on `astcore`'s pooled CST scoped to diff lines (zero comment/string FPs). In `env_openapi.go`, parse with `yaml.Node` for exact line numbers + resolve local `#/components/...` `$ref`s for route/parameter diffing, keeping optional `oasdiff` bridge for full JSON-Schema subtyping.

---

### Block E — Executive-Grade Compound Layout, Studio UX & Universal Worktree Safety

**Goal:** Make `loup map` a genuinely executive-grade architecture visualizer at 20, 200, and 2,000 files, and make `loup wt` the universal semantic safety layer for parallel AI sessions.

1. **Compound-Aware Sugiyama Layout (`internal/layout/` — 0 `internal/*` imports! + `internal/graph/leiden.go`):**
   - Upgrade `leiden.go` to true **2-phase coarsened Leiden** (local move + connectivity-preserving refinement + graph aggregation) yielding 6–12 clean, connected functional subsystems on 2,000-file repos.
   - Pass primitive `Subsystem string` on `layout.InputNode` (preserving `dag-layout-zero-internal-deps`!) as a grouping constraint during Barycenter ordering, AND add a geometric non-overlap check in `mapgen`/`overview.js` that suppresses or splits intersecting bounding boxes rather than drawing frames over unrelated domains!
   - Implement pivot-capped Gansner **Network Simplex** (`maxPivots = max(64, 4*len(nodes))`, deterministic tie-breaking, post-condition `rank[v] - rank[u] >= 1` assertion) in `simplex.go`, and keep dummy nodes alive through coordinate assignment in `bk.go` for unwrapped layers (gracefully falling back to center-aligned row packing on wrapped `MaxPerRow` sub-rows).
   - **Dynamic Side Gutters & Coordinated Channels (`ortho.go`):** Compute required left/right bus track counts *before* finalizing `padX` and `canvasW` (eliminates 4-slot overflow collisions at any edge count); replace `vertGap > fn.H+96` with `abs(fn.Layer - tn.Layer) > 1`; coordinate bus horizontal exits/entries inside the same Left-Edge `channelBuckets` allocator; allocate dedicated bottom ports for same-row U-channels.
   - **Adaptive Hub Separation:** Use `fanIn >= max(4, ceil(0.45 * componentSize))` or IQR outlier detection so multi-stack repos (frontend + backend) cleanly separate both foundations.
2. **Executive-Grade Offline Studio UX (`internal/mapgen/` + `assets/*.js`):**
   - **Asset Budget Headroom (`template.go`):** Add a safe ~25-LOC JS/CSS comment & leading-indentation stripper in `template.go` reclaiming ~20–25 KB so `map.html` stays comfortably `< 105 KB` under the `128 KB` eval gate even after Block E upgrades!
   - **Zero Text Collisions:** Reserve right-side badge width (`>800`, `H:x.x`) before truncating labels.
   - **Go/Java/C# Rich Drill-Down (`drilldown.js` + `mapgen.go`):** Synthesize intra-domain file edges from `SymbolEdges` whenever `EdgeImports` is empty/sparse; select the top 40 files by `changed > FileCentrality > LOC` (never pure LOC); route drill-down with proper layered orthogonal routing and draw real highlighted edges to External Ghost Chips; remove the silent top-8 domain cliff for `symbol_edges` (rely on `capMapIRSize` with a subtle UI indicator if trimmed).
   - **Real Flow Tracer & Directed Focus (`overview.js`, `mapgen_ir.go`):** Trace flows along actual `EdgeCalls` / entrypoint paths (not alphabetical BFS) and compute exact polyline midpoints from `edge.points` in pure JS math (zero DOM layout thrash, safe on hidden SVG paths across Firefox/Safari!); compute directed distances `dist[u]` in `computeFocusSet` so multi-hop Upstream/Downstream never highlights wrong-direction or sibling edges.
   - **2-Level Nested CodeCity Treemap (`treemap.js`):** Render Domain tiles containing inner File sub-tiles sized by LOC and colored by recalibrated Code Health / 14d Rework / Complexity, with co-change arcs shown on hover/toggle instead of cutting across labels.
3. **Universal Parallel Worktree Safety (`internal/worktree/`, `cmd/loup/cmd_wt.go`):**
   - Verify and leverage native `git worktree` detection across `.claude/worktrees/*` (`claude -w`), `worktrunk`, and standard worktrees in `PreToolUse`, `loup check --worktrees`, `loup_impact`, and `loup wt list`.
   - Add `loup wt rm <branch>` and `loup wt prune`; support nested `.env*` files in confined `--copy-ignored`; add fast mode (`--no-semantic`) for `loup wt list`.

### Mandatory 800-LOC Decomposition Guardrails (Applies Across Blocks A–E)
Every file currently at `700–790 LOC` MUST be cleanly split BEFORE adding new logic so `loup doctor` `[PASS] oversized_files` never regresses:
- `internal/hooks/autowrap_jit.go` (772) → `autowrap.go`, `jit_context.go`, `hook_index.go`
- `internal/setup/init.go` (762) → extract `doctor.go`
- `internal/docs/docs.go` (784) → extract `docs_data_metrics.go`; `ctx.go` (706) → extract `ctx_ppr.go`
- `cmd/loup/cmd_mcp_tools.go` (765) → extract `cmd_mcp_memory.go`
- `internal/graph/resolver.go` (747) → extract `resolver_overlay.go`; `internal/astcore/refs_ast.go` (716) → extract `refs_py_rust.go`
- `internal/verify/kb_check.go` (790) → extract `kb_check_match.go`; `engine.go` (752) → extract `engine_pipeline.go`; `anticheat.go` (745) → extract `anticheat_prod.go`; `taint.go` (759) → `taint_go.go` + `taint_cst.go`; `mutate_ast.go` (719) → extract `mutate_cst.go`
- `internal/rules/struct_engine.go` (758) → extract `struct_relational.go`
- `internal/review/review.go` (726) → extract `review_format.go`
4. **Honest End-to-End Eval Benchmark (`eval/`):**
   - Preserve 100% recall on `eval/pr-integrity`, `eval/docs-roi`, `eval/adapt-analytics`.
   - Add a **Polyglot Accuracy Eval (`eval/polyglot-graph`)** testing real Go, TS/Next.js monorepo (scoped tsconfig, `import type`, JSX), Python/FastAPI, Rust Cargo workspace (`mod`, `impl`), and Java/C# (>10 files/package) fixtures.
   - Add an **Anti-Bypass Red-Team Eval (`eval/redteam-verify`)** encoding all 10 Pillar-2 bypass exploits as permanent regression tests.
   - Track real end-to-end **task pass rate, total turns, and total billed tokens** (not vanity stdout byte deltas) before shipping any future compaction/context change.

---

## 5. Verification & Acceptance Criteria

Every block is only considered complete when ALL gates pass cleanly:
1. `go vet -tags gotreesitter_no_copyleft ./...` — exit 0.
2. `go test -tags gotreesitter_no_copyleft -count=1 -p 4 ./...` — 100% PASS across all packages and eval suites (`pr-integrity`, `docs-roi`, `adapt-analytics`, plus new `polyglot-graph` and `redteam-verify`).
3. `CGO_ENABLED=0 go build -tags gotreesitter_no_copyleft ./cmd/loup` — clean pure-Go static binary.
4. Self-dogfooding on `D:\Reps\Loup`:
   - `loup doctor` — `[PASS]` on all checks (0 files `> 800 LOC`, local hooks recognized).
   - `loup rule test` — 7/7 DAG rules PASS.
   - `loup docs check` & `loup kb check` — PASS, with `cmd/loup` visible (NOT `other (+7)`), `Graph`/`FileFacts`/`Config` in `REPO_MAP.md` Core Abstractions, `main.go` ranked ahead of `browser_other.go`, and zero `loup:invariant` doc-comment leaks.
   - `loup map` — `map.html` strict CSP, 2 `</script>` tags, zero `innerHTML`/`foreignObject`, zero `0 files | 0 LOC` synthetic cards, zero overlapping subsystem boxes, and Go drill-down renders real intra-package call edges.
   - Hook fast-path latency verified `< 20ms` warm on `PreToolUse` / `PostToolUse` with zero `git show` subprocesses on clean cached files and zero Claude Code `"ask"` modal storms on `loup init`.
