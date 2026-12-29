# Changelog

All notable changes to Loup are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/1.1.0/).

## [Unreleased]

### Added
- **2-Layer Core-3 + Universal Control Plane + Standalone SCIP Architecture:**
  - Slim pure-Go static binary (`CGO_ENABLED=0`, `<= 25 MB`, 5 Core-3 AST grammars in `scripts/build-tags.txt`: Go, TypeScript, TSX, JavaScript, Python + zero-grammar `.vue`/`.svelte` `<script>` extraction + pure-Go SQL migration parsing).
  - Standalone SCIP protobuf synthesis in `internal/graph/scip.go` so non-Core-3 repositories (Rust, C#, Java, Kotlin, C++, etc.) receive compiler-exact `NodeFile`, `NodeExportedSymbol`, `EdgeImports`, `EdgeCalls`, and `SymbolBlastRadius` directly from `index.scip` / `.loup/scip/*.scip` even in slim 5-grammar builds.
  - Deep Core-3 graph & anti-cheat coverage: Go structural interface matching + arity checks, TypeScript/JS monorepo workspaces (`tsconfig` references, barrels, CJS, NestJS DI), Python `pyproject.toml`/`uv`/`poetry` roots (`self.<attr>`, `__all__`, PEP 420, `TYPE_CHECKING`, FastAPI `Depends`, `@patch` SUT-mock precision, `pytest.mark.skip`), and unified BM25/code-search tokenization.
- **Tamper-Proof Verification Control Plane & Single-Pass CI (`loup check`, `loup ci`):**
  - Strictly `BaseRef`/`HEAD` policy & wrapper trust (`loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml`, `.loup/languages/*.{toml,scm}`, `./gradlew`, `./mvnw`) with non-bypassable `HardBlocker`s (`TEST_DELETED`, `ASSERTION_WEAKENED`, `TEST_SKIP_ADDED`, `SUT_MOCKED`, `RULE_TAMPERING_IN_CODE_COMMIT`, `RULES_FILE_BACKDOOR`, `LOCKFILE_HASH_TAMPERING`, `RAW_SECRET_IN_CODE`).
  - Single-pass `loup ci` emitting GitHub `::error::` annotations, 30-second Step Summary, SARIF 2.1.0 (with deterministic duplicate-safe fingerprints), `AgentFixPacket` v2, and cryptographic Verification Receipt.
  - External scanner ingestion (`--ingest` / `[[adapters]]`) supporting SARIF, Gitleaks, TruffleHog, Squawk, OASDiff, Biome, ast-grep, and Trivy JSON (`Vulnerabilities`, `Misconfigurations`, `Secrets`).
- **Zero-Inflation Log Compression, Targeted Test Runner & 4 Tier-1 Agent Hooks:**
  - `loup wrap` dual-mode output compression (never inflates short exit-0 logs, preserves crash tails on `docker/kubectl logs`, local zstd `recall --last` and `-C` grep context, Strike-3 Pivot Briefs, Core-3 pyright/biome/Ruff/Jest/Vitest parsers).
  - `loup test` graph-targeted paired test execution with 0-index fast path when only test files changed and monorepo package scoping.
  - 4 Tier-1 native hook harnesses (Claude Code, Codex CLI, Cursor, Google Antigravity) + universal `.agents/skills/loup/SKILL.md` (`<= 120 tok`, `Grade A` startup context) + `loup hook git-install` (`--staged` index blob verification).
  - Safe local-only `loup init --uninstall` preserving git-tracked team hooks/skills and sibling user settings unless `--team` or `--purge` is passed.
- **Honest 3-Pillar Local Analytics, Full-Graph Layout SCC & Calibrated Review:**
  - `loup stats --gain` / `--health` / `--adapt` with deduplicated `PreCICatches`, 14-day rolling `ROI Verdict`, `hook-trace.tsv` microsecond percentiles (rounded up honestly), `PhaseMs` & `AgentCounts` breakdown, `AUTO_DEMOTE` 30-day advisory hygiene, and strict PII/secret scrubbing.
  - `loup map` offline `file://`-safe HTML/SVG studio with full-graph `TarjanSCC` (surfacing `SharedFoundation`/`CompositionRoot` cycles), `<= 1.50 MiB` hard IR budget, and synchronized 3-pillar Metrics tab.
  - `loup review` 30-second commit summary (`<= 2500 tok`) with AST-verified Go struct breaking-change detection (`go/parser`), real dropped-guard line numbers, and strictly informational `HumanReviewTier` (`routine | quick-scan | recommended`) that never blocks CI.

### Removed
- Pruned low-ROI and redundant subsystems per `docs/PRODUCT-NORTH-STAR.md` Kill Switch: `loup mcp`, `internal/design` + `ui_slop`/`copy_slop`, built-in `taint_go`/`taint_cst`, `internal/tune`, built-in micro-mutator, 5-file derived Markdown doc auto-generator, universal 202-language fallback parser (`universal_parser.go` + `grammars.DetectLanguage` calls), 8 deprecated top-level CLI aliases (`baseline`, `rule`, `search`, `changed`, `digest`, `view`, `remember`, `docs`), `loup ctx --task` & persistent `search.cbor.zst` BM25 code-body cache, dead `loup.toml`/`RuleSpec` legacy fields, `git`/`gh`/`docker`/`kubectl` `auto_wrap` interception, non-Tier-1 `opencode` hook plugin, and legacy `HandleStop*` full-index Stop wrappers.
- Removed banned vanity `Repo Health: X/10` headlines from CLI/Markdown dashboards.

### Fixed
- **Native Agent Synergy & Zero-`git.exe` Stop Fast Path:** Aligned Cursor (`pre`/`post`), Claude (`pre` structured deny), and Antigravity (`SessionStart` / fast edit path) hook protocols; defaulted all hook installs to `minimal`; eliminated `SessionStart` stalls on Antigravity; added session-keyed zero-`git.exe` `TryStopCleanFastNoGit` (guarded against subagent edits, deleted-file recreation, and `.git/index` mtime changes); guarded `verify.test_cmd` in `loup.toml` anti-tampering; unified Windows install path (`%LOCALAPPDATA%\loup\bin`) and release CI slim binary size gating (`<= 25.0 MB`).
- **Windows & Cross-Platform Hardening:** Added `HideWindow: true` on Windows git spawns, Windows Job Object / POSIX process-group tree-kill (`RunCmdWithTreeKill`), `--no-optional-locks` across git read paths, unborn-`HEAD` (`EmptyTreeSHA`) fallback gated on `isUnbornHeadErr`, `DiffWorkingTreeFast` `RD`/`CD`/deleted-submodule handling, lock-safe `runs.jsonl` compaction preserving concurrent hook appends, and 0-byte read-only compliance for `doctor`, `stats`, and `LoadHookTrace`.
