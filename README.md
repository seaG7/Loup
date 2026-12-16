<div align="center">

# Loup

**Deterministic AI Code Integrity Control Plane & On-Demand Graph Harness ($0 LLM)**

[![CI](https://github.com/seaG7/Loup/actions/workflows/ci.yml/badge.svg)](https://github.com/seaG7/Loup/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Languages](https://img.shields.io/badge/AST%20Grammars-202%2B%20Languages-6366f1)](#universal-202-language-engine)
[![Zero LLM](https://img.shields.io/badge/LLM%20Cost-%240%20Deterministic-10b981)](#why-loup)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Single pure-Go static binary (`CGO_ENABLED=0`). **0 MB idle RAM. 0 background daemons. $0 LLM tokens. 100% offline CI.**  
Works with **any AI coding agent** — Claude Code, Codex CLI, Cursor, OpenCode, Gemini CLI, Google Antigravity, Windsurf, Grok Build, Kimi, DeepSeek, Aider, or plain `git`.

</div>

---

## Zero-Regression Guarantee

Empirical 2025–2026 benchmarks show that **auto-generated repo docs hurt AI solve rates (-3%) and raise token cost (>20%)**, while noisy review bots get muted:

1. **Zero auto-generated AI prose** — `loup init` writes **0** auto-generated markdown docs and **0** new `AGENTS.md` files by default. Human docs and visual architecture maps (`loup docs`, `loup map`) are strictly on-demand/opt-in.
2. **0-token-silent hooks with honest latency budgets** — `PreToolUse` (`<20ms`) injects **0 tokens** unless a human-authored rule, `// loup:invariant:`, memory, or KB note matches; `PostToolUse` (`<35ms`) catches only 0%-FP mechanical defects; `Stop` (`<150ms` warm) enforces a hard fail-open timeout so your editor never stalls.
3. **Verifiable Net-Token Balance Sheet** — `loup stats --gain [--days N]` reports `Tokens Saved - Tokens Injected = Net Token Delta`, per-phase sub-millisecond hook latency (`pre`/`post`/`stop`/`compact`/`start`), pre-CI catches, and rule health locally from `<git-common-dir>/loup/runs.jsonl` and zero-lock `hook-trace.tsv` (shared across linked git worktrees, strictly counting emitted stdout tokens).
4. **Deterministic CI Control Plane ($0 LLM)** — stops reward hacking (`TEST_DELETED`, `ASSERTION_WEAKENED`, `SUT_MOCKED`), policy/config tampering, destructive SQL, broken callers, and PR bloat/waiver abuse, outputting SARIF + a compact Agent Fix Packet (`--format agent`) + cryptographic Verification Receipt (`--receipt-out`) in one pass.

---

## Try It in 30 Seconds (Zero Setup, Zero Writes)

```bash
# Audit your existing CLAUDE.md / AGENTS.md / .cursorrules for token bloat & stale paths (0 bytes written!)
loup docs audit

# Run deterministic commit integrity checks on your current branch or working tree
loup check --explain

# Compress noisy test logs into a 1-line PASS or clustered Repair Brief
loup wrap -- go test ./...

# Inspect your honest Net-Token Balance Sheet (Saved - Injected)
loup stats --gain
```

---

## Core Capabilities

| Module | What It Does | Guarantee |
| :--- | :--- | :--- |
| **Deterministic CI & Commit Gate** (`loup check`, `loup ci`, `loup baseline`) | Polyglot AST anti-cheat, BaseRef policy & toolchain anti-tampering, PR bloat/cohesion/waiver-budget gates, `StageDraftPR` + multi-forge stages, external scanner ingestion (`--ingest` / `[[adapters]]`), single-pass multi-sink outputs (`--sarif-out`, `--fix-packet-out`, `--review-out`, `--receipt-out`). | `HardBlocker` rules cannot be bypassed by `// loup:allow`, `disabled_rules`, or `exclude_paths`; policies load strictly from `BaseRef`. |
| **On-Demand Context & Compact Search** (`loup ctx`, `loup search`, `loup remember`) | Pull-based, token-budgeted context (`loup ctx --task`, `--diff`, surgical `file#Symbol` batch reads, `--refs`, `--trace`), BM25F + trigram + `--ast` structural search, and AST-anchored memory in `.loup/memory.jsonl`. | **$0 LLM**, CLI-first (0 MCP schema tax by default), conditional `<220`-tok skill triggers, optional 6-tool Micro-MCP. |
| **Clustered Test Runner & Wrapper** (`loup test`, `loup wrap`, `loup digest`) | Runs diff-scoped monorepo tests directly via CSR symbol blast radius (`loup test`) or wraps any test/lint/CI/read-only stream (`loup wrap`), compressing raw logs by 60–90%, deduplicating failures, attaching 5-line snippets, and normalizing SARIF/JUnit/`go test -json`/Biome/Squawk/OASDiff/Gitleaks/TruffleHog. | 1 line on PASS, bounded Repair Brief + Strike-3 Pivot Brief on FAIL, exact exit code preserved, BaseRef wrapper verification. |
| **Universal Agent Hooks** (`loup hook`) | Native hooks for **Claude Code, Codex CLI, Cursor, OpenCode, Gemini CLI, Antigravity, Windsurf, and Grok Build** (`minimal` default: `PreToolUse` + `Stop` + compaction restore; opt-in `--full-hooks`): explicit-only JIT invariants, tamper guard, 3-strike loop breaker. | `PreToolUse <20ms`, `PostToolUse <35ms`, `Stop <150ms warm` (fail-open). |
| **Human-Only Visual Maps & Rules** (`loup map`, `loup rule`, `loup docs`) | Declarative `.loup/rules/*.toml` with embedded unit tests & historical `backtest`, plus offline `file://`-safe HTML/SVG architecture maps (`loup map`) and on-demand `loup docs show`. | Strictly separated from AI startup context; zero git churn (`output_mode = "ephemeral"`). |
| **Local ROI Analytics** (`loup stats --gain`, `loup tune`) | 100% local `<git-common-dir>/loup/runs.jsonl` + zero-lock `<0.15ms` `hook-trace.tsv` (shared across git worktrees): honest Net-Token Balance Sheet across `wrap`/`test`/`ctx`/`mcp`/`hook`, per-phase & per-agent hook latency, Top Rule Health (including overridden & advisory rules), 14-day survival, MinHash clone ratio, hidden co-change, stale memory count, and evidence-gated rule & self-audit tuning. | Zero external telemetry, PII + secret scrubbed on write and `--export`, strict parity across `stats`, `map --open`, and `docs show metrics`, never mutates hand-written rules or `AGENTS.md`. |

---

## One Canonical Knowledge Model

| What to record | Where it lives | How AI sees it |
| :--- | :--- | :--- |
| Hard architectural/code constraint | `.loup/rules/*.toml` | Enforced deterministically in `loup check` / `loup ci` + JIT on scoped files |
| File-local subtle invariant | `// loup:invariant: <text>` | Injected silently via `PreToolUse` only when editing that file |
| Cross-file decision / pitfall | `.loup/memory.jsonl` (`loup remember`) | Self-verifies AST anchors in CI; injected on scoped edits & `loup ctx` |
| Deep design rationale (optional) | `docs/kb/*.md` / `docs/adr/*.md` | Retrieved on demand by `loup ctx` or explicit `applies_to` JIT |

---

## Architecture

Loup enforces its own strict **8-layer acyclic package DAG** via [`.loup/rules/loup-dag.toml`](.loup/rules/loup-dag.toml) and keeps every source file under 800 LOC (`loup doctor`).

```mermaid
flowchart TD
    L7["cmd/loup (CLI & Hook Runner)"]
    L6A["internal/hooks (Agent Bridge)"]
    L6B["internal/setup (Init / Doctor)"]
    L6C["internal/tune (Self-Tuning)"]
    L6D["internal/analytics (Survival / Entropy / Runs)"]

    L5A["internal/verify (Integrity Gate & Mutator)"]
    L5B["internal/docs (On-Demand Human Docs & loup ctx)"]
    L5C["internal/digest (Clustered Brief & Adapters)"]
    L5D["internal/review (Commit Triage Packet)"]
    L5E["internal/view (ASCII / Mermaid / Flow / Diff)"]
    L5F["internal/mapgen (Offline Interactive Map)"]
    L5G["internal/worktree (Semantic Conflicts)"]

    L4["internal/rules (TOML & ast-grep) + internal/docindex (KB & BM25)"]
    L3A["internal/graph (Export-Only CSR, PageRank, CBOR+Zstd Cache)"]
    L3B["internal/layout (Pure-Go Sugiyama Layout — 0 internal deps)"]
    L2["internal/astcore (202-Lang Pure-Go AST + .loup/languages)"]
    L1["internal/gitrepo + internal/config"]
    L0["internal/model (Shared Types & Exit Codes)"]

    L7 --> L6A & L6B & L6C & L6D & L5A & L5B & L5C & L5D & L5E & L5F & L5G
    L6A --> L5A
    L6C --> L6D
    L5A & L5B & L5D & L5E & L5F & L5G --> L3A
    L5E & L5F --> L3B
    L5A & L5B & L5F & L5G --> L4
    L4 --> L3A --> L2 --> L1 --> L0
```

---

## Quickstart

### 1. Install (Prebuilt Static Binary — No Go Toolchain Required)

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.sh | sh

# Windows (PowerShell)
irm https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.ps1 | iex
```

Or install from source (Go 1.26+):

```bash
go install -tags gotreesitter_no_copyleft github.com/seaG7/Loup/cmd/loup@latest
```

### 2. Initialize once in any repository

```bash
# Zero-footprint local init (default: 0 tracked files, 0 auto-generated docs, minimal fast hooks)
loup init

# Or team repo setup (tracked loup.toml + CI workflow + conditional <220-tok skill + optional 6-tool MCP)
loup init --team --skill --mcp
```

### 3. Eight-Command Daily Workflow (`init`, `check`, `ci`, `ctx`, `test`, `wrap`, `map`, `stats`)

```bash
# 1. Audit root prompt files before touching anything (0 writes; --migrate previews KB extraction)
loup docs audit
loup docs audit --migrate

# 2. Run only graph-targeted tests for your current diff with 1-line PASS / clustered Repair Brief
loup test

# 3. Wrap any noisy test, build, or read-only git/gh/docker/kubectl command
loup wrap -- go test ./...

# 4. Pull on-demand context when refactoring exported APIs or exploring unfamiliar modules
loup ctx --task "fix cache invalidation" --explain

# 5. Run deterministic commit integrity checks (or single-pass CI with SARIF + Fix Packet + Receipt)
loup check --explain
loup ci --sarif-out loup.sarif --fix-packet-out fix-packet.json --receipt-out receipt.json

# 6. Inspect interactive Architecture & Metrics Studio (human-only, offline file:// HTML/SVG)
loup map --open

# 7. Verify honest Net-Token ROI (Tokens Saved - Tokens Injected + p50/p95 hook latency)
loup stats --gain
```

Run `loup help --all` for full plumbing commands (`search`, `rule`, `remember`, `review`, `changed`, `docs`, `kb`, `baseline`, `doctor`, `tune`, `wt`).

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `loup init [--team] [--auto-wrap] [--full-hooks] [--skill] [--mcp] [--hooks auto\|all\|none] [--ci github\|gitlab\|none] [--dry-run] [--uninstall [--purge]]` | Zero-footprint local (default) or `--team` setup, linter & UI design-system auto-detection, optional lazy `SKILL.md` / client-scoped MCP configs, and clean uninstall. |
| `loup ctx [--task "<intent>"] [--diff] [--refs\|--trace] [--budget N] [file\|module\|file#Symbol...]` | On-demand bounded code-graph context OR surgical batch AST symbol reads (`file#Symbol`), 1-hop callers (`--refs`), and call-chain traces (`--trace`). |
| `loup test [--base <ref>] [--dry-run] [--allow-wrappers] [--budget N]` | Runs only diff-scoped paired tests via CSR symbol blast radius directly via `exec.Command` (zero shell parsing) with 1-line PASS / clustered Repair Brief + Strike-3 Pivot Brief. |
| `loup search [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>] "<query>"` | Compact posting-list BM25F + trigram code/memory/doc search + `--ast` structural CST search (plus opt-in local loopback embeddings). |
| `loup check [range] [--ingest <fmt>:<path>] [--ingest-scope diff\|file\|repo] [--adapters] [--fix] [--fix-external] [--review] [--ci] [--mutate] [--worktrees] [--format text\|agent\|json\|sarif\|gitlab-codequality\|github-review]` | Deterministic AI Verification Control Plane (anti-cheat, policy & toolchain-config anti-tampering, Anti-AI-Slop & UI design-token drift, external linter ingestion/dedup/baseline, `$0` GitHub inline PR reviews, diff mutation). |
| `loup wrap [discover \| recall <id>] [--budget N] [--sarif\|--junit\|--go-test-json\|--stdin\|-] -- <cmd> [args...]` | Runs test/build commands (Gate Mode) or read-only `git`/`gh`/`docker`/`kubectl` streams (Compact Mode) with 60–90% token compression, local zstd recall, Strike-3 Pivot Brief, and exact exit codes. |
| `loup remember "<decision>" --for <path\|glob\|domain> [--kind ...] [--anchor <path#Sym>] \| --reverify <id> \| --supersede <id> \| --forget <id> \| --list \| --prune` | AST-anchored, merge-safe institutional memory in `.loup/memory.jsonl` with automatic `[STALE]` signature-drift detection in `ctx`, `mcp`, and `check`. |
| `loup mcp [--allow-memory-write] [--allow-autofix]` | 6-tool NDJSON stdio Micro-MCP server (`loup_context`, paginated `loup_symbol`, `loup_search`, `loup_impact`, `loup_verify`, `loup_memory`) with worktree collision warnings and zero background daemon. |
| `loup ci [range] [--base ref] [--stage ...] [--mode ...] [--annotations] [--summary-out path] [--sarif-out path] [--fix-packet-out path] [--receipt-out path] [--docs-out dir]` | Single-pass CI gate emitting annotations, PR review packet, SARIF, Agent Fix Packet, cryptographic Verification Receipt, and optional artifact docs. |
| `loup baseline <capture [--base ref] [--repo] [--repo-kb] \| tighten>` | Snapshots existing advisories (or legacy repo-wide KB/boundary rules via `--repo`) into `.loup/baseline.json` (ratchet-only) and safely prunes resolved stateless entries. |
| `loup changed [--tests] [--base ref] [--format text\|json\|github-outputs\|github-matrix]` | Diff-scoped paired test file and test-command selection for fast CI and local verification. |
| `loup review [commit\|range] [--base ref] [--ci] [--format text\|json\|markdown]` | Self-contained commit triage packet with blockers, `BEFORE → AFTER` signature diffs, behavioral deltas, `CODEOWNERS`, and PageRank blast radius. |
| `loup kb <new\|list\|check> [args...]` | Manages and validates per-project Obsidian Markdown KB notes (`docs/kb/`, `docs/adr/`, YAML frontmatter, `[[wikilinks]]`, symbol/path links). |
| `loup docs <audit [--strict] [--migrate [--apply]] \| show \| update \| check>` | Audits `AGENTS.md`/`CLAUDE.md`/Agent Skills for bloat & stale refs, safely migrates domain sections into `docs/kb/*.md`, or renders living docs on demand. |
| `loup hook <install\|uninstall\|pre\|post\|stop> [--agent claude\|codex\|cursor\|opencode\|gemini\|antigravity\|windsurf\|grok\|all]` | Installs and runs sub-20ms native agent hooks across 8 harnesses (Auto-Wrap, HEAD-trusted JIT invariants + Design Capsule, compaction restore, sibling worktree guard, tamper-proof 3-strike loop breaker). |
| `loup map [--diff <working\|range>] [--scope <domain>] [--open]` | Offline `file://`-safe interactive HTML/SVG Architecture & Metrics Studio (domain DAG, blast radius, Net-Token Balance, hook latency, tuning proposals). |
| `loup stats [--gain [--format text\|json\|markdown]] [--days N] [--open] [--record] [--export <path>] \| merge <files...>` | Honest Net-Token Balance Sheet (`wrap`/`test`/`digest`/`ctx`/`mcp` minus emitted hook injections), per-phase & per-agent sub-ms hook latency (`hook-trace.tsv`), Top Rule Health, Day-1 structural diagnostics, 14-day survival, hidden co-change, and scrubbed export/merge. |
| `loup tune [--proposals \| --apply id [--force] \| --dismiss id --reason why]` | Evidence-gated self-tuning with automatic 30-commit backtest safety gate (>20% hit rate refused unless `--force`) plus self-audit alerts for negative Net-Token balance or hook p95 latency drift. |
| `loup doctor [--format text\|json]` | Unified read-only harness + root AI context audit (lockfiles, CI, local & global agent hooks, >800 LOC files, `local.toml` schema, `AGENTS.md`/`CLAUDE.md` hygiene). |
| `loup rule <test \| backtest [--last N] \| pack list\|install <name>>` | Validates declarative `.loup/rules/*.toml` and `.loup/sg-rules/*.yml`, backtests against git history, or installs built-in curated rule packs. |
| `loup wt <list \| new <branch> [--base ref] [--copy-ignored] [--exec "<cmd>"] \| merge\|rm\|prune\|claim\|release>` | Parallel git worktree manager with semantic conflict detection, local hook/config propagation into sibling worktrees, and shared worktree-wide telemetry. |

### Stable Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Pass / Clean |
| `1` | Blocker finding(s) detected (CI gate failure) |
| `2` | Hook block (`loup hook pre\|post\|stop` — feeds `stderr` directly back to the agent) / Waiver required |
| `3` | Runtime, configuration, or usage error |

---

## Universal 202+ Language Engine

Loup ships **one unified pure-Go engine** — no language lock-in, no CGO, no runtime downloads:

1. **Deep Native Analyzers:** Go (`go/parser` + `go/ast`), TypeScript / TSX / JavaScript, Python, Rust, and SQL DDL.
2. **202 Permissive Tree-Sitter Grammars (`-tags gotreesitter_no_copyleft`):** Built-in AST symbol, import, route, test, and anti-cheat extraction across Java, C#, Kotlin, C/C++, PHP, Ruby, Swift, Dart, Elixir, Scala, Zig, HCL, Protobuf, GraphQL, Dockerfile, Bash, and 180+ more languages in a single ~37 MiB static binary.
3. **Zero-Recompile Custom Languages (`.loup/languages/<lang>.toml` & `.scm`):** Drop a lightweight TOML pattern spec (for proprietary/enterprise DSLs such as 1C/BSL, ABAP, COBOL, or internal DSLs) or a Tree-sitter `.scm` query overlay directly into your repository — automatically loaded from `BaseRef` with zero recompilation.

---

## GitHub Actions Integration

Use the zero-Node.js Composite Action directly in any workflow:

```yaml
name: Loup Commit Integrity
on: [push, pull_request]

permissions:
  contents: read

jobs:
  loup:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: seaG7/Loup/action@v0.3
        with:
          args: "ci"
          sarif-out: "loup.sarif"
          fix-packet-out: "loup-fix-packet.json"
          receipt-out: "loup-receipt.json"
```

---

## Security & Zero-Bypass Model

- **BaseRef Policy & Wrapper Trust:** `loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml`, and `.loup/languages/*.{toml,scm}` are loaded from `BaseRef` / `HEAD` so an AI commit cannot weaken or disable its own verification gate; `loup test` verifies local wrappers (`./gradlew`, `./mvnw`, `phpunit`) and sibling wrapper configs against `BaseRef` before execution.
- **Unbypassable `HardBlocker`s:** Test deletion, assertion weakening, unconditional skips, `RULE_TAMPERING_IN_CODE_COMMIT`, `RULES_FILE_BACKDOOR`, and `LOCKFILE_HASH_TAMPERING` reject inline `// loup:allow`, `disabled_rules`, and `exclude_paths`.
- **Fail-Closed Offline Mode & Scrubbed Local Telemetry:** `LOUP_OFFLINE=1` or `offline = true` blocks all optional network calls (`--from-gh`, `phantom_package_check`). Local telemetry (`runs.jsonl`, `hook-trace.tsv`, and `loup stats --export`) automatically scrubs home paths, Bearer tokens, URI credentials, CLI secret flags, and API key prefixes.
- **Kernel-Confined File Reads & Ephemeral Worktrees:** Source snippets use Go's `os.OpenRoot` (immune to symlink escape), and `--mutate` runs in a temporary detached `git worktree` (never modifying your working tree).

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for full details.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
