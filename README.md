<div align="center">

# Loup

**Commit-First AI Integrity Gate, Zero-Token Living Docs, Polyglot Architecture Graph & Universal Agent Hooks**

[![CI](https://github.com/seaG7/Loup/actions/workflows/ci.yml/badge.svg)](https://github.com/seaG7/Loup/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Languages](https://img.shields.io/badge/AST%20Grammars-202%2B%20Languages-6366f1)](#universal-202-language-engine)
[![Zero LLM](https://img.shields.io/badge/LLM%20Cost-%240%20Deterministic-10b981)](#why-loup)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Single pure-Go static binary (`CGO_ENABLED=0`). **0 MB idle RAM. 0 background daemons. $0 LLM tokens. 100% offline CI.**  
Works with **any AI coding agent** — Claude Code, Codex CLI, Cursor, OpenCode, Aider, Windsurf, or plain `git`.

</div>

---

## Why Loup?

Modern AI coding agents are fast, but empirical 2025–2026 engineering benchmarks reveal four recurring failure modes when repositories scale:

1. **Bloated `AGENTS.md` / `CLAUDE.md` hurts solve rates** — auto-generated prompt walls degrade accuracy and add +20% token overhead, while MCP servers with 20+ tools tax 15k–55k tokens per turn.
2. **Reward hacking & silent erosion** — agents delete tests, weaken assertions (`Equal` → `NotNil`), add `t.Skip`/`@Disabled`/`#[ignore]`, swallow errors in empty `catch {}`, mock the SUT, or hand-edit `loup.toml` / lockfiles to force green CI.
3. **Log & context bloat** — 200 failing tests from a single root bug dump 20,000+ raw lines into an agent's context window, causing context rot instead of 1-shot fixes.
4. **Architecture & doc drift** — hand-written architecture docs go stale within weeks, and teams lack objective local metrics on 14-day code survival, copy-paste clone bloat, and hidden file coupling.

**Loup solves all four deterministically in pure Go** — installed once in a repository, enforced locally via sub-20ms native agent hooks and in CI on any commit or branch.

---

## Core Capabilities

| Module | What It Does | Key Output / Guarantee |
| :--- | :--- | :--- |
| **Commit Integrity Gate** (`loup check`, `loup changed`) | Polyglot AST anti-cheat (`TEST_DELETED`, `ASSERTION_WEAKENED`, `TEST_SKIP_ADDED`, `SUT_MOCKED`, `AUTH_OR_TLS_DOWNGRADED`), algorithmic review (`RAW_SECRET_IN_CODE`, `SQL_*`, `ENV_VAR_*`, `OPENAPI_ROUTE_DRIFT`, `CIRCULAR_DEP_INTRODUCED`, `PARTIAL_REFACTOR_BROKEN_CALLER`, `ORPHANED_NEW_SYMBOL`, `SUPPRESSION_SPIKE`, advisory complexity/nesting), clone-reuse hints (`MinHash >= 0.80`), `LOCKFILE_HASH_TAMPERING`, polyglot diff micro-mutator (`--mutate [--mutate-cmd]`), and diff-scoped paired test selection (`loup changed --tests`). | `HardBlocker` rules cannot be silenced by `// loup:allow`, `disabled_rules`, or `exclude_paths`; policies are loaded strictly from `BaseRef`. |
| **1-Shot AI Context, Obsidian KB & Living Docs** (`loup ctx`, `loup kb`, `loup docs`) | Zero-config Obsidian Markdown KB (`docs/kb/`, `docs/adr/`, optional YAML frontmatter, `[[wikilinks]]`, pure-Go BM25, CSR-attached docs in `docs.cbor.zst`), PageRank `.loup/context/REPO_MAP.md`, 1-shot `loup ctx [--diff] [--budget N]` (signatures, line ranges, paired tests, inline KB rules, routes, SQL columns, env keys), and CI-checked KB link/drift verification. | **$0 LLM tokens**, deterministic `loup docs check` & `loup kb check` in CI, zero prompt bloat in `AGENTS.md`. |
| **Clustered CI Digest & Wrapper** (`loup digest`, `loup wrap`) | Compresses raw test/CI logs by **60–90%**: clusters duplicate failures (`x200 occurrences`), deduplicates Go parent/subtest noise, attaches kernel-confined 5-line source snippets (`os.OpenRoot`), classifies all 6 `FailureClass` types, and normalizes SARIF, JUnit, `go test -json`, Biome v1/v2, Squawk, OASDiff, `ast-grep`, and Trufflehog. | `loup wrap -- <cmd>` prints 1 line on PASS and a bounded Repair Brief on failure while preserving exact exit codes. |
| **Universal Agent Native Hooks** (`loup hook`) | One-command setup (`loup hook install`) for **Claude Code, Codex CLI, Cursor, and OpenCode** (`PreToolUse`, `PostToolUse`, `Stop`): safe `PreToolUse` Auto-Wrap for noisy test/build commands, `HEAD`-only JIT pre-edit rule/doc injection (`additionalContext`), and `PostToolUse` signature-change & clone notices. | Sub-20ms Go binary, `exit 2` + `stderr` feedback loop, loop-safe (`stop_hook_active` & Cursor `loop_count`), `HEAD`-trusted config. |
| **Polyglot Architecture, Flow & Offline Map** (`loup view`, `loup map`, `loup review`) | Export-only CSR dependency graph across 202+ languages + pure-Go Sugiyama layered layout (`internal/layout`), hub-decluttered ASCII/Mermaid diagrams (`loup view`, `--flow`, `--diff`), standalone offline `file://`-safe interactive HTML/SVG map (`loup map` with Architecture, Diff & Blast, Health & Hotspots lenses, Flow Tracer, Drill-Down, SVG/PNG export), and self-contained `loup review` packets. | Renders cleanly in terminal chats, GitHub Markdown, and offline browsers with zero CDN/server dependencies. |
| **Local Brutal Analytics & Self-Tuning** (`loup stats`, `loup tune`) | 100% local `<git-dir>/loup/` telemetry with auto-recorded runs (`--no-record` opt-out): 14-day code survival, AST clone ratio, hidden co-change, 8-week ROI trends, `loup stats merge`, offline SVG HTML dashboard, `METRICS.md` sparklines, and safe atomic rule tuning (`tuned.toml` only). | Zero external telemetry, PII-scrubbed, never mutates hand-written rules or `AGENTS.md`. |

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
    L5B["internal/docs (Living Docs & loup ctx)"]
    L5C["internal/digest (Clustered Brief & Adapters)"]
    L5D["internal/review (Commit Triage Packet)"]
    L5E["internal/view (ASCII / Mermaid / Flow / Diff)"]
    L5F["internal/mapgen (Offline Interactive Map)"]
    L5G["internal/worktree (Semantic Conflicts)"]

    L4["internal/rules (TOML & ast-grep) + internal/docindex (Obsidian KB & BM25)"]
    L3A["internal/graph (Export-Only CSR, PageRank, CBOR+Zstd Cache)"]
    L3B["internal/layout (Pure-Go Sugiyama Layout — 0 internal deps)"]
    L2["internal/astcore (202-Lang Pure-Go AST + Complexity + .loup/languages)"]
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

Explore Loup's own auto-generated living documentation in this repository:
- [`.loup/context/REPO_MAP.md`](.loup/context/REPO_MAP.md) — PageRank-ranked AI structural map
- [`docs/loup/OVERVIEW.md`](docs/loup/OVERVIEW.md) — Human + auto-synced domain overview
- [`docs/loup/ARCHITECTURE.md`](docs/loup/ARCHITECTURE.md) — Domain centrality summary & Mermaid diagrams
- [`docs/loup/DATA.md`](docs/loup/DATA.md) — Indexed routes, SQL tables/columns, and environment keys
- [`docs/loup/METRICS.md`](docs/loup/METRICS.md) — Engineering metrics & Unicode sparklines

---

## Quickstart

### 1. Install

```bash
# Pure-Go static install with all 202 permissive AST grammars (Go 1.26+)
go install -tags gotreesitter_no_copyleft github.com/seaG7/Loup/cmd/loup@latest
```

Or build from source:

```bash
git clone https://github.com/seaG7/Loup.git
cd Loup
CGO_ENABLED=0 go build -tags gotreesitter_no_copyleft -ldflags="-s -w" -o loup ./cmd/loup
```

### 2. Initialize once in any repository

```bash
# Auto-detects stack, writes loup.toml + CI workflow + 2-line AGENTS.md pointer + native hooks
# Optional: --skill installs <250-tok lazy agent skill; --mcp wires read-only 3-tool MCP server
loup init --skill --mcp
```

### 3. Five-Verb Daily AI & CI workflow (`init`, `ctx`, `check`, `wrap`, `map`)

```bash
# 1. Pre-flight shift-left context (BM25 code + KB + rules + invariants + reusable helpers)
loup ctx --task "fix cache invalidation"
loup ctx internal/graph --budget 1800
loup ctx --diff --budget 2000

# 2. Zero-YAML project memory (also supports `// loup:invariant: ...` directly in code!)
loup remember "Never skip BaseRef policy loading in CI verification" --for "internal/verify/**"

# 3. Wrap noisy test/build commands (1 line on PASS, clustered Repair Brief + snippets on FAIL)
loup wrap -- go test ./...

# 4. Run Commit Integrity Gate locally (add --review for full review packet, --mutate for diff mutation)
loup check
loup check --review
loup check --mutate

# 5. Open unified offline Architecture & Studio Map (3 lenses, KPIs, 1-click TOML/tune copy)
loup map --open
```

Power & Ops commands (`loup ci`, `loup review`, `loup baseline`, `loup kb`, `loup docs`, `loup view`, `loup digest`, `loup stats`, `loup tune`, `loup doctor`, `loup mcp`, `loup hook`, `loup changed`, `loup rule test`) remain first-class commands for CI pipelines and team governance.

---

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `loup init [--skill] [--mcp] [--hooks auto\|all\|none] [--ci github\|gitlab\|none] [--dry-run] [--uninstall [--purge]]` | One-time zero-daemon repository setup, optional lazy skill / `.mcp.json` wiring, and clean reversible uninstall. |
| `loup ctx [--task "<intent>"] [--diff] [--budget N] [--no-inline-kb] [file\|module\|symbol\|route\|table...]` | 1-shot bounded shift-left context (BM25 code search, signatures, active rules, reusable helpers, invariants, `.loup/memory.md`, inline KB notes, cached hotspots, paired tests). |
| `loup check [range] [--review] [--base ref] [--ci] [--stage ...] [--mode ...] [--history N] [--worktrees] [--mutate] [--format text\|json\|sarif\|gitlab-codequality]` | Commit Integrity Gate (anti-cheat, secrets, SQL/env/OpenAPI, frontier slop advisories, call-graph & cycle checks, orphaned internal exports, clone reuse, lockfile integrity, custom rules, diff mutation). |
| `loup wrap [--budget N] [--sarif\|--junit\|--go-test-json\|--stdin\|-] -- <cmd> [args...]` | Runs any command with 60–90% token compression, 10s heartbeat on long runs, and exact exit codes (or digests explicit flags/`-`). |
| `loup map [--open] [--out path] [--diff working\|range] [--scope domain]` | Unified offline `file://`-safe Architecture & Studio HTML/SVG map (3 lenses, Flow Tracer, Drill-Down, Studio KPIs, 1-click `boundary_deny` TOML & `loup tune --apply` copy, SVG/PNG export). |
| `loup remember "<decision>" --for <path\|glob\|domain>` | Zero-YAML decision memory appended to `.loup/memory.md` and surfaced in `loup ctx` & HEAD-trusted `PreToolUse` JIT. |
| `loup mcp` | Read-only 3-tool NDJSON stdio MCP server (`loup_context`, `loup_impact`, `loup_verify`) with ~400-token schema and zero daemon. |
| `loup ci [range] [--base ref] [--stage ...] [--mode ...] [--annotations] [--summary-out path] [--docs-out dir]` | Single-pass CI gate emitting annotations, PR review packet, behavioral deltas, and optional artifact docs. |
| `loup baseline <capture [--base ref] [--repo-kb] \| tighten>` | Snapshots existing advisories into `.loup/baseline.json` (ratchet-only) and safely prunes resolved stateless entries. |
| `loup changed [--tests] [--base ref] [--format text\|json\|github-outputs]` | Diff-scoped paired test file and test-command selection for fast CI and local verification. |
| `loup review [commit\|range] [--base ref] [--ci] [--format text\|json\|markdown]` | Self-contained commit triage packet with blockers, `BEFORE → AFTER` signature diffs, behavioral deltas, `CODEOWNERS`, and PageRank blast radius. |
| `loup kb <new\|list\|check> [args...]` | Manages and validates per-project Obsidian Markdown KB notes (`docs/kb/`, `docs/adr/`, YAML frontmatter, `[[wikilinks]]`, symbol/path links). |
| `loup docs <update\|show\|audit\|check>` | Deterministically generates, previews, audits (`AGENTS.md`/`CLAUDE.md` bloat), or verifies living docs and `REPO_MAP.md`. |
| `loup digest [--sarif\|--junit\|--go-test-json\|--biome\|--squawk\|--oasdiff\|--ast-grep\|--trufflehog <file> \| --from-gh owner/repo:id \| stdin] [--budget N]` | Distills raw CI logs or tool outputs into a clustered Repair Brief with 5-line source snippets. |
| `loup hook <install\|uninstall\|pre\|post\|stop> [--agent claude\|codex\|cursor\|opencode\|all]` | Installs and runs sub-20ms native agent hooks (Auto-Wrap, HEAD-trusted JIT invariants, sibling worktree collision guard, lean PostToolUse, tamper-proof 3-strike loop breaker). |
| `loup view [scope] [--flow] [--diff] [--base ref] [--format auto\|ascii\|mermaid]` | Renders Sugiyama-layered ASCII or Mermaid architecture, entry-to-storage flow, and diff blast-radius diagrams. |
| `loup stats [--days N] [--open] [--record] [--export path] [--format text\|json\|markdown] \| merge <files...>` | Day-1 structural diagnostics (top clone pairs, oversized files, high-fan-in modules), 14-day code survival, hidden co-change, loop-break counts, and offline SVG dashboard. |
| `loup tune [--proposals \| --apply id [--force] \| --dismiss id --reason why \| rule test \| rule backtest --last N]` | Evidence-gated self-tuning with automatic 30-commit backtest safety gate (>20% hit rate refused unless `--force`). |
| `loup doctor [--format text\|json]` | Unified read-only harness + root AI context audit (lockfiles, CI, hooks, >800 LOC files, `AGENTS.md`/`CLAUDE.md` hygiene). |
| `loup rule test` | Validates declarative `.loup/rules/*.toml` and `.loup/sg-rules/*.yml` against embedded test fixtures. |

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
      - uses: seaG7/Loup/action@main
        with:
          args: "check --ci --format text"
```

---

## Security & Zero-Bypass Model

- **BaseRef Policy Isolation:** `loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml`, and `.loup/languages/*.{toml,scm}` are loaded from `BaseRef` / `HEAD` so an AI commit cannot weaken or disable its own verification gate.
- **Unbypassable `HardBlocker`s:** Test deletion, assertion weakening, unconditional skips, `RULE_TAMPERING_IN_CODE_COMMIT`, `RULES_FILE_BACKDOOR`, and `LOCKFILE_HASH_TAMPERING` reject inline `// loup:allow`, `disabled_rules`, and `exclude_paths`.
- **Fail-Closed Offline Mode:** `LOUP_OFFLINE=1` or `offline = true` blocks all optional network calls (`--from-gh`, `phantom_package_check`).
- **Kernel-Confined File Reads & Ephemeral Worktrees:** Source snippets use Go's `os.OpenRoot` (immune to symlink escape), and `--mutate` runs in a temporary detached `git worktree` (never modifying your working tree).

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for full details.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
