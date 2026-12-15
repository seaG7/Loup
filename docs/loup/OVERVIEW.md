# Project Overview

> Edit business descriptions above/below the auto-generated table or in `loup.toml` `[domains.*]`.

<!-- loup:auto:overview -->
| Domain | Owner | KB Notes | Summary |
| :--- | :--- | :---: | :--- |
| `cmd/loup` | — | 0 | CLI entrypoint, command dispatch, repo indexing, and native agent hook runner |
| `internal/analytics` | — | 0 | Local brutal analytics (14-day code survival, hidden co-change, runs.jsonl, HTML dashboard, METRICS.md) |
| `internal/astcore` | — | 0 | Unified 202-language pure-Go AST engine + custom .loup/languages/*.{toml,scm} parser |
| `internal/config` | — | 0 | Key symbols: Config, AdapterSpec, SearchConfig (1 files, 396 LOC) |
| `internal/digest` | — | 0 | Clustered LogDx-CI repair brief, source snippets, and SARIF/JUnit/Biome/Squawk/OASDiff/Trufflehog adapters |
| `internal/docindex` | — | 0 | Key symbols: CodeDocMeta, TermPosting, CodeSearchIndex (10 files, 3385 LOC) |
| `internal/docs` | — | 0 | Zero-token living docs (REPO_MAP, OVERVIEW, ARCHITECTURE, DATA) and 1-shot loup ctx --budget |
| `internal/gitrepo` | — | 0 | Key symbols: ChangeKind, FileChange, CommitInfo (4 files, 1081 LOC) |
| `internal/graph` | — | 0 | Export-only CSR dependency graph, polyglot resolver, PageRank centrality, and CBOR cache |
| `internal/hooks` | — | 0 | Universal sub-20ms agent native hook bridge (Claude Code, Codex CLI, Cursor, OpenCode) |
| `internal/layout` | — | 0 | Key symbols: NodeRole, InputNode, InputEdge (5 files, 2040 LOC) |
| `internal/mapgen` | — | 0 | Key symbols: Input, StudioProposal, StudioWeekPoint (10 files, 3686 LOC) |
| `internal/model` | — | 0 | Key symbols: NodeKind, EdgeKind, EdgeConfidence (1 files, 350 LOC) |
| `internal/review` | — | 0 | Key symbols: Bucket, SurfaceDeltaItem, Item (5 files, 1701 LOC) |
| `internal/rules` | — | 0 | Key symbols: CompiledPattern, StructMatch, EvalContext (5 files, 2205 LOC) |
| `internal/setup` | — | 0 | Key symbols: InitOptions, InitPlan, DoctorItem (4 files, 1098 LOC) |
| `internal/tune` | — | 0 | Evidence-gated zero-rule self-tuning proposals and rule backtesting |
| `internal/verify` | — | 0 | Commit Integrity Gate, polyglot anti-cheat, silent-fallback, lockfile/supply-chain, and diff micro-mutator |
| `internal/view` | — | 0 | Key symbols: Options, FlowStep, DiffSummaryInput (4 files, 1580 LOC) |
| `internal/worktree` | — | 0 | Key symbols: StatusEntry, CreateOptions, Lease (2 files, 1010 LOC) |
| `root` | — | 0 | 1 file(s), 16 LOC |
<!-- /loup:auto:overview -->
