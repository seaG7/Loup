# Changelog

All notable changes to Loup are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Universal Multi-Agent Harness Support (8 Native Hook Adapters + Open Skills):** Native hook installers, uninstallers, and strict stdin/stdout protocol adapters for **Claude Code**, **Codex CLI**, **Cursor**, **OpenCode**, **Gemini CLI** (`.gemini/settings.json`), **Google Antigravity** (`.agents/hooks.json` with strict protojson camelCase), **Windsurf** (`.windsurf/hooks.json`), and **Grok Build** (`.grok/hooks/loup.json`), plus universal `.agents/skills/loup/SKILL.md` for Kimi Code CLI, DeepSeek, Aider, Cline, and Roo.
- **Surgical & Batch Symbol Navigation in `loup ctx` (CLI-First, Zero New Commands):** Read exact AST symbol bodies with 1-line imports summary via `loup ctx <file>#<Symbol> [<file2>#<Symbol2> ...]` (`--offset`, `--max-lines`), list 1-hop symbol callers via `loup ctx --refs <file>#<Symbol>`, and trace outgoing call chains via `loup ctx --trace <file>#<Symbol> [--depth N]`.
- **Default-On Enriched Compaction Protection:** Promoted `PreCompact` + `SessionStart(compact)` to the default `minimal` hook profile, filtering pinned memories to dirty files and preserving ephemeral `session-state.jsonl` handoff notes across context compactions.
- **Monorepo & Polyglot Graph Resolution:** Full support for pnpm `packages/**` recursive globs, nested workspaces (depth 6), root `tsconfig.base.json` + per-package `tsconfig.json` `baseUrl`, `go.mod` local `replace`, PHP PSR-4 (`composer.json`), Java/Kotlin `.*` wildcard imports, Rust braced `use crate::{a, b}` imports, and per-package monorepo test execution in `loup test` (`go.mod`, `package.json`, `pyproject.toml`, `cargo -p <crate>`, `./mvnw`, `phpunit.bat`).
- **Brownfield Onboarding (`loup baseline capture --repo`):** Captures existing repo-wide KB and stateless `boundary_deny` findings while keeping `HardBlocker`s non-baselinable and namespacing advisories (`adv:`) so future blocker promotions are never suppressed.
- **Worktree Local-Hook Propagation (`loup wt new`):** Safely copies untracked local hook configs and `<cacheDir>/local.toml` into newly created sibling worktrees.
- **Pre-Release Pipeline Hardening:** Added mandatory `test` gate + SLSA build provenance (`actions/attest-build-provenance@v2`) in `.github/workflows/release.yml`, cross-OS binary smoke checks in `.github/workflows/ci.yml`, and automatic `debug.ReadBuildInfo()` version resolution for `go install`.

### Fixed
- **Zero-Write `loup docs audit`:** Guaranteed 0 bytes written to `.git/loup/` during Day-0 audits; aligned `loup docs audit --migrate --apply` YAML frontmatter (`applies_to:\n  paths:`, `title:`, `status: active`) with `docindex.ParseKBNote`.
- **Next.js 14/15 Zero-FP Design System Detection:** Prevented vanilla starter `--background`/`--foreground` variables (and `@theme inline` boilerplate) from triggering false `RAW_COLOR_BYPASS` drift advisories.
- **Fail-Closed Shallow CI & BaseRef Wrapper Trust:** Shallow clones (`fetch-depth: 1`) on `push` CI now fail closed with exit code `3` and explicit remediation; `loup test` verifies local wrappers (`./gradlew`, `./mvnw`, `phpunit`) against `BaseRef` and sibling wrapper config files before execution.
- **Cursor / Antigravity / Gemini Protocol Fidelity:** Fixed non-Claude `AdditionalContext` formatting priority, ensured strict JSON stdout on all Gemini hook phases, added `FixHint` to `Stop` hook blockers, and skipped submodules (`160000`) and symlinks (`120000`) in `ListWorkingFiles`.
