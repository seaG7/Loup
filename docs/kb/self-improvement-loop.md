---
id: self-improvement-loop
title: "Loup-on-Loup Dogfooding & Self-Improvement Protocol"
summary: "Run Loup on its own repo every cycle; treat false positives, negative Net-Token ROI, or hook latency regressions as product bugs."
status: active
applies_to:
  paths: ["cmd/loup/**", "internal/**"]
tags: ["dogfooding", "self-improvement", "dev-workflow"]
---
# Loup-on-Loup Dogfooding & Self-Improvement

Loup develops and verifies itself in an isolated local dev contour (`.git/loup/local.toml`, `.git/hooks/pre-commit`, `.git/info/exclude`) that never ships in release archives (`.goreleaser.yml` packages only `loup`, `LICENSE`, `README.md`).

## Mandatory Self-Audit Loop
After every meaningful change to Loup:
1. **Rebuild the local slim binary** via `powershell -ExecutionPolicy Bypass -File scripts/install-local.ps1` (`CGO_ENABLED=0`, tags from `scripts/build-tags.txt`, `-trimpath -ldflags="-s -w -buildid="`, `<= 25 MB` size gate) into `%LOCALAPPDATA%\loup\bin\loup.exe`.
2. **Run Loup against its own live diff before committing:**
   - `loup doctor` — PASS across lockfile, CI, hooks, binary size, and context audit.
   - `loup check rule test` — all 8-layer DAG architectural rules PASS.
   - `loup doctor --context` — `Grade A` (`0` startup tokens in root AI context files; `SKILL.md <= 120 tok`).
   - `loup kb check` — `0` broken KB anchors, `0` `[STALE]` memory anchors.
   - `loup check --explain --no-record` & `loup review --budget 200` — inspect real risk score, advisories, and triage calibration on our own diff.
3. **Inspect telemetry & auto-demotion periodically:**
   - `loup stats --gain` — verify `ROI Verdict` is `NET POSITIVE`, `PreToolUse p95 <= 25ms`, `Stop` timeouts `< 1%`, and advisory `AUTO_DEMOTE` status stays clean.

## Root-Cause Rule
Any false positive, noisy advisory, cry-wolf review triage, slow hook, or wasted token injection observed while developing Loup is a **product bug in Loup** — fix the underlying algorithm or calibration rather than adding waivers or ignoring it.

## Commit & Release Discipline
- Never include Loup version numbers in git commit messages before an explicit release.
- Keep agent hooks, local overrides, and session telemetry strictly untracked (`.git/info/exclude` / `.git/loup/`).

## 60-Day Kill Switch Schedule (`T0` -> `T0 + 60d`)
- **Window start (`T0`):** `2026-12-25` (pre-cycle telemetry archived under `.git/loup/archive-pre-wave7/`; fresh local `runs.jsonl` and `hook-trace.tsv` measurement started).
- **Mandatory review date (`T0 + 60d`):** `2027-02-23`.
- **Already pruned by Kill Switch:** `loup mcp`, `internal/design` + `ui_slop`, `taint_go`/`taint_cst`, `internal/tune`, built-in `mutate`, 5-file derived doc generator, non-Core-3 native language parsers/resolvers, universal 202-language fallback (`universal_parser.go` + `grammars.DetectLanguage`), 8 deprecated CLI aliases (`baseline`, `rule`, `search`, `changed`, `digest`, `view`, `remember`, `docs`), `ctx --task` & `search.cbor.zst`, dead `loup.toml`/`RuleSpec` fields, `auto_wrap` on read-only `git`/`gh`/`docker`/`kubectl`, and non-Tier-1 `opencode` hook plugin.
- Remaining subsystems under live telemetry review (`runs.jsonl`, `hook-trace.tsv`, and field repos):
  1. **Go structural interface matcher** (`internal/graph/go_interfaces.go`): keep only if `FP <= 10%` on real Go `CallersOfSymbol` / `SymbolBlastRadius` queries.
  2. **Legacy uninstall shims:** remove legacy Tier-2 `strip*` uninstall shims once older local hook installs are no longer in the field.
  3. **Opt-in hook surfaces (`SessionStart`, `PostToolUse`, `SubagentStop`):** prune any opt-in hook phase whose live telemetry shows net-negative wall time or context overhead.
