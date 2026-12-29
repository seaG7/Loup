---
id: hook-and-context-budget
title: "Hook Hot-Path Latency & Zero-Bloat Context Budget"
summary: "PreToolUse must never fire on Read, stay p95 <= 25ms with zero heavy I/O on the hot path, and keep NetTokenDelta >= 0."
status: active
applies_to:
  paths: ["internal/hooks/**", "internal/setup/**", "internal/analytics/**"]
  symbols: ["internal/hooks/install.go#mergeClaudeOrCodexHooks", "internal/analytics/hook_trace.go#AppendHookTrace"]
tags: ["hooks", "latency", "tokens", "telemetry"]
---
# Hook Hot-Path & Context Budget Invariants

## Hard Budgets
- **Zero Read-tool hooks & `minimal` default:** Never include `Read` or `read_file` in default `PreToolUse`, `preToolUse`, or `BeforeTool` matchers. Default hook profile is `minimal` (mutating shell/edit + diff-only `Stop`; `PostToolUse` and `SubagentStop` stay opt-in under `full`).
- **Hot-path latency (`PreToolUse p95 <= 25ms`, repeat clean `Stop < 2ms`):** No JSON compaction, no log rotation, no full-repo graph builds on the hook hot path; repeat clean `Stop` uses the zero-`git.exe` session cache (`TryStopCleanFastNoGit`). Telemetry uses `<0.15ms` lock-free `O_APPEND` TSV (`AppendHookTrace`); compaction runs strictly off the hot path.
- **Zero startup tax:** Never auto-generate or bloat `AGENTS.md` / `CLAUDE.md`. Keep root context at `Grade A`; deliver project knowledge via scoped `docs/kb/*.md` and `.loup/memory.jsonl` on demand.
- **Single Responsibility skills (`<= 120 tok`):** Generated `SKILL.md` / `loup.mdc` must never compete with native file read/grep; trigger Loup only for deterministic impact (`--impact`), branch diff (`--diff`), output compression (`test`/`wrap`), and scoped memory (`loup kb add`).

## Honest Telemetry
- `NetTokenDelta = TokensSaved - TokensInjected` must bill actual emitted stdout tokens and never hide overhead behind synthetic multipliers.
- If `loup stats --gain` reports `OVERHEAD WARNING` or `LATENCY WARNING`, cut JIT payload size or optimize hot-path I/O before adding new features.
