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
1. **Rebuild the local slim binary** via `powershell -ExecutionPolicy Bypass -File scripts/install-local.ps1` (`CGO_ENABLED=0`, tags from `scripts/build-tags.txt`, `-trimpath -ldflags="-s -w -buildid="`, `<= 27 MB` size gate) into `%LOCALAPPDATA%\loup\bin\loup.exe`.
2. **Run Loup against its own live diff before committing:**
   - `loup doctor` — 5/5 PASS, `0` source files `> 800 LOC`.
   - `loup rule test` — all 8 DAG architectural rules PASS.
   - `loup docs audit` — `Grade A` (`0` startup tokens in root AI context files).
   - `loup kb check` & `loup remember --list` — `0` broken KB anchors, `0` `[STALE]` memory anchors.
   - `loup check --explain --no-record` & `loup review --budget 200` — inspect real risk score, advisories, and triage calibration on our own diff.
3. **Inspect telemetry & self-tune periodically:**
   - `loup stats --gain` — verify `ROI Verdict` is `NET POSITIVE`, `PreToolUse p95 <= 25ms`, and cumulative hook wall-time stays negligible.
   - `loup tune --proposals` — review evidence-backed proposals surfaced from our own sessions.

## Root-Cause Rule
Any false positive, noisy advisory, cry-wolf review triage, slow hook, or wasted token injection observed while developing Loup is a **product bug in Loup** — fix the underlying algorithm or calibration rather than adding waivers or ignoring it.

## Commit & Release Discipline
- Never include Loup version numbers in git commit messages before an explicit release.
- Keep agent hooks, local overrides, and session telemetry strictly untracked (`.git/info/exclude` / `.git/loup/`).
