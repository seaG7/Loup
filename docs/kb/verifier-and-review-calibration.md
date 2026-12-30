---
id: verifier-and-review-calibration
title: "Verifier Signal & Calibrated Review Triage"
summary: "Keep CI blockers strictly high-precision, never let review triage block CI, and prevent cry-wolf warnings on routine diffs."
status: active
applies_to:
  paths: ["internal/verify/**", "internal/review/**"]
  symbols: ["internal/review/review_triage.go#computeHumanReviewTriage"]
tags: ["verify", "review", "calibration", "anti-noise"]
---
# Verifier & Review Calibration Rules

## Precision Over Volume
- **Blockers (`SevBlocker`):** Reserved for objective, deterministic defects (anti-cheat test deletion/skipping, policy tampering, real broken callers, verified security leaks, DAG boundary violations). Never promote heuristic style checks to blockers.
- **Stage escalation:** Respect `StageLocal` (fast, WIP-tolerant), `StagePR` (full diff gate), and `StageRelease` (strictest). Avoid blocking local iteration with WIP noise.
- **Human Review Triage (`human_review_tier`):**
  - Strictly informational metadata on `review.Packet` (`routine | quick-scan | recommended`) — **must never alter CI exit codes or block merges**.
  - Routine commits and backwards-compatible additive changes (e.g. adding struct fields or new helpers) must stay `routine` (or `quick-scan` only on genuinely large/wide diffs), never `recommended`.
  - Test any new rule or triage heuristic against a real working diff of the repository (`loup check --explain --no-record` and `loup review`) before committing.
