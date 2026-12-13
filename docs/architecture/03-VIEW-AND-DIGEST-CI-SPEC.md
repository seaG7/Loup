# `Loup` — Adaptive View, Commit Review, LogDx-CI Digest и Commit-First CI (03-VIEW-AND-DIGEST-CI-SPEC, v7)

> Покрывает `internal/view`, `internal/review`, `internal/digest`, `internal/config`, `internal/setup` (`loup init`/`doctor`/`changed`), `action/` и дистрибуцию.
> Главный принцип v7: **универсальный контур под любой коммит и любой CI без бот-пушей в защищённые ветки, без гонок в PR-комментариях и без визуального шума.**

---

## 1. `internal/view` — Adaptive Visualization

- **`loup view [scope] [--format auto|ascii|mermaid]`:**
  - `--format ascii` (default в TTY / CLI-агентах Claude Code, Codex, Gemini CLI, OpenCode): компактная Unicode/ASCII схема дерева модулей и связей — 2× меньше токенов и мгновенно читается в терминале.
  - `--format mermaid` (Markdown, `docs/loup/`, `$GITHUB_STEP_SUMMARY`): строгий **Mermaid v10-compatible subset** (`flowchart TD`), жёсткий лимит **`max_nodes <= 15 AND max_edges <= 28`**, **Hub-деклаттеринг** (`fan-in > 60%` выносится в сноску *Shared foundation*), синтетические ID (`n1..nN`), экранирование `"` `[` `]` `(` `)` `<` `>`, потолок `< 30 KB` / `< 150 edges`.
- **Delta-граф коммита:** 1-hop + топ-5 entrypoints; 2-hop только при изменении экспортируемых сигнатур/роутов/схем.
- **Слоистые `docs/loup/`:**
  - `OVERVIEW.md` — гибрид (без заголовка `DO NOT EDIT`, описания доменов вне `<!-- loup:auto -->` + владельцы из `CODEOWNERS` + карта доменов `≤ 10` блоков).
  - `ARCHITECTURE.md` — иерархия (1 диаграмма верхнего уровня + доменные под-диаграммы в `<details>`, каждая `≤ 15` узлов).
  - `DATA.md` — только статически доказуемые схемы/роуты/CLI/дефолты (`<runtime/env>` для динамических).
  - `METRICS.md` — Markdown-таблица + Unicode sparklines (`xychart-beta` только при `N ≥ 5`).

---

## 2. `internal/review` — Deterministic Commit Triage & External Surface Delta (NEW в v7)

Работает для **любого коммита или диапазона** (`loup review [commit|range]`, < 300 мс, $0 LLM, 0 галлюцинаций):
1. **4 корзины диффа:**
   - 🔴 **Contract / Behavior / Security:** изменения экспортируемых сигнатур, HTTP/CLI роутов, SQL-схем, конфигов и находки `internal/verify`.
   - 🟡 **Core Logic:** изменённые тела бизнес-функций и новые рёбра графа.
   - 🟢 **Tests & Docs:** изменения тестов и живой документации.
   - ⚪ **Mechanical / Boilerplate:** переименования `-M40%`, переносы по MinHash AST, generated-файлы (сворачиваются в `<details>`).
2. **Топологический порядок чтения (`Review Order`):** *Схемы/Контракты → Entrypoints (`NodeRoute`/CLI) → Реализация → Тесты*.
3. **External Surface Delta:** компактная 1-табличная сводка (`+2 routes`, `~1 exported signature -> 14 callers in 4 domains`, `+1 SQL table`, `+1 env var`).
4. **Жёсткий визуальный бюджет сводки (анти-CodeRabbit):** на чистом коммите — тихий зелёный статус или ≤ 5–8 строк; подробности строго под `<details>`.

---

## 3. `internal/digest` — Typed Tool Adapters + LogDx-CI Repair Brief

### 3.1. Typed Tool Adapters Registry (`internal/digest/adapters/`)
- Нативные JSON-адаптеры для тулов без SARIF (или с проблемным SARIF): **`squawk --reporter=json`**, **`oasdiff breaking --format json`**, **`biome ci --reporter=json`** (<2.4), **`trufflehog --json`** (streaming, без OOM), **`ast-grep scan --json=compact`** (никогда не вызывать `sg` из-за `/usr/bin/sg` на Linux!).
- Нормализаторы SARIF 2.1.0: `loup check`, `ruff`, `golangci-lint` (автодетект v1 `--out-format` vs v2 `--output.sarif.path`), `osv-scanner` (извлечение реального CVSS из `properties`), `zizmor` (`zizmor/severity`).

### 3.2. Логи CI без бага `gh` 64 KiB
- `loup digest --from-gh <run-id>` (opt-in сетевая команда, блокируется `LOUP_OFFLINE=1`) использует нативный Go HTTP-клиент GitHub REST API с **16 МБ буфером** и демультиплексированием `##[group]` / `##[endgroup]`.
- **Tier A:** структурированные `go test -json`, `pytest --junitxml`, `vitest --reporter=junit`, `cargo nextest` JUnit XML.
- **Tier B (LogDx-CI Hybrid Anchor+Window):** чистит шум, **сохраняет целиком** assertion diffs и проектные фреймы стека, держит tail-буфер 150 строк на OOM/crash (`exit 137`), классифицирует падение по `model.FailureClass` и извлекает best-effort `ReproCmd` из `##[group]Run ...` (с `regexp.QuoteMeta`).

---

## 4. `internal/config` и `internal/setup` (`loup doctor` + `loup init` / `--uninstall`)

### 4.1. `loup doctor` — Day-0 Read-Only Harness Readiness Auditor (0 записей на диск)
Проверяет готовность самого репозитория к быстрой детерминированной верификации ИИ-агентов (без «попугайского балла 73/100», только факты `PASS / GAP / RISK`):
- **Local↔CI Command Parity:** наличие воспроизводимых команд build/test/lint/typecheck и их совпадение с CI-файлами.
- **Static Backpressure Gaps:** strict mode (`tsconfig`, Python typechecker), lockfile, наличие базовых линтеров.
- **Worktree Isolation Risks:** хардкод портов/локальных БД в тестах, отсутствие `.env.example`, файлы >800 LOC с высоким fan-in.
- **Context Hygiene:** раздутый `AGENTS.md`/`CLAUDE.md` и правила прозы, дублирующие уже настроенные линтеры.

### 4.2. `loup.toml` (v1, безопасные неинвазивные дефолты)
```toml
version = 1
offline = false # true (или LOUP_OFFLINE=1) полностью отключает сеть

[git]
default_branch = "auto" # автодетект без привязки к main
include_paths = []      # partial monorepo adoption
exclude_paths = []

[docs]
sources = ["AGENTS.md", "CLAUDE.md", "README.md", "docs/**/*.md"]
startup_token_budget = 1800
sync_agent_rules = "none" # 0 копий в вендорные папки по умолчанию (opt-in!)
tier2_docs_mode = "check-only" # check-only | pr (opt-in с GitHub App)

[verify]
blockers = "default"
phantom_package_check = false # opt-in (0 утечек приватных имён в сеть!)

[view]
output_dir = "docs/loup"
max_nodes = 15
max_edges = 28

[analytics]
enabled = true
storage = "local" # local (<git-dir>/loup/) | artifact | orphan-branch (opt-in)
```

### 4.3. Workspace-Aware `loup init` и полный `loup init --uninstall [--purge]`
- Workspace-aware discovery (`pnpm-workspace.yaml`, `go.work`, `Cargo.toml`, `pyproject.toml`, ESLint v9 flat config, Biome v2 + ESLint, `golangci-lint` v1/v2) с вызовом линтеров строго из локального локфайла (`pnpm exec`, `uv run`, `go tool`).
- В `AGENTS.md` — максимум 2 строки-указателя на `.loup/context/` (0 процедурных правил для нейронки!).
- `--uninstall`: по манифесту `.loup/.manifest.json` чисто удаляет CI/срезы/кэш (`facts`/`graph`/`dashboard`), сохраняя `runs.jsonl` без `--purge` и удаляя всё с `--purge`.

---

## 5. Commit-First & Fork-Safe CI + Дистрибуция

- **Без `dorny/paths-filter`:** 5 мс pure-Go `loup changed --format github-outputs` (fail-closed, поддерживает `merge_group`, без `fetch-depth: 0`).
- **На любой коммит/пуш/PR/MR:**
  - Read-only `GITHUB_TOKEN` (0 ошибок `403` на форках и 0 Pwn Request RCE!): сводка + Delta Mermaid пишутся в **`$GITHUB_STEP_SUMMARY`**, а 2 КБ `commit-run.json` — в артефакт джобы.
  - Раздельные `loup-check.yml` (`cancel-in-progress: true`, `pull_request` + `push` + `merge_group`, единственный Required Check `loup-gate`) и опциональный `loup-sync.yml` (`cancel-in-progress: false`).
  - GitLab CI: нативные `rules:changes:`, `interruptible: true`, `resource_group`, вывод **`--format gitlab-codequality`**.
- **Дистрибуция (стандарты 2026):**
  - `loup-dev/action@v1`: прямой `curl` с Release URL в `$RUNNER_TOOL_CACHE` (~0.5 с, **без `actions/cache` для бинарника и без Node.js!**) + pinned SHA-256 + `gh attestation verify`.
  - `npm`: platform-specific `optionalDependencies` (**0 `postinstall`** — работает в `pnpm v10+`, `bun`, `npm --ignore-scripts`).
  - `PyPI`: нативные **PEP 427 platform-specific binary wheels** (**0 скачиваний в рантайме**).
  - OS: Scoop, `homebrew-core` / `curl | sh` / `mise` / `aqua`; Winget — в v1.0.
