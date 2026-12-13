# Инженерная база Deep Research проекта `Loup` (2026–2027)

> Сводный технический справочник по итогам 5-трекового параллельного deep research. Фиксирует **конкретные библиотеки, лицензии, протоколы, API, формулы, лимиты, edge cases и жёсткие правила `DO THIS / AVOID THIS`**, на которые опирается дальнейшая детальная проработка модулей `Loup`.

---

## Оглавление
1. [Go AST, графовые алгоритмы, кэш, SCIP и HTML-вьюер `loup map`](#1-go-ast-графовые-алгоритмы-кэш-scip-и-html-вьюер-loup-map)
2. [Per-Project Obsidian, `loup ctx` и Zero-Annotation Drift Engine](#2-per-project-obsidian-loup-ctx-и-zero-annotation-drift-engine)
3. [Универсальные мульти-агентные хуки, Shell AST, Windows и `loup init/doctor`](#3-универсальные-мульти-агентные-хуки-shell-ast-windows-и-loup-initdoctor)
4. [Алгоритмический движок ревью, Supply-Chain и Arid-Node Pruning](#4-алгоритмический-движок-ревью-supply-chain-и-arid-node-pruning)
5. [Two-Tier CI/CD, `loup digest`, дистрибуция и задел 2027](#5-two-tier-cicd-loup-digest-дистрибуция-и-задел-2027)
6. [Сводный бюджет бинарника и лицензионная чистота](#6-сводный-бюджет-бинарника-и-лицензионная-чистота)

---

## 1. Go AST, графовые алгоритмы, кэш, SCIP и HTML-вьюер `loup map`

### 1.1. Pure-Go AST (`odvcencio/gotreesitter` + `go/parser`)
- **Выбор:** `github.com/odvcencio/gotreesitter` (**MIT**, pure Go, `CGO_ENABLED=0`, Go 1.24+). Полная реимплементация Tree-sitter (LR(1)/GLR, DFA-лексер, S-expression query engine, arena-аллокатор, VM для external scanners).
- **Критично для веса бинарника:** полный реестр из 200+ грамматик добавляет **+20–22 МБ**. Собирать строго с build-тегом **`grammar_subset`** (или прямыми импортами 11–12 языков: `go`, `typescript`, `tsx`, `javascript`, `python`, `rust`, `sql`, `markdown`, `json`, `yaml`, `toml`) → вес **~3–4.5 МБ**.
- **Потокобезопасность и память:** `Query` компилируется 1 раз через `sync.Once`; `Parser` — per-worker через `sync.Pool`; обязательно `defer tree.Release()` для возврата аренной памяти.
- **Защита от quirks:** external scanners в Python/Rust/YAML/Markdown/TSX требуют golden-тестов и graceful fallback при `node.HasError()`. Для Go-специфичных точных проверок (Test Anti-Cheat, HTTP Client) использовать stdlib `go/parser` + `go/ast` (~0.2 МБ, 100% точность грамматики).
- **Интерфейс 2027:** `ASTBackend` + `LanguageProvider` + `Extractor` → позволяет в будущем подключать `-tags grammar_blobs_external` (редкие языки без раздутия бинарника) и Tree-sitter ABI 15+.
- **AVOID:** CGo `go-tree-sitter` (ломает кросс-компиляцию и `go install`), `wasilibs/wazero` как основной движок (медленнее, выше RAM, слепота `-race`).

### 1.2. Графовые алгоритмы и кэш (`internal/graph`)
- **Алгоритмы — собственный компактный pure-Go CSR-движок (~500 LOC на `uint32` ID):**
  - **Tarjan SCC** (циклы): ~60 LOC, $O(V+E)$, < 2 мс на 10k узлов.
  - **BFS / Reverse-BFS** (Blast Radius): ~50 LOC, < 1 мс.
  - **Weighted PageRank** (веса по `CALLS`/`IMPORTS`/`IMPLEMENTS`): ~55 LOC, 30–40 итераций, < 5 мс.
  - **Brandes Betweenness Centrality** (God Nodes): точный при $V \le 1500$, при $V > 1500$ — **k-pivot approximate Brandes (`k = 256–512` детерминированных пивотов)** → точность топ God Nodes > 98%, время < 50 мс вместо 2–5 сек.
  - **Leiden** (кластеризация архитектуры): ~300 LOC (local moving + **refinement** для гарантии связности сообществ + aggregation, фиксированный `math/rand/v2` seed для 100% детерминизма).
- **AVOID:** `gonum/graph` (нет Leiden, лишние интерфейсные аллокации), экспериментальный AI-сгенерированный `k8nstantin/go-leiden`.
- **Инкрементальный кэш (`<git-dir>/loup/index.cbor.zst`):**
  - **DO THIS:** **`github.com/fxamacker/cbor/v2`** (MIT, ~200 КБ) + **`github.com/klauspost/compress/zstd`** (с `WithLowerEncoderMem(true)` и `WithEncoderConcurrency(1)`) + атомарный `write-temp → close → rename` (с Windows retry backoff). Cold-start < 3 мс, декодирование 10k узлов за 10–25 мс, 0 блокировок на Windows!
  - **AVOID:** **`modernc.org/sqlite`** (+9–13 МБ бинарника — убивает бюджет!) и **`go.etcd.io/bbolt`** (эксклюзивный `LockFileEx` на Windows → краши `ERROR_LOCK_VIOLATION` при параллельных вызовах!).

### 1.3. Cross-File Resolution, SCIP и не-кодовые экстракторы
- **Шкала уверенности рёбер:** `exact_scip` > `resolved_manifest` > `heuristic_ast`.
- **Go:** `golang.org/x/mod/modfile` (BSD-3-Clause) для `go.mod`/`go.work` + `replace`; файлы одного `package` в директории делят единую package-level таблицу символов.
- **TS/JS:** `github.com/tailscale/hujson` (BSD-3-Clause, JSONC!) для `tsconfig.json` (`extends`, `baseUrl`, `paths`), подмена `.js`/`.mjs` → `.ts`/`.tsx` (ESM `NodeNext`), **обязательное транзитивное разворачивание barrel-реэкспортов (`index.ts`)**, чтобы `index.ts` не становился фейковым God Node.
- **Python / Rust:** `github.com/pelletier/go-toml/v2` (MIT) для `pyproject.toml` (`src`-layout, `__init__.py` re-exports) и `Cargo.toml` (`[workspace].members`, `mod`/`use crate::`).
- **SCIP (опционально):** `github.com/scip-code/scip/bindings/go/scip` (Apache-2.0) — читает `index.scip` от `scip-go`/`scip-typescript`/`scip-python`/`rust-analyzer scip`, апгрейдя точность рёбер до compiler-grade. Использовать SCIP-совместимые ID узлов с Дня 1 (задел под multi-repo federation 2027).
- **Не-кодовые экстракторы:** HTTP routes + SQL DDL + Drizzle через `gotreesitter`; Prisma (`schema.prisma`, ~150 LOC); OpenAPI через `gopkg.in/yaml.v3` (~120 LOC); GraphQL через `github.com/vektah/gqlparser/v2` (MIT); Protobuf через лёгкий лексер (~200 LOC).
- **AVOID:** `pb33f/libopenapi`, `pingcap/tidb/pkg/parser`, `bufbuild/protocompile` (суммарно +15 МБ ради 5% нужных полей).

### 1.4. Автономный HTML-вьюер `loup map` (`go:embed`)
- **Стек:** **Vite + TypeScript + Preact + `vite-plugin-singlefile`**:
  - **Views 1 & 3 (Architecture Clusters, Product Flows, ERD):** **`elkjs`** (`layered`, `ORTHOGONAL`, `INCLUDE_CHILDREN`) + **нативный SVG** + `d3-zoom` (идеальная типографика, semantic zoom, мгновенный SVG/PNG экспорт без `html2canvas`).
  - **View 2 (10k+ Node Topology & Blast Radius):** **`sigma` v3 (WebGL) + `graphology`** (~155 КБ gzip, стабильные 60 FPS на 10k узлов и мгновенная перекраска Blast Radius через `nodeReducer`/`edgeReducer`).
  - **View 4 (PR Diff Walkthrough) + Cmd+K поиск:** Preact stepper + **`MiniSearch`** (~5.6 КБ gzip, без лагов на 10k узлах; избегать `Fuse.js`).
- **Критическая ловушка `file://` + Web Workers = `SecurityError`:**
  1. Начальные `(x, y)` для View 2 (10k узлов) предрасчитываются **прямо в Go** за ~100–200 мс → View 2 открывается на 60 FPS даже двойным кликом по `file://` без Web Worker!
  2. `elkjs` проверяет `location.protocol !== 'file:'`: под `http://` идёт в `blob:` Worker, под `file://` — в main thread (для кластерного уровня 15–120 узлов занимает 20–150 мс).
- **Упаковка:** в Go-бинарнике хранится `viewer.html.gz` (**~550–650 КБ**); данные графа встраиваются в генерируемый `map.html` как base64+gzip и распаковываются браузером через нативный `DecompressionStream('gzip')`.

---

## 2. Per-Project Obsidian, `loup ctx` и Zero-Annotation Drift Engine

### 2.1. Разрешение эмпирического парадокса (ETH Zurich vs Chroma vs ContextBench vs Vercel)
- **ETH Zurich (`arXiv:2602.11988`, 2026):** авто-контекст снижает успех (-3%) и растит токены (+20–23%) из-за over-compliance.
- **Chroma Context Rot (2025) & ContextBench (`arXiv:2602.05892`):** длинный контекст роняет точность монотонно; агенты страдают от Context Usage Drop.
- **Vercel Eval (2026):** чисто pull-only скиллы пропускаются агентами в **~56%** случаев.
- **Решение `Loup` (3 контура):**
  1. **Dormant Mode:** при `< 80` исходных файлов и `< 5` активных карточек `loup ctx` не рекламируется агентам (0 overhead).
  2. **~60-токенный Domain Trigger Index в `AGENTS.md` (≤ 50 строк):** перечисляет только пути, где реально есть невыводимые карточки (побеждает 56% пропуск Vercel без 20% налога ETH Zurich).
  3. **Авто-проекция в native path-scoped rules** (`.claude/rules/`, `.cursor/rules/*.mdc`, `.github/instructions/*.instructions.md`) *только* для `kind: invariant|gotcha` + `priority: critical`.

### 2.2. Схема `.loup/vault/` (100% совместимость с Obsidian 2026)
- **Allowlist `.loup/vault/.gitignore`:** игнорирует `.obsidian/*`, разрешая только `!.obsidian/graph.json` (`colorGroups` по `status`/`kind`) и `!.obsidian/app.json`; запрещает `workspace.json`, `plugins/`, `cache`. Опционально генерирует `.base` (Obsidian Bases YAML) и `.canvas` (JSON Canvas 1.0).
- **Строго плоский YAML frontmatter** (вложенные YAML-объекты ломают Obsidian Properties UI!):
  `id`, `kind` (`invariant|adr|contract|flow|gotcha`), `priority` (`critical|high|normal`), `status` (`active|stale|superseded|archived`), `scope_paths[]`, `symbols[]`, `routes[]`, `verified_at` (`YYYY-MM-DD`), `verified_commit`, `stale_reason`, `aliases[]`, `tags[]` (строго без `#`).
- **Жёсткие лимиты:** 5–15 строк тела карточки (≤ 120–180 токенов), уникальные basename для `[[wikilinks]]`, запрет на автогенерированные обзоры папок/кода.

### 2.3. Алгоритм `loup ctx` (< 30 мс, 0 LLM, без SQLite)
- **Pre-filter:** строго `status == active` (протухшие карточки скрыты).
- **3 канала скоринга:**
  1. **Exact Struct Match:** `scope_paths` (с весом специфичности glob), `symbols`, `routes` × множитель критичности (`invariant ×1.35`, `gotcha ×1.20`, `contract ×1.15`).
  2. **Pure-Go BM25 (~80 LOC в RAM):** по `title (3.0)`, `aliases (2.5)`, `symbols/routes (2.5)`, `tags (1.5)`, `body (1.0)` — для 5–500 карточек работает за < 1 мс без SQLite!
  3. **Топология Obsidian-графа:** **PPR ($\alpha = 0.55$, 15 итераций — фокус на 1–2 хопа)** + **Adamic-Adar** $\sum_{w \in \Gamma(u)\cap\Gamma(v)} \frac{1}{\log(1+\deg(w))}$ (подавляет шумные MOC-хабы с $\deg > 15$).
- **Fusion & Packing:** RRF ($k = 20$, веса `2.0 / 1.0 / 0.8`) → упаковка в бюджет **≤ 350 токенов** (`80%` полные карточки + `20%` 1-строчные указатели `Related`).
- **Формат вывода:** **Structured Plain Markdown (Markdown-KV)** — по бенчмаркам 2025–2026 (Improving Agents, BFCL) превосходит JSON и TOON на разнородных текстовых карточках по точности во всех моделях (Claude, GPT, Gemini, DeepSeek, Qwen). При отсутствии хитов — ровно 1 строка (`~6` токенов).

### 2.4. Zero-Annotation Drift Engine & Каноническая правда 2027
- **Без HTML-комментариев в доках:** извлечение из Markdown AST (`frontmatter`, `inline_code`, `link`, `wikilink`, `fenced_code`) с проверкой путей (`git ls-files` + `git log -M` для rename-подсказок), CLI-скриптов (`package.json`/`Makefile`/`justfile`/`pyproject.toml`/`Cargo.toml`/`go.mod`), AST-символов, нормализованных HTTP-роутов (`{param}`) и БД-таблиц.
- **False-Positive Suppression:** разделение на High Confidence (frontmatter, битые ссылки, мёртвые скрипты → `Error`/auto-stale) vs Medium (текст → `Warning`); **Negative-Assertion Guard** (игнор строк `Do Not:`, `Deprecated:`, `Replaced:`, `Avoid:`); пропуск placeholder'ов (`<path>`, `example.com`) и динамических роутов.
- **Защита от ловушек стандартов 2026–2027:**
  - **НЕ использовать симлинки** (`ln -s AGENTS.md CLAUDE.md` ломается на Windows `core.symlinks = false`!).
  - **Ловушка Claude Code:** при наличии одновременно `CLAUDE.md` и `AGENTS.md` Claude Code молча игнорирует `AGENTS.md` → `CLAUDE.md` обязан содержать `@AGENTS.md`.
  - **Ловушка Copilot:** `.github/instructions/*.instructions.md` без `applyTo` молча неактивны.
  - **Ловушка Cursor:** `.cursor/rules/*.mdc` чувствителен к формату `globs` и игнорирует их при `alwaysApply: true`.
  - **Gemini CLI:** поддерживает чтение `AGENTS.md` напрямую через `.gemini/settings.json` (`context.fileName: ["AGENTS.md", "GEMINI.md"]`).

---

## 3. Универсальные мульти-агентные хуки, Shell AST, Windows и `loup init/doctor`

### 3.1. Верифицированные протоколы 6 агентов → `NormalizedHookEvent` / `NormalizedDecision`
- **Claude Code:** `.claude/settings.local.json` (gitignored!). События: `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `Stop`, `SubagentStop`, `PreCompact`. Матчинг: `Bash|PowerShell` (критично для Windows `CLAUDE_CODE_USE_POWERSHELL_TOOL=1`!), `Edit|Write`, плюс поле `if` для отсечения лишних спавнов. `"async": true` для неблокирующих `PostToolUse`/`PostToolUseFailure`/`PreCompact`. В `Stop` обязательно проверять `stop_hook_active` и не триггериться на `SubagentStop`. **Никогда** не возвращать `"permissionDecision": "allow"` вместе с `updatedInput`.
- **Cursor:** `.cursor/hooks.json` (`version: 1`, camelCase события `beforeShellExecution`, `beforeReadFile`, `afterFileEdit`, `postToolUse`, `stop`, `loop_count`). При compat-чтении `.claude/settings.json` всегда указывать `"matcher": ""` для событий без матчера.
- **Gemini CLI:** `.gemini/settings.json` (`BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent`, `SessionStart`, `PreCompress`). **`timeout` в миллисекундах** (в отличие от секунд в Claude!), «золотое правило»: `stdout` = строго чистый JSON.
- **GitHub Copilot (VS Code / CLI):** `.github/hooks/*.json` (`version: 1`). Регистр имени события меняет формат stdin (`preToolUse` → camelCase `toolName`/`toolArgs`; `PreToolUse` → snake_case). **Fail-closed на `preToolUse`** (любой ненулевой exit code блокирует!). Нативные кроссплатформенные ключи `"bash"`, `"powershell"`, `"command"`.
- **OpenAI Codex CLI:** `.codex/hooks.json` (схема близка к Claude Code; trust gate через `/hooks`).
- **OpenCode:** нет stdio JSON-хуков → `loup init` генерирует ~35-строчный TS-shim `.opencode/plugins/loup.ts`, вызывающий `loup hook --agent opencode` и бросающий `Error` при `deny`.
- **Контракт вывода:** для агентов с JSON-контрактом отдавать валидный JSON на `stdout` + `exit 0`; `exit 2` + `stderr` — только как fallback или когда агент требует `exit 2` (не смешивать!).

### 3.2. Мирная интеграция с Git Hooks (универсальный fallback)
- Всегда использовать `--git-common-dir` для хуков и `info/exclude`, и `--git-dir` для per-worktree состояния. **Санитизировать** `GIT_DIR`/`GIT_WORK_TREE` при запуске дочерних процессов.
- **Lefthook:** писать строго в **`lefthook-local.yml`** + `<git-common-dir>/info/exclude` (0 грязи в Git).
- **`pre-commit` / `prek`:** писать маркерный блок `# >>> loup:begin >>>` в **`<git-common-dir>/hooks/pre-commit.legacy`** (автоматически вызывается `pre-commit`/`prek`).
- **Husky / custom `core.hooksPath`:** **никогда не перезаписывать `core.hooksPath` молча!** Детектить через `git config --show-origin --get core.hooksPath`.
- Внутри sh-шимов всегда POSIX `#!/bin/sh` + `command -v loup >/dev/null 2>&1`.

### 3.3. Pure-Go Shell AST (`mvdan.cc/sh/v3/syntax`) + PowerShell Lexer (< 1 мс)
- **Bash/POSIX:** `mvdan.cc/sh/v3/syntax` (BSD-3-Clause, 50–300 мкс/команда). Собственный helper `extractLiteral` (склеивает quote-splitting `g"i"t` → `git`), разворачивает обёртки (`env`, `command`, `sudo`, `time`, `xargs`), рекурсивно парсит `bash -c "..."` (глубина ≤ 3), проверяет `*syntax.DeclClause` (`export HUSKY=0`) и `*syntax.Redirect` (`< .env`, `> foo_test.go`).
- Ловит: `git commit --no-verify`/`-n`, **`git -c core.hooksPath=/dev/null commit`**, `HUSKY=0`/`LEFTHOOK=0`, `git push --force` в защищённые ветки (текущую ветку читать напрямую из `.git/HEAD` за < 0.1 мс!), `sed -i` по тестам, `python -m pip install`, маскировку exit code в пайпах (`pytest | tail` без `set -o pipefail`), чтение `.env`.
- **PowerShell на Windows:** **не** парсить через `mvdan.cc/sh` и **не** спавнить `pwsh` (+250–800 мс!). Написать ~400 LOC pure-Go PowerShell лексер со снятием backtick-обфускации (``g`it``), алиасами (`gc`/`cat`/`type`/`sls`/`ri`/`sc`), `$env:HUSKY=0`, `-EncodedCommand` (UTF-16LE Base64) и `iex`.

### 3.4. Worktree-Safe состояние, Windows-латентность и неразрушающий `loup init/doctor`
- **Без спавна `git.exe` на хуках:** обход `.git` вверх на чистом Go (< 50 мкс; чтение `gitdir:` + `commondir`).
- **Изоляция сессий:** `<git-dir>/loup/sessions/<sha256(agent+session_id)[:16]>.json`, атомарный `CreateTemp` в той же папке → `Close()` → `os.Rename` с retry backoff при `ERROR_ACCESS_DENIED`/`ERROR_SHARING_VIOLATION` на Windows, оппортунистическая TTL-очистка (7 дней).
- **Zero-Overhead для коллег:** локальные хуки пишутся в `.claude/settings.local.json` / user-global (с < 1 мс проверкой наличия `loup.toml` в `cwd`) / `.git/info/exclude` → 0 `exit 127` и 0 спавнов `bash.exe`/Defender у коллег без `loup`.
- **Неразрушающий мердж:** `tailscale.com/hujson` (RFC 6902 Patch с сохранением комментариев JSONC), идентификация записей `Loup` через CLI-сигнатуру (`--managed`) без добавления невалидных ключей JSON Schema.
- **`loup doctor`:** офлайн-валидация схем через `github.com/santhosh-tekuri/jsonschema/v6` (`go:embed`), аудит bloat `AGENTS.md`/`CLAUDE.md` и MCP startup-токенов (`.mcp.json`, `~/.claude.json`), проверка битых команд, конфликтов хуков и Windows Git Bash задержек.

---

## 4. Алгоритмический движок ревью, Supply-Chain и Arid-Node Pruning

### 4.1. Test Anti-Cheat & Reward-Hacking Engine (`EFPR < 5%`)
- **Сопоставление тестов `BASE` ↔ `HEAD`:** канонические ID (`TestFoo/sub`, `describe::it`, `TestClass::test_bar`, `tests::fn`) + fallback по Jaccard вызываемых символов SUT ($\ge 0.75$).
- **Assertion Strength Downgrade Matrix ($S \in \{0..4\}$):** `L4 (Exact: assert.Equal / toStrictEqual / assert_eq!)` > `L3 (Partial: Contains/Regex/Len)` > `L2 (Truthy/NotNil/Defined)` > `L1 (NotPanics/NotThrow)` > `L0 (Tautology: true==true, x==x)`. Сопоставление по нормализованному субъекту → детекция `ASSERTION_STRENGTH_DOWNGRADE`, `ASSERTION_COUNT_DROP`, `TAUTOLOGICAL_ASSERTION`, ослабления `pytest.raises(ValueError)` → `Exception` и инверсии литералов.
- **Test-Body Sabotage (строго на diff):** новые `.skip`/`.only`/`t.Skip`/`#[ignore]`; `try/catch` вокруг assertions без re-throw/fail; ранний `return` до assertions; **`SUT_MOCKED`** (резолв `jest.mock`/`vi.mock`/`unittest.mock.patch` в production-файл из того же PR); `__eq__`-хаки (`return True`); изменение снапшотов одновременно с codefix и флаги `-u`/`--updateSnapshot`.
- **Stale-Green Proof (`.loup/receipt.json`):** канонический `SHA-256` только по исполняемым/сборочным файлам (`git ls-files -co --exclude-standard`, исключая `*.md`/`docs/`/`.loup/`).
- **Precision Safeguards:** 1-уровневый intra-file expansion для вынесенных assertion-хелперов + подавление при рефакторинге в table-driven (`t.Run` в цикле, `test.each`, `@pytest.mark.parametrize`).

### 4.2. AI Supply-Chain: `api.deps.dev/v3` + Нативные реестры + Приватные реестры + Lockfiles
- **2-уровневая архитектура проверок (только *новые* зависимости из diff):**
  1. **Уровень 1 (1 batch HTTP-запрос на весь PR):** `POST https://api.deps.dev/v3/versionbatch` (до **5 000** пакетов, `system`: `NPM|PYPI|CARGO|GO`, без API-ключа) → существование, `publishedAt`, **`spdxLicenseExpression`**, `advisoryKeys` (OSV), `SOURCE_REPO`. *(Нет download counts!)*
  2. **Уровень 2 (точечно для новых/не найденных пакетов):**
     - **npm:** `registry.npmjs.org/{pkg}` (full JSON, т.к. `vnd.npm.install-v1+json` вырезает `time`!) + `api.npmjs.org/downloads/point/last-month/{pkg}` (bulk до 128, но **scoped `@org/pkg` только поштучно!**).
     - **PyPI:** `pypi.org/pypi/{pkg}/json` (PEP 639 `license_expression`) + `pypistats.org` (кэш 24ч, жёсткий лимит ~5 req/s, ~30 req/min).
     - **crates.io:** `crates.io/api/v1/crates/{crate}` (**обязательный `User-Agent`**, иначе `403`! Лимит **1 req/s**, лицензия в `versions[i].license`).
     - **Go:** `proxy.golang.org/{escaped}/@v/{ver}.info` (**обязательное `!`-экранирование заглавных букв**: `Azure` → `!azure`).
- **Slopsquatting & Licenses (`EFPR < 2%`):** 404 = `PHANTOM_PACKAGE_HALLUCINATION`; конъюнкция `age < 30d && downloads < 500 && no repo` = `SLOPSQUATTING_RISK`; Damerau-Levenshtein = 1 к offline Top-5000 = `TYPOSQUAT_CANDIDATE`; разбор дерева `spdxLicenseExpression` (`OR` допустим если допустим ≥ 1 операнд, `AND` требует оба, учёт `WITH`).
- **Fail-Closed Privacy (приватные реестры):** до любых HTTP-запросов проверять `.npmrc` (`@scope:registry`), `GOPRIVATE`/`GONOPROXY`/`go.mod replace`, `uv.toml`/`pyproject.toml [tool.uv.sources]`/`pip.conf`, `.cargo/config.toml` (`replace-with`, `registry =`) — **никогда** не отправлять приватные имена наружу!
- **Lockfile Integrity:** синхронность манифест ↔ lockfile (`package-lock.json` v2/v3, `pnpm-lock.yaml` v9, `go.sum`, `uv.lock`, `Cargo.lock`) + `LOCKFILE_HASH_TAMPERING` (изменение хеша без смены версии) + `Host Switch` + `UNSOLICITED_LOCKFILE_CHURN` (> 50 записей при 0 правок манифеста).

### 4.3. Production-Escape & Agentic Security (`EFPR < 2%`)
- **Env Var Drift:** AST-литералы `process.env`/`os.Getenv`/`os.environ`/`env::var` против `.env.example`/`docker-compose.yml` (авто-выкл если в репо нет env-манифестов; пропуск системных env и выражений с default/fallback). Плюс безусловные `localhost`/пути `/Users/...`, `C:\Users\...` в прод-коде.
- **Missing Network Timeouts:** новые бэкенд-вызовы `http.Get`/`http.Client{}` без `Timeout`, `requests.*` без `timeout=` (в `httpx` только явный `timeout=None`), бэкенд `fetch` без `signal`, `reqwest::get` / `Client::new()`.
- **Generated-File Hand-Edit:** стандарт Go `^// Code generated .* DO NOT EDIT\.$`, `@generated`, `DO NOT EDIT` — **триггерится только если исходная схема в PR НЕ менялась**.
- **Rules File Backdoor & GlassWorm:** Unicode Tags `U+E0000–U+E007F` (вне emoji-флагов `U+1F3F4`), Variation Selectors `U+FE00–U+FE0F` (кластер ≥ 2 или после ASCII) & `U+E0100–U+E01EF`, Bidi `U+202A–U+202E`/`U+2066–U+2069`, Zero-Width `U+200B–U+200D`/`U+FEFF` (вне byte 0 и emoji ZWJ) + аудит `.mcp.json` (shell injection, непинованные `npx -y`, небезопасный HTTP).
- **Pure-Go Destructive SQL Migrations** (`DROP TABLE`/`COLUMN`, `TRUNCATE`, `CREATE INDEX` без `CONCURRENTLY`, `ADD COLUMN NOT NULL` без `DEFAULT`) + **Static Flaky Tests** (`sleep`, `setTimeout`, немоканный clock/random, хардкод портов — строго на новых тестах).

### 4.4. Google Petrović Arid-Node Pruning (`loup diff-targets`)
- Подавление «сухих» узлов AST (логирование, метрики, DTO, геттеры, форматирование строк, обёртки ошибок, генерируемый код) → выдача точных диапазонов `file:start-end` для `stryker --mutate`, `gremlins --diff`, `cargo-mutants --in-diff`.
- **Ранжирование и Hard Cap (Top 3–5 выживших мутантов на PR):**
  - Только `SURVIVED`/`LIVED` на **покрытых** строках (исключить `NoCoverage`).
  - Максимум **1 мутант на строку**, максимум **2 на функцию**.
  - $\text{Score}(m) = W_{\text{op}} \times W_{\text{ctx}} \times W_{\text{risk}}$ (`3.0` инверсия ветвлений, `2.5` границы `<`/`<=`, `2.0` логика/арифметика; `×1.5` для `auth/billing/crypto/sql/tx`). Отсечение `< 1.5`, вывод Top 3–5.

---

## 5. Two-Tier CI/CD, `loup digest`, дистрибуция и задел 2027

### 5.1. Two-Tier Concurrency-Safe CI (GitHub Actions & GitLab CI)
- **Concurrency:** `group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}` + `cancel-in-progress: true` (никогда не отменяет `main`!). В GitLab: `workflow: auto_cancel: on_new_commit: interruptible`.
- **Draft PR Gating:** Tier 1 (`loup check`, path-filtered линтеры, `autofix.ci`) идёт всегда за < 30–60с; Tier 2 (`trufflehog --results=verified`, тяжёлые тесты, arid-pruned мутации) пропускается на Draft PR (`!github.event.pull_request.draft` / `$CI_MERGE_REQUEST_TITLE =~ /^(Draft:|WIP:)/i`).
- **Supply-Chain урок CVE-2025-30066:** использовать **`dorny/paths-filter`** (НЕ `tj-actions/changed-files`!) и пинить все сторонние actions по 40-символьному commit SHA (контроль через `zizmor`).
- **Path-filtered OSS-инструменты:** `.github/workflows/**` → `actionlint` + `zizmor`; `Dockerfile*` → `hadolint`; `migrations/*.sql` → `squawk`; `openapi*` → `oasdiff --allow-external-refs=false`; `*.proto` → `buf lint` + `buf breaking`; форматирование → `autofix.ci` (отдельный workflow с `name: autofix.ci` и `contents: read` — работает даже на Fork PR!).
- **`Respect Repo Formatter First`:** walk-up от файла до корня монорепы; 1 победитель на экосистему (`biome` > `oxlint` > `prettier`/`eslint`; `tsgo` > `tsc`; `ruff` > `black`/`flake8`; `ty` > `pyright` > `mypy`; `golangci-lint` > `gofmt`; `rustfmt`/`clippy`); предпочитать локальный бинарь (`./node_modules/.bin/`, `.venv/bin/`); если конфига форматтера нет — не навязывать форматирование.
- **Shallow Clone Auto-Fetch:** при ошибке `git merge-base` на shallow repo: `fetch --depth=50` → `--deepen=200` (×2) → `--unshallow`.
- **Fork PR Zero-403 3-Tier Reporter:** Level 1 (sticky PR comment `<!-- loup:pr-summary:v1 -->` + Silent Green + SARIF upload `continue-on-error: true`) → при `403` Level 2 (`$GITHUB_STEP_SUMMARY` ≤ 256 KiB + Top-10 `::error` annotations + артефакт) → Level 3 (stdout + exit code).

### 5.2. `loup digest` (3,000 строк логов → ≤ 40 строк / ~250 токенов)
- **Нативные парсеры:** `go test -json` (группировка по `(Package, Test)`, игнор parent-fail при leaf subtest, `build-fail` в Go 1.24+), `vitest`/`jest` (`--outputFile` чтобы `console.log` не ломал JSON), `pytest --junitxml --tb=short`, `tsc`/`tsgo --noEmit --pretty false`, `cargo --message-format=json` (+ fallback для `libtest` stdout / `cargo nextest`), SARIF 2.1.0, `loup check --format json`.
- **Дистилляция:** единый IR (`DigestItem`) → **Root-Cause Dominance** (ошибка `BUILD` подавляет `TEST` в том же пакете) → дедупликация `(Class, RuleOrID, normalized(Summary))` → сортировка `BUILD > TYPE > SECURITY > CONTRACT > ARCH > TEST > LINT` → жёсткий cap `--max-lines 40` / ~250–350 токенов + сгруппированный блок `Local Repro`.
- **Лимиты платформ:** GitHub PR comment ≤ 32k chars (лимит 65k), `$GITHUB_STEP_SUMMARY` ≤ 256 KiB (лимит 1 MiB), workflow annotations ≤ 10 errors, inline Mermaid ≤ 15–18 узлов / ≤ 8 КБ (иначе авто-свёртка в таблицу).

### 5.3. Дистрибуция, Supply-Chain Trust и `loup.toml`
- **GoReleaser v2.10+ (`CGO_ENABLED=0`, `-trimpath`, `-s -w`):** **`homebrew_casks`** (вместо deprecated `brews:`), `scoops`, `wingets`, `aqua-registry` (`mise`), `go install`, checksum-verified `install.sh`, thin zero-`postinstall` npm (`optionalDependencies` по `os`/`cpu`) и PyPI platform wheels.
- **`loup-dev/action@v1`:** composite action, качает **1** бинарник `loup` по прямому release URL (0 вызовов REST API → 0 rate limits 60 req/hr!) + обязательная проверка SHA-256 + `actions/cache@v4`.
- **SLSA Provenance:** `actions/attest@v4` (SLSA v1.0 Level 2/3 через OIDC) + Cosign `.sigstore.json` для релизов `loup` — и та же in-toto/DSSE-архитектура как фундамент `Loup Enterprise` аттестаций ворот качества в 2027.
- **`loup.toml`:** парсер `github.com/pelletier/go-toml/v2` (MIT, `DisallowUnknownFields()`, `version = 1`), 5 строк по умолчанию (`version`, `profile`, `critical_paths`, `ignore`), расширяемый для `strict` и Enterprise.

---

## 6. Сводный бюджет бинарника и лицензионная чистота

| Компонент | Библиотека / Реализация | Лицензия | Вес в бинарнике (`-s -w`) |
| :--- | :--- | :--- | :---: |
| Go runtime + stdlib + CLI + `go/parser` | Go 1.24+ stdlib | BSD-3-Clause | ~4.0 МБ |
| Pure-Go Tree-sitter (11–12 языков) | `odvcencio/gotreesitter` (`grammar_subset`) | MIT | ~3.5 МБ |
| Shell AST (Bash + PowerShell) | `mvdan.cc/sh/v3/syntax` + свой PS лексер | BSD-3-Clause | ~0.6 МБ |
| Конфиги и схемы | `x/mod`, `tailscale/hujson`, `go-toml/v2`, `yaml.v3`, `gqlparser/v2`, `jsonschema/v6` | MIT / BSD / Apache-2.0 | ~2.5 МБ |
| Опциональный SCIP | `scip-code/scip/bindings/go/scip` + `protobuf` | Apache-2.0 / BSD | ~1.2 МБ |
| Кэш графа | `fxamacker/cbor/v2` + `klauspost/compress/zstd` | MIT / BSD | ~0.6 МБ |
| Ядро Loup (`graph`, `obsidian`, `check`, `digest`, `hookengine`, `reporter`) | Собственный Go-код | Apache-2.0 | ~0.8 МБ |
| Интерактивный HTML-вьюер (`go:embed`) | `viewer.html.gz` (Preact + `elkjs` + `sigma` v3 + `graphology` + `MiniSearch`) | MIT / EPL-2.0 (ELKjs) | ~0.6 МБ |
| **ИТОГО (`CGO_ENABLED=0`)** | **1 статический бинарник, 0 внешних рантаймов** | **100% Apache-2.0 совместимо (0 GPL/LGPL)** | **~13.5–15.5 МБ** |
