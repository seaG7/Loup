# `Loup` v1.0 Platform Design — Waves 5–8 (05-V1-PLATFORM-DESIGN, Red-Team Hardened)

> Целостная, прошедшая Red-Team аудит спецификация развития `Loup` от v0.3 к v1.0: замыкание нулевой токен-нагрузки в хуках, zero-config Obsidian-native база знаний + O(1) хирургический `loup ctx` v2, интерактивная многослойная визуализация (`loup view` v2 + `loup map`), алгоритмическое ревью v2 (symbol call-graph + diff-delta контракты/сложность без 2-го LLM) и честный цикл ROI-аналитики + безопасный `loup tune` v2.

---

## 0. Архитектурные ограничения, 8-слойный DAG и Anti-Scope

Все новые модули Волн 5–8 обязаны соблюдать инварианты v7:
- **Pure Go (`CGO_ENABLED=0`), единый статический бинарник, 0 фоновых демонов, `$0 LLM`, 100% offline CI (`LOUP_OFFLINE=1` fail-closed).**
- **Строгий 8-слойный ациклический Package DAG** (самопроверка через расширенный `.loup/rules/loup-dag.toml` ДО написания кода каждой волны):
  - **Слой 0 (`internal/model`)**: 0 импортов `internal/*`. Хранит чистые DTO, включая `model.KBNote` и расширенный `model.DocSection` (`Links`, `AppliesTo*`, `Status`) — благодаря этому Слой 3 `graph` может связывать документы без импорта Слоя 4 `docindex`!
  - **Слой 3 (`internal/layout`)**: **0 импортов `internal/*`** (чистый детерминированный алгоритм на простых структурах). Никогда не импортирует соседний `internal/graph`; свободно используется из `view`, `mapgen`, `docs`, `verify`.
  - **Слой 3 (`internal/graph`)**: получает `FindPairedTests`, `InferTestCommand` (вынесены из Слоя 5 `docs` в `graph/tests_pair.go` — теперь доступны и `verify`, и `hooks`, и `docs`, и `cmd/loup` без нарушений DAG!), `AttachDocs(sections, notes)` (только DTO из `model`) и `EdgeCalls`.
  - **Слой 4 (`internal/docindex`)**: расширяется `kb.go`, `bm25.go`, `cache.go` (YAML frontmatter через pure-Go `go.yaml.in/yaml/v3`, `[[wikilinks]]`, BM25).
  - **Слой 5 (`internal/mapgen`)**: изолирован от всех соседей Слоя 5 и от Слоёв 6–8; принимает готовые DTO аналитики/ревью из `cmd/loup` (Слой 8).
  - **Слой 6 (`internal/hooks`)**: **НИКОГДА не импортирует `internal/analytics`** (сохраняем `dag-hooks-isolation`). Возвращает метаданные телеметрии (`RuleIDs`, `Blocked`, `TokensSavedEst`) в `hooks.Decision`, а запись в `runs.jsonl` делает **только `cmd/loup/cmd_hook.go` (Слой 8)**.
- **Каждый `.go` файл < 800 LOC** (`loup doctor` `[PASS] oversized_files`): все новые модули сразу разносятся по компактным файлам (`verify/secrets.go`, `verify/sql_lint.go`, `verify/callgraph_check.go`, `verify/complexity.go`, `verify/env_openapi.go`, `graph/tests_pair.go`, `graph/docs_attach.go`, `graph/callgraph.go`, `docindex/kb.go`, `docindex/bm25.go`, `docindex/cache.go`).
- **BaseRef / HEAD Trust Model:** `loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml` и `.loup/languages/*.{toml,scm}` в `check` и `hook` читаются строго из `BaseRef` / `HEAD`.

### Anti-Scope (что принципиально НЕ делаем)
1. **Никакого локального MCP-сервера** для контекста/графа (налог 15k–55k токенов на каждый ход). Остаёмся 100% CLI + нативные хуки.
2. **Никакого Vector RAG / эмбеддингов** — структурный AST-граф + `applies_to` + pure-Go BM25 бьют векторы по точности и скорости при 0 МБ RAM.
3. **Никакой LLM-переписываемой вики** (*knowledge base poisoning*). Код-факты генерируются только из AST (`$0 LLM`).
4. **Никакого force-directed «клубка макарон»** и **никаких бот-коммитов `map.html` в git** (локально в `<git-dir>/loup/map.html`, в CI — job artifact).
5. **Никакого 2-го LLM-ревьюера, «рейтинга слопа 0–100», эвристик чисел в прозе и `ORPHANED_NEW_SYMBOL` на экспортах.**

---

## 1. Волна 5 — Zero-Rule Token Supercharger & Замыкание хуков

**Цель:** снизить расход токенов ИИ-агентов в реальном coding loop на 60–90% при **0 новых строках правил в `AGENTS.md`**, закрыть слепую зону `loup hook stop` и включить честный автоматический учёт ROI.

### 1.1 Полный граф и `RepoFiles` в `loup hook stop` (и быстрый кэш в `post`)
- В `cmd/loup/cmd_hook.go` для `stop` вызываем `indexRepo(ctx, repo, loadTrustedHookParser(ctx, repo))` (строго парсер из `HEAD`, никогда working tree!) и передаём `Graph` + `RepoFiles` в `HandleStop` → `verify.Run`. Все правила `boundary_deny`, `DUPLICATE_HELPER_REUSE` и кросс-файловый `TEST_LITERAL_LEAKED_TO_PROD` теперь работают в `hook stop`.
- В `post` (бюджет < 20 мс): читаем `facts.cbor.zst` **только если размер файла ≤ 2 МБ** (иначе откладываем LSH-проверку клонов до `stop`, не нарушая 20-мс латентность на огромных монорепах!).
- Переносим `FindPairedTests` и `InferTestCommand` из `internal/docs/ctx.go` в **Слой 3 `internal/graph/tests_pair.go`**.

### 1.2 Безопасный `PreToolUse` Auto-Wrap (`updatedInput`)
- **Конфиг в `loup.toml` (читается строго из `HEAD`):**
  ```toml
  [hooks]
  auto_wrap = true          # прозрачная обёртка шумных test/build команд в `loup wrap -- ...`
  jit_context = true        # впрыск кратких инвариантов/caller-ов через additionalContext
  ```
- **Диалект агента (`--agent claude|codex|cursor|opencode`):**
  - `loup hook install` прописывает явный флаг `--agent <name>` в генерируемых конфигах (`isExactLoupHookCmd` обновляется для чистого idempotent uninstall).
  - `updatedInput` выдаётся **только для проверенных совместимых агентов** (Claude Code; OpenCode — после обновления `loup-hook.js` для чтения `res.stdout` и подмены `output.args.command`). Cursor и Codex не получают несовместимый JSON.
- **Жёсткие предохранители безопасности и отладки:**
  1. **НИКОГДА не возвращаем `"permissionDecision": "allow"`** вместе с `updatedInput` (иначе обойдётся стандартный запрос подтверждения пользователя для `go test`/`npm test`!). Поле `permissionDecision` опускается — политика разрешений хост-агента остаётся полностью в силе.
  2. Опасные команды (`rm -rf`, `git push --force`, `policy tamper`, `PHANTOM_PACKAGE_404`, `go test -exec` / `-toolexec`) проверяются **ДО** auto-wrap.
  3. Защита от рекурсии и отсутствия бинарника: пропускаем auto-wrap, если `LOUP_IN_WRAP=1` (выставляется в `cmdWrap`), или `filepath.Base(argv[0])` ∈ `{loup, loup.exe}`, или `exec.LookPath("loup") != nil`.
  4. **Не ломаем отладку и машинный вывод:** исключаем команды с пайпами/цепочками/редиректами (`|`, `&&`, `||`, `;`, `>`, `<`, `$(`, `` ` ``, `\n`), watch-флагами (`--watch`, `-w`, `--ui`), машинным выводом (`-json`, `--json`, `--junitxml`, `--reporter=json`, `--format=json`, `--output-format`), и явной отладкой одиночного теста (`-v` + `-run`, `-s`, `--capture=no`, `--nocapture`).

### 1.3 Just-in-Time `additionalContext` с гонко-безопасным дедупом
- **`PreToolUse` на `Edit`/`Write`/`MultiEdit`:**
  - Впрыскивает 1–3 коротких инварианта файла из `docs/kb/` и `docs/adr/` (≤ 250 токенов).
  - **Дедуп без `os.Getppid()` и без гонок на Windows:** из stdin JSON парсим `session_id` (Claude/Codex) / `conversation_id` (Cursor); фоллбэк — хэш `(repo, branch)` + TTL 2 ч. Состояние пишется в per-session файл `<git-dir>/loup/hook-seen-<sessionHash>.json` через атомарный temp+rename с Windows-ретраем (как в `graph/cache.go`) и ленивой очисткой файлов старше 2 ч.
- **`PostToolUse` на `Edit`/`Write`:**
  - При смене экспортируемой сигнатуры выдаёт 1 строку в `additionalContext`: `loup: exported signature changed (<Sym>) — direct dependents: [...] | paired tests: [...]`.

### 1.4 Graph-Driven Affected Test Selector (`loup changed --tests`)
- `loup changed [--base <ref>] [--tests] [--format text|json|github-outputs]`: строит `g.BlastRadius(changedPaths, 2)` → `graph.FindPairedTests` → выдаёт отсортированный список затронутых тест-файлов и готовых команд (`graph.InferTestCommand`).

### 1.5 Честная авто-запись ROI-телеметрии (`runs.jsonl`)
- При `cfg.Analytics.Enabled == true` команды `check`, `wrap`, `digest` автоматически дописывают событие в `<git-dir>/loup/runs.jsonl` (флаг `--no-record` отключает; `--record` остаётся валидным для обратной совместимости).
- **Строгие правила чистоты метрик (без искажения `FirstGreenRate`!):**
  1. **НИКОГДА не пишем** прошедшие `hook pre` и `hook post` в `runs.jsonl` — `cmd_hook.go` записывает хук **только** при `dec.Blocked == true` или при `hook stop` на грязном дереве.
  2. **`AggregateRuns` строго разделяет события по `ev.Source`:**
     - `FirstGreenRate` и `AvgFailToGreenCycles` считаются **только** по `Source ∈ {"", "check", "ci"}`;
     - `Digest1ShotFixRate` и `TokensSaved` — по `Source ∈ {"digest", "wrap"}`;
     - `PreCICatches` — по `Source == "hook"` (`Blocked == true`) + локальные `check` с блокерами.
  3. `LinesChanged` в `cmdCheck` считается по реальным изменённым строкам (`git diff --numstat`), а `loup stats --record` больше не дописывает фиктивный `Passed: true`.

---

## 2. Волна 6 — Zero-Config Obsidian База Знаний & 1-Shot `loup ctx` v2

**Цель:** per-project Obsidian без обязательного YAML-налога и без чтения целых `.md`-файлов агентом.

### 2.1 Zero-Config Markdown + Опциональный YAML Frontmatter (`docs/kb/`, `docs/adr/`)
- **Ноль бюрократии:** любой обычный `.md` файл в `docs/kb/` или `docs/adr/` (конфигурируется `[docs] kb_dirs = ["docs/kb", "docs/adr"]`) работает **без единой строчки YAML**:
  - `id` = slug имени файла; `title` = первый H1; `summary` = первый абзац (≤ 160 символов); `applies_to` авто-выводится из бэктиков путей/символов и `[[wikilinks]]`; файлы в `docs/adr/` по умолчанию архивные (доступны в `loup ctx` с тегом `[ADR]`, но не ломают CI на старых символах).
- **Опциональный YAML frontmatter** (парсится pure-Go `go.yaml.in/yaml/v3`, поддерживает `#` в `internal/auth/token.go#RotateRefreshToken`):
  ```yaml
  ---
  id: auth-token-rotation
  title: Refresh Token Rotation Invariant
  summary: Refresh tokens are single-use; reuse revokes the entire token family in one TX.
  status: active # active | deprecated | superseded
  applies_to:
    paths: ["internal/auth/**"]
    symbols: ["internal/auth/token.go#RotateRefreshToken"]
    routes: ["POST /v1/auth/refresh"]
    tables: ["refresh_tokens"]
    env: ["JWT_SIGNING_KEY"]
  tags: [security, auth]
  ---
  ```
- **Чистый парсинг `[[wikilinks]]`:** извлекаются **строго вне fenced code blocks и inline-бэктиков** (чтобы TOML `[[rules]]` и `[[scopes]]` никогда не давали ложных `KB_BROKEN_WIKILINK`!), со снятием `|alias` и `#heading`. Индексируются заголовки H1–H4.
- **Разделение фильтров `docindex`:** `IsExemptFromCodeDrift(path)` ≠ `IsRetrievableDoc(path)` — `docs/adr/` и `docs/kb/` всегда ищутся в `loup ctx`!

### 2.2 Персистентный кэш (`docs.cbor.zst`) + CSR `AttachDocs` + Pure-Go BM25
- **Кэш:** в `<git-dir>/loup/docs.cbor.zst` (включает хэш `KBDirs` конфига) кэшируются `model.DocSection` + `model.KBNote` по `git blob OID` для чистых файлов и **SHA-256 содержимого** для грязных файлов (никогда `mtime/size`!).
- **Обратные ссылки (`Backlinks`):** в кэше хранятся только прямые `Links`; `Backlinks` вычисляются в памяти за $O(N)$ при загрузке (0 устаревших бэклинков при удалении ссылки!).
- **CSR-граф (`internal/graph/docs_attach.go`):** `(*Graph).AttachDocs(sections, notes)` наполняет `model.NodeDocSection` и `model.EdgeDocuments` строго через Layer-0 типы `internal/model`.
- **Pure-Go BM25 (`internal/docindex/bm25.go`, ~80 LOC):** поиск по концептам (`loup ctx "token rotation"` / `loup ctx caching`) по `title`, `summary`, `tags`, `heading` и тексту секции.

### 2.3 Хирургический 1-Shot `loup ctx` v2
- **CLI:** `loup ctx [--budget 2000] [--diff] [--no-inline-kb] [target1 target2 ...]`
- **Возможности:**
  1. **Мульти-цель и `--diff`:** при 0 грязных файлах `--diff` честно откатывается на `HEAD~1..HEAD` с 1-строчной пометкой; для удалённых файлов сидирует PPR от 1-hop `Base`-зависимых; на bulk-диффах (> 20 файлов) ранжирует через PPR и отбрасывает lockfile/generated.
  2. **Query-Personalized PageRank (`graph.PersonalizedCentrality(seeds)`):** телепортация на `seeds` (target + dirty + 1-hop соседи).
  3. **Инлайн-тела 1–2 лучших активных KB-заметок** (≤ 25% `--budget`) + бэклинки `[[...]]` + указатели на остальные секции.
  4. **Готовая команда запуска парных тестов (`[Run Tests]`)** из `graph.InferTestCommand`.

### 2.4 CI-контроль актуальности знаний (`loup kb` + расширенный `checkDocDrift`)
- `loup kb new <slug> [--for <path|symbol|route>]`, `loup kb list [--tag <t>]`, `loup kb check`.
- **Проверки:**
  - `KB_BROKEN_SYMBOL_LINK` (**Blocker** для `status: active`, матчит и `Type.Method`, и однозначный `Method` в указанном файле),
  - `KB_BROKEN_PATH_LINK` / `KB_BROKEN_WIKILINK` (**Blocker** для `status: active`),
  - `KB_SIGNATURE_CHANGED` (**строго Advisory**, не повышается в `strict` — защита от шума при добавлении полей структур),
  - **Diff-delta `ReferencedCLIs`:** проверяет только CLI-флаги, **удалённые в текущем диффе** из исходников (0 FP на внешних `git --force-with-lease` / `pytest --cov`), плюс удалённые маршруты/таблицы, упоминаемые в доках. *(Эвристический парсинг произвольных чисел в прозе вырезан как источник FP.)*

---

## 3. Волна 7 — Идеальная визуализация (`internal/layout` + `loup view` v2 + `loup map`)

### 3.1 Pure-Go движок укладки (`internal/layout`, Слой 3, 0 `internal/*` импортов, ~400 LOC)
Строгий порядок стадий (гарантирует отсутствие «разрывов» и детерминированные координаты даже на циклических монорепах):
1. **Scale Cap (для монореп > 40 доменов):** оставляет топ-N (`--max-domains 40`) по `DomainCentrality`, сворачивая хвост в поисковый узел `other (+N)`.
2. **Dual Hub Separation (СТРОГО ДО Transitive Reduction!):**
   - `Composition Roots` (`fan-in == 0`, `fan-out >= max(4, 55%)`) → верхняя полоса;
   - `Shared Foundations` (`fan-in >= max(3, 55%)`) → нижняя полоса.
   *(Выполнение до TR гарантирует, что изъятие хаба `B` из `A→B→C` не разорвёт связь `A→C`!)*
3. **Tarjan SCC + Deterministic Feedback-Arc Reversal:** находит все SCC ≥ 2, помечает внутри-SCC рёбра `IsCycle = true` и разворачивает минимально-весовые (при равенстве — лексикографически последние) обратные дуги → получаем строгий DAG, где **каждый циклический домен получает собственные уникальные `(x, y)` координаты**.
4. **Transitive Reduction:** удаляет избыточные транзитивные рёбра с основного слоя (помечая `Transitive = true` в IR для тоггла), снижая пересечения на 45–65%.
5. **Sugiyama Layered Layout:** Longest-Path ранги (≤ 5 карточек в ряду), dummy-узлы, 6 проходов barycenter sweep (tie-break по имени), компактное X-выравнивание и расчёт портов на карточках (`196×76 px`).

### 3.2 `loup view` v2 — Нативный визуал для чата и терминала
- `--format ascii`: стратифицированная **Unicode box-and-flow** схема (`≤ 80` колонок, `≤ 28` строк, `≤ 600` токенов) с реальным drill-down внутрь файлов при передаче `<scope>`.
- `--format mermaid`: очищенная (Dual Hub + TR + семантические `subgraph` + theme-safe `classDef` для GitHub Dark/Light), также питает `docs/loup/ARCHITECTURE.md`.
- `loup view --flow <route|cmd|domain>`: горизонтальная (`LR`, ≤ 10 узлов) гибридная трассировка `Route/CLI → File/Handler → Domains → SQL Tables` (работает на всех 202 языках!).
- `loup view --diff [base..head]`: карта изменений + blast radius + скрытые `HiddenCoChanges` для `$GITHUB_STEP_SUMMARY`.

### 3.3 `loup map` — Интерактивная offline-карта (`internal/mapgen`, Слой 5)
- **CLI:** `loup map [--out <path>] [--diff <base..head>] [--scope <domain>] [--max-domains 40] [--open]`
  - Пишет `<git-dir>/loup/map.html` (~45–75 КБ, 0 CDN, 0 daemon, `file://` safe; в CI — job artifact).
- **Безопасность и `file://`-экспорт:**
  - **CSP:** `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:;` (разрешает локальный SVG→PNG экспорт без единого внешнего запроса!).
  - **Zero-XSS:** JSON IR кодируется строго через `json.Marshal` (экранирует `<`/`>`/`&` в `\u003c`, тест на отсутствие сырого `</script` в HTML), в JS-рендерере **запрещён `innerHTML`** для данных репо (только `textContent` / `createElementNS`).
  - **Zero Canvas Taint:** чистый SVG (`<rect>`/`<text>`/`<path>`, **без `<foreignObject>`**). При экспорте PNG клонируем SVG, инлайним вычисленные цвета вместо `var(--*)`, кодируем в UTF-8-safe `data:image/svg+xml;base64,...` с `try/catch`-откатом на скачивание `.svg`.
- **3 чёткие линзы + Flow-селектор в топ-баре (без раздувания UI):**
  1. **`Architecture`** — слои Sugiyama, Dual Hub dock, тоггл транзитивных рёбер, красные циклы, маркеры `.loup/rules/`.
  2. **`Diff & Blast`** — изменённые домены, 1-hop/2-hop blast radius, `BEFORE → AFTER` сигнатуры в инспекторе.
  3. **`Health & Hotspots`** (для тимлида/руководителя) — тепловая карта 14d rework %, бейджи >800 LOC, фиолетовые дуги `HiddenCoChanges`, бизнес-описания и `CODEOWNERS`.
  - Плюс выпадающий **`Flow Tracer`** в верхней панели (подсвечивает сквозной путь любого роута/CLI поверх активной линзы).
- **Интерактивность (~12–15 КБ vanilla ES6):** Pan/Zoom/Fit, поиск `/`, **Click-to-Isolate** + инспектор с KB-заметками и копированием `loup ctx <domain>`, **Double-Click Level-1 Drill-Down** (аккуратная сетка карточек файлов + список внутренних зависимостей и контрактов домена), Dark/Light тема, экспорт **SVG/PNG**.

---

## 4. Волна 8 — Алгоритмическое ревью v2 + ROI-аналитика + Безопасный `loup tune` v2

### 4.1 Symbol-Level Call-Graph (бамп `CacheSchemaVersion` → `3`, строгое разделение уверенности)
- В `astcore.SymbolDecl`: `MinArgs`, `MaxArgs` (со снятием `self`/`cls` для не-`@staticmethod` Python, `this` для TS, `self`/`&self` для Rust), `CallSites`, `CognitiveComplexity`, `MaxNesting`.
- **Жёсткие анти-FP правила для `PARTIAL_REFACTOR_BROKEN_CALLER`:**
  - **Blocker (`ConfExact`)** — **ТОЛЬКО** на **удалённую**, однозначную, неперегруженную, пакетно/модульно квалифицированную функцию верхнего уровня (после проверки, что символ не перенесён в другой файл того же пакета!). Произвольные вызовы методов на переменных (`x.Method()`) никогда не блокируются на `ConfExact`.
  - **Несоответствие арности** — **строго Advisory** (пропускает spread/unpack `...`/`*`/`**`, Go multi-return forwarding `f(g())`, декорированные Python-функции и перегруженные методы).
- **`ORPHANED_NEW_SYMBOL` (строго Advisory):** **только** для вновь добавленных **неэкспортируемых (приватных)** функций с 0 ссылок в том же файле/пакете (~0% FP; ловит брошенные ИИ-хелперы, не шумит на библиотечных экспортах, интерфейсах, `String()`/`MarshalJSON()`).
- **`EXECUTION_FLOW_TRACE` (гибридный File+Symbol):** использует `EdgeCalls`, а при отсутствии `Handler` (Python/Rust/202 языка) бесшовно откатывается на `Route → File --EdgeImports→ File --EdgeQueries→ Table`.

### 4.2 Алгоритмические гейты контрактов и распада (строго Diff-Delta!)
| RuleID | Уровень | Точная анти-FP защита |
| :--- | :--- | :--- |
| **`CIRCULAR_DEP_INTRODUCED`** | **Blocker** (`HardBlocker: true`) | Tarjan SCC `Base` vs `Head`; только **новые** циклы (размер ≥ 2). |
| **`RAW_SECRET_IN_CODE`** | **Blocker** (`HardBlocker: true`) | Требует энтропию Шеннона ≥ 3.8 + смешанные классы символов + строгие префиксы (`sk-proj-`, `sk-ant-`, `sk_live_`, `sk-[A-Za-z0-9]{32,}`, `gh[pousr]_[A-Za-z0-9]{36}`, `github_pat_[A-Za-z0-9_]{59,}`, `\bAKIA[0-9A-Z]{16}\b`, приватный ключ с ≥1 строкой base64 тела). Исключает `testdata/`, `fixtures/`, `eval/`, `*.md`, тесты, хелперы и плейсхолдеры. |
| **`SUPPRESSION_SPIKE`** | **Advisory** (`Blocker` в `strict`) | Отдельный regex (исключая `loup:allow` и `@ts-expect-error`); игнорирует тесты; засчитывает комментарий-обоснование как в той же, так и в предыдущей строке. |
| **`ENV_VAR_UNDOCUMENTED`** / **`ENV_VAR_ORPHANED_REMOVAL`** | **Advisory** | Авто-активация **только** при наличии `.env.example`/`.env.template`/`.env.sample` (не на одном `docker-compose.yml`); расширенный список системных/CI-переменных (`GITHUB_*`, `CI_*`, `XDG_*`, `KUBERNETES_*`, `AWS_REGION`, `GOOS`, `GOARCH`, `RUST_LOG`, `NO_COLOR`, `DEBUG`, `LOG_LEVEL` и др.). |
| **`SQL_DESTRUCTIVE_DROP`** / **`SQL_UNSAFE_NOT_NULL`** / **`SQL_LOCKING_INDEX`** | **Blocker** (`HardBlocker: false`) / **Advisory** | Остановка парсинга на `-- +goose Down` / `-- migrate:down`; пропуск `*.down.sql`, `/revert/`, `/rollback/`, `U\d+__*.sql`; пропуск таблиц, созданных в той же миграции; `SQL_LOCKING_INDEX` (`CONCURRENTLY`) включается **только при подтверждённом Postgres-диалекте** (`[verify] sql_dialect = "postgres"` или явные маркеры `TIMESTAMPTZ`/`JSONB`/`SERIAL`/`pgx`/`psycopg`) с предупреждением о транзакции в `FixHint`. |
| **`OPENAPI_ROUTE_DRIFT`** / **`ROUTE_HANDLER_MISSING`** | **Advisory** | Строго diff-delta + нормализация суффиксов; для breaking-контрактов делегируем `loup digest --oasdiff`. |
| **`COGNITIVE_COMPLEXITY_SPIKE`** / **`DEEP_NESTING_ADDED`** / **`GOD_FUNCTION_GROWTH`** | **строго Advisory** | `switch`/`match` = `+1` суммарно (стандарт Sonar); пропуск тестов; никогда не повышается до Blocker в `strict`. |

### 4.3 Полиглот `loup check --mutate` в изолированном `git worktree`
- В `RunDiffMutations` пробрасываем зависимости рабочего репо без записи в него:
  - Go: поиск ближайшего `go.mod` вверх по дереву (поддержка вложенных Go-модулей с установкой `cmd.Dir`);
  - TS/JS: `NODE_PATH=<repoRoot>/node_modules` (или read-only symlink/junction на `node_modules`) + `vitest run` / `jest`;
  - Python: обнаружение `<repoRoot>/.venv/{bin,Scripts}/pytest`;
  - Rust: `CARGO_TARGET_DIR=<repoRoot>/target` в `cmd.Env` (нулевая холодная перекомпиляция зависимостей!);
  - Плюс `--mutate-cmd` / `[verify] mutate_cmd`; ошибки мутатора выводятся явно.

### 4.4 Доказательство ROI и безопасный `loup tune` v2
- **ROI-метрики (`internal/analytics`):** агрегация `TotalTokensSaved`, `PreCICatches`, настоящие **8-недельные временные ряды (`WeeklyBuckets`)** в `loup stats`, `METRICS.md` и HTML-дашборде, плюс `loup stats merge <runs.jsonl...>` для склейки CI-артефактов.
- **Безопасный `loup tune --apply`:**
  1. `add_co_change` → пишет в `.loup/rules/tuned.toml` с авто-бэктестом.
  2. `add_boundary` → выводит **только** защиту `Shared Foundations` (`fan-in >= 3`, 0 исходящих наверх), макс. 2 `advisory`-предложения.
  3. `prune_dead_rule` → **только** для авто-правил `origin = "analytics:*"` или правил с `scope`, матчущим 0 файлов (никогда не трогает здоровые `boundary_deny` инварианты!).
  4. `downgrade_noisy_rule` → никогда не понижает `HardBlocker` и не перезаписывает ручные `.toml` с комментариями (авто-мутирует только `tuned.toml`, для ручных печатает точный diff-патч).
  5. `prune_redundant_prose` → матчит только однозначные tool-qualified rule IDs (никаких общих слов `unused`/`UP`/`SIM`), по умолчанию выдаёт **unified diff patch** и никогда молча не удаляет человеческий текст из `AGENTS.md`.
  - В HTML-дашборде кнопка `Copy: loup tune --apply <id>` рендерится **только** для реально применяемых предложений.
