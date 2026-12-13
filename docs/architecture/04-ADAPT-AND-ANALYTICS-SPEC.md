# `Loup` — Zero-Rule Self-Tuning и Суровая Аналитика (04-ADAPT-AND-ANALYTICS-SPEC, v7)

> Покрывает `internal/rules` (Слой 4), `internal/analytics` (Слой 6) и `internal/tune` (Слой 7).
> Главный принцип v7: **никакой подгонки красивых чисел, никаких vanity-метрик и ноль новых текстовых правил на нейросеть.** Считаем только то, что невозможно сфальсифицировать, и улучшаем детерминированный контур **снаружи** от ИИ.

---

## 1. Пять суровых, неподделываемых метрик (`internal/analytics`)

Все метрики считаются напрямую из **Git-истории коммитов** + **событий CI/локальных прогонов** (`CommitRunEvent` в `<git-dir>/loup/runs.jsonl` или CI-артефактах). Не требуют PR, не требуют `Co-Authored-By`, не требуют Conventional Commits (`fix:`), не зависят от ветки `main` и не ломаются при squash-merge или `git push --force`.

| # | Метрика | Честный детерминированный алгоритм | Что реально показывает |
| :-: | :--- | :--- | :--- |
| **1** | **14-Day Code Survival (Rework Rate по модулям)** | **1 проход** `git log --since=104.days --first-parent -p -U0 -w --ignore-all-space -M40%` (0 вызовов `git blame`!): отслеживаем интервалы добавленных строк в памяти, исключая bulk-коммиты форматтеров (>30 файлов), ботов и pure-move строк. | Какой % нового кода в каждом модуле выжил 14 дней, а какой пришлось переписать/откатить. Нельзя подделать. Выявляет **хрупкие Rework-модули**, где ИИ и люди буксуют. |
| **2** | **CI Failure-to-Green Cycles & Failure Taxonomy** | По цепочке последовательных коммитов на ветке до зелёного CI (`CommitRunEvent` + CI run history): число красных прогонов до зелёного коммита, с разбивкой по `model.FailureClass` (`infra_flaky` \| `compile_type` \| `test_assertion` \| `lint_style` \| `integrity_block` \| `contract_break`). | Реальная цена итераций ИИ: где сжигаются токены и время — на флакающем CI (`infra_flaky`), типах, тестах или контрактах. |
| **3** | **AST Slop & Structural Entropy** | На каждый коммит из `astcore` + `graph`: **(а)** Type-2/3 MinHash **AST Clone Ratio** (≥10 строк, сходство ≥ 0.80), **(б)** **Hidden Co-Change Coupling** (CodeScene: окно `max(300 commits, 90d)`, `max_changeset_files=30`, `min_shared>=6`, `min_revisions>=8`, $P(B \mid A) \ge 0.75$, `Lift > 2.0`, исключая прямые `EdgeImports` и `src↔test`), **(в)** рост **Context-Toxic файлов** (>800 LOC с высоким fan-in). | Ловит тихую деградацию кодовой базы от ИИ (рост копипаста, скрытой связности и монстр-файлов) ещё до обвала скорости разработки. |
| **4** | **Integrity Catches & Suppression Pressure** | Число остановленных `Blocker`-ов (Test Anti-Cheat, Prod Reward-Hacking, Doc Drift, Backdoor) **+** тренд **всех** inline-подавлений в диффах (`@ts-ignore`, `# noqa`, `// nolint`, `# type: ignore`, `eslint-disable`, `// loup:allow`). | Анти-читерский термометр: если ИИ начинает заметать ошибки под ковёр стандартными подавлениями — это видно сразу. |
| **5** | **Суровый самоаудит самого `Loup`** | **(а) Digest 1-Shot Fix Rate:** исправил ли коммит `C+1` ту ошибку, которую `loup digest` выделил на коммите `C`? **(б) Rule Health:** по каждому правилу `fired` → `fixed_in_next_commit` vs `overridden` vs `dead (0 hits / 90d)`. **(в) Auto-Doc ↔ Rework Correlation:** реально ли падает 14-day Rework в модулях, покрытых авто-доками и контрактами? | Беспощадная проверка самого инструмента: если `Digest 1-Shot` низкий — чиним парсер; если правило мёртвое — удаляем; если Rework не падает — видим правду без приукрашивания. |

*(При истории < 50 коммитов статистика честно возвращает `insufficient_history`, 0 выдуманных трендов. PII/Secret Scrubbing гарантирует, что в `runs.jsonl` никогда не попадает исходный код, значения секретов или пути вида `/Users/<name>`.)*

---

## 2. Хранение и Визуализация (`loup stats`)

1. **Хранение без конфликтов и без падений на чужих Rulesets:**
   - Git-метрики (#1, #3, часть #4) вычисляются напрямую из Git-истории и кэшируются в `<git-dir>/loup/`.
   - События прогонов (#2, #4, #5) по умолчанию пишутся в `<git-dir>/loup/runs.jsonl` (локально) и в ~2 КБ CI-артефакт (`commit-run.json`).
   - Опциональный `storage = "orphan-branch"` (`loup-data`) — **выключен по умолчанию**; при включении на GitHub пишет через **GitHub Git Data API** (автоподпись коммита для Rulesets) с graceful fallback на артефакт при `403`, на GitLab — через явный `LOUP_PUSH_TOKEN`. Никакого `summary.json` в Git!
2. **Красивая локальная визуализация:**
   - **CLI (`loup stats [--days 30|90]`):** KPI-карточки, Unicode sparklines (`▁▂▃▅▆█`) по 5 метрикам и таблица здоровья правил.
   - **Автономный HTML Dashboard (`loup stats --open`):** `<git-dir>/loup/dashboard.html` (~40 КБ, чистый SVG + CSS/JS, светлая/тёмная тема, **0 CDN, 0 серверов, `file://` + `<textarea>` copy fallback**). Графики динамики Rework, Failure-to-Green, AST Clones, Suppression Pressure, самоаудита `Loup` и карта Rework-модулей.
   - **`docs/loup/METRICS.md`:** Markdown-таблица + sparklines (`xychart-beta` только при `N ≥ 5`).

---

## 3. Проектные правила (`internal/rules`) и Zero-Rule Self-Tuning (`internal/tune`)

### 3.1. Три уникальных примитива `.loup/rules/*.toml` + `ast-grep`
- **`boundary_deny`:** запрет прямых и транзитивных (`max_hops`) импортов между доменами/слоями поверх `internal/graph` (единообразно для Go/TS/Py/Rust).
- **`co_change_guard`:** contract-aware сопряжённые изменения (`trigger = "exported_signature" | "schema" | "any"`, где `"schema"` = SQL/Prisma DDL, OpenAPI, `.proto`, GraphQL).
- **`path_guard`:** защита иммутабельных путей (старые миграции, generated-артефакты, политика `.loup/`).
- **`ast-grep` delegation:** для сложных AST-паттернов — стандартный YAML `.loup/sg-rules/*.yml`, вызов строго бинарника **`ast-grep scan --json=compact`** (никогда `sg` из-за `/usr/bin/sg` на Linux!) и `ast-grep test`. В `--ci` при непустой `.loup/sg-rules/` и отсутствии `ast-grep` — **fail-closed (Exit `1`)**.

### 3.2. Верификация правил (`rule test` + `rule backtest`)
- **`loup tune rule test` (< 50 мс):** полиморфные unit-фикстуры (`changed_files`/`changed_exports`, `from_file`/`imports`, `ast-grep test`). Новое `blocker`-правило обязано иметь ≥ 1 позитивный и ≥ 1 негативный кейс.
- **`loup tune rule backtest --last 50` (1–2 с):** diff-scoped прогон нового правила по последним 50 коммитам (`--first-parent`) — проверяет реальный шум без конфликта с легаси-долгом в `HEAD`.

### 3.3. Четыре действия `loup tune` (строго СНАРУЖИ от промпта нейронки!)

Никаких баннеров в `loup ctx` / `loup check` и никакой генерации новых текстовых правил в `AGENTS.md`:

1. **`prune_redundant_prose` (меньше правил для ИИ!):** детерминированно находит в `AGENTS.md`/`CLAUDE.md` инструкции, которые уже дублируются активными правилами `.loup/rules/` или конфигами линтеров (`ruff`/`biome`/`golangci-lint`) → предлагает **удалить лишнюю прозу**. (Фразы `NEVER/DO NOT` с путями модулей показываются только как read-only подсказка человеку — без NLP-магии!)
2. **Авто-факты риска в `.loup/context/` ($0 токенов ИИ):** автоматически включает 1 сухую строку-факт для модулей из топа *14-Day Rework* и пар *Hidden Co-Change* и автоматически убирает её, когда модуль стабилизируется.
3. **Точечный Backpressure (с фильтрацией `infra_flaky`):** предлагает `boundary_deny` / `co_change_guard` только при статистически доказанной истории (`model.Evidence { SampleSize, RecurrenceCount, WindowDays }`, без магического `Confidence: 0.85`). Отклонённые предложения запоминаются в `.loup/tuning-state.toml` с TTL.
4. **`prune_dead_rule` & `fix_flaky_harness`:** предлагает удалить правила с `0 hits / 90d` и отдельно подсвечивает `infra_flaky > 15%` или низкий `Digest 1-Shot Fix Rate` (чиним CI/парсер, а не плодим правила).
