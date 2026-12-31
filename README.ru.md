<div align="center">

# Loup

**Детерминированный контроль целостности кода и графовый контекст по требованию ($0 LLM)**

[![CI](https://github.com/seaG7/Loup/actions/workflows/ci.yml/badge.svg)](https://github.com/seaG7/Loup/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Core-3 + SCIP](https://img.shields.io/badge/Core--3%20Native-Go%20%7C%20TS%2FJS%20%7C%20Python%20%2B%20SCIP-6366f1)](#уровни-поддержки-языков)
[![Zero LLM](https://img.shields.io/badge/LLM%20Cost-%240%20Deterministic-10b981)](#почему-loup-устроен-иначе)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Один статический бинарный файл на чистом Go (`CGO_ENABLED=0`). **0 МБ RAM в простое. 0 фоновых демонов. $0 на вызовы LLM. 100% офлайн CI.**  
Работает с **любым ИИ-агентом** (4 нативных Tier-1 харнеса: Claude Code, Codex CLI, Cursor, Google Antigravity + открытый стандарт `.agents/skills/loup/SKILL.md` для OpenCode, Gemini CLI, Windsurf, Grok, Cline, Aider и др.) или просто с `git`.

<p align="center">
  <a href="README.md">English</a> · <strong>Русский</strong>
</p>

</div>

---

## Почему Loup устроен иначе

Большинство ИИ-инструментов для разработки ломаются на практике по понятным причинам: автогенерируемая документация раздувает контекст и снижает качество решений, шумных ревью-ботов отключают после пары ложных тревог, хуки на каждое чтение файла тормозят сессию, а обычные линтеры не видят межмодульных поломок и тихого обхода тестов.

Loup спроектирован вокруг того, что измеримо помогает разработке, и намеренно отказывается от практик, которые мешают:

| Частая проблема | Как это решено в Loup |
| :--- | :--- |
| **Раздутый `AGENTS.md` и автогенерируемая документация** перегружают контекст и сжигают стартовые токены. | **Никакой автогенерируемой прозы для ИИ.** По умолчанию `loup init` создает `0` производных документов и `0` стартовых промпт-файлов (`startup_token_budget = 150`, компактный скилл `<= 120 tok`). Карты архитектуры открываются по запросу, а знания проекта подгружаются точечно (JIT) только для изменяемых файлов. |
| **Инструменты конкурируют с нативными `Read`/`grep`**, вынуждая агента делать лишние вызовы. | **Компактный триггер-скилл (`<= 120 tok`).** Агент продолжает использовать нативное чтение и поиск для рутинных задач, а к Loup обращается за детерминированными фактами графа: зона влияния правок (`--impact`), дифф ветки (`--diff`), сжатие шумных логов и проектная память. |
| **Хуки на каждое чтение файла** дают 20–50 лишних запусков процессов за сессию. | **Нулевой оверхед на чтение.** Профиль `minimal` срабатывает только на мутирующие команды/правки и diff-only `Stop` (`0 мс` на `Read`/`read_file`, in-process `PreToolUse p95 <= 25 мс`, diff-only `Stop p95 <= 150 мс` на `< 10k` файлах, `< 2 мс` на повторном чистом `Stop`, fail-open таймаут). |
| **Универсальные настройки «для всех»** ломают Unity/Unreal-проекты и монорепозитории нерелевантными проверками. | **Тихая автоадаптация под архетип проекта.** Loup распознает монорепозитории, веб-фронтенды, бэкенд-сервисы, CLI/ботов и игровые движки (Unity, Godot, Unreal), исключая кеши/ассеты (`Library/`, `Temp/`, `.meta`, `.prefab`) и подстраивая запуск тестов без ручной настройки и фреймворковых костылей. |
| **Мягкие проверки легко обойти, а шумные боты вызывают усталость.** | **Необходные `BaseRef`-гейты и чистый PR UX.** Политики загружаются строго из `BaseRef`/`HEAD`, правила `HardBlocker` нельзя заглушить комментарием, inline-комментарии PR содержат **строго `SevBlocker`** (`<= 10`, `0` advisory-спама), а `loup review` выставляет строго информационный `Triage` (`routine`, `quick-scan`, `recommended`), который никогда не стопит CI. |
| **Неизмеряемый инструмент может незаметно замедлять работу.** | **Честный 3-столповый локальный баланс.** `loup stats --gain` раздельно считает экономию сжатия (за вычетом `wrap recall`), цену JIT-контекста, реальные перехваты барьеров, задержки/таймауты хуков, авто-демоцию шумных advisory (`AUTO_DEMOTE`) и выдает прямой `ROI Verdict`. |

---

## Попробуйте за 30 секунд (без установки в проект и записи на диск)

```bash
# Проверить среду, вес бинарника, Windows OS spawn и бюджет AGENTS.md/SKILL.md (0 байт записи)
loup doctor
loup doctor --context

# Прогнать детерминированную проверку целостности на текущем диффе
loup check --explain

# Сжать шумный вывод тестов или сборки в 1 строку PASS или сгруппированную сводку ошибок (без раздувания коротких логов)
loup wrap -- go test ./...

# Посмотреть честный 3-столповый баланс токенов, время хуков и ROI Verdict
loup stats --gain
```

---

## Быстрый старт

### 1. Установка (готовый статический бинарник, Go не требуется)

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.sh | sh

# Windows (PowerShell)
irm https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.ps1 | iex
```

Или сборка slim-бинарника Core-3 (`<= 25 MB`) из исходников (Go 1.26+):

```bash
# macOS / Linux
bash scripts/build-local.sh

# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -File scripts/install-local.ps1
```

### 2. Единоразовая инициализация в любом репозитории (< 5 с, 0 tracked-файлов по умолчанию)

```bash
# Локальный режим без следа в git (по умолчанию: 0 tracked-файлов через .git/info/exclude, минимальные хуки, скилл <= 120 tok)
loup init

# Опциональный локальный git pre-commit гейт (`loup check --mode fast --staged`)
loup hook git-install

# Либо командная настройка в репозитории (loup.toml + CI workflow + условный скилл)
loup init --team --skill

# Обновить Loup в уже подключенном репозитории после обновления бинарника (удаляет устаревшие хуки/MCP/ключи конфигов/кеши, обновляет хуки/скиллы/CI)
loup init --upgrade --dry-run
loup init --upgrade

# Стерильное удаление (сохраняет чужие хуки, чужие MCP-серверы и локальную телеметрию без --purge)
loup init --uninstall
```

### 3. Ежедневный цикл (12 канонических команд)

```bash
# 1. Проверить зону влияния перед изменением публичного API, войти в контекст ветки или выполнить структурный AST-поиск
loup ctx --impact internal/auth/token.go#VerifyToken
loup ctx --diff
loup ctx search --ast "VerifyToken(\$TOK)"

# 2. Запустить только тесты, затронутые текущим диффом (1 строка PASS или краткая сводка падений)
loup test

# 3. Обернуть любой шумный тест или билд (0 раздуваний на коротких логах)
loup wrap -- go test ./...

# 4. Выполнить детерминированную проверку локально или за один проход в CI
loup check --explain
loup check --fix
loup ci --sarif-out loup.sarif --fix-packet-out fix-packet.json --receipt-out receipt.json

# 5. Открыть автономную интерактивную карту архитектуры и метрик (HTML/SVG, без git log по умолчанию)
loup map --open
loup map --refresh-metrics --open

# 6. Просмотреть 30-секундную сводку ревью или проверить честный локальный ROI
loup review
loup stats --gain
```

---

## Ключевые возможности

| Модуль | Зачем нужен | Команды и гарантии |
| :--- | :--- | :--- |
| **Детерминированный контроль коммитов и CI** | Ловит дефекты, которые пропускают обычные линтеры: удаление и ослабление тестов (`TEST_DELETED`, `ASSERTION_WEAKENED`, `SUT_MOCKED`), подмену правил/конфигов и локфайлов, поломку вызывающих модулей, опасный SQL, утечки секретов и правки сгенерированных файлов. | `loup check` (`--fix`, `--worktrees`, `--ingest`, `--adapters`, `baseline`, `rule`), `loup ci`. Политики берутся строго из `BaseRef`; `HardBlocker` не обходятся; 1-шаговые рецепты и стоп-кран на 3-м повторе (`[ESCALATE TO USER]`); за один проход формируются SARIF, `AgentFixPacket` v2 и квитанция; импорт SARIF, Gitleaks, TruffleHog, Trivy, Biome, Squawk, OASDiff, ast-grep. |
| **Графовый контекст по требованию и структурный поиск** | Заменяет слепой обход файлов точечной выдачей из графа: точный список вызывающих модулей (с последними коммитами и командой тестов), обрамляющий символ (`file:line`), пакетное чтение тел AST-символов (`file#Symbol`), многошаговый поиск вызывающих (`--refs --depth N`), реализации интерфейсов (`--impls`), контекст по стектрейсу (`--from-error`) и структурный `--ast` + BM25 по KB/памяти. | `loup ctx` (`--impact`, `--diff`, `--refs`, `--trace`, `--impls`, `--from-error`, `search --ast`). **$0 LLM**, строго CLI-first с `0` налогом на MCP-схемы. |
| **Единая база проектных знаний** | Держит архитектурные правила, инварианты, рабочие handoff-заметки и доменные термины синхронизированными с живыми AST-символами вместо устаревающих вики и раздутых промпт-файлов. | `.loup/rules/*.toml`, `// loup:invariant:`, `loup kb` (`add`, `new`, `list`, `check`, `handoff`, `prune`, `forget`, `reverify`), `loup doctor --context`. Автоматическая проверка AST-якорей в `docs/kb/*.md` и `.loup/memory.jsonl`. |
| **Выборочный запуск тестов и сжатие логов без раздувания** | Избавляет от прогона всей тестовой базы на мелких правках и не дает тысячам строк логов забивать контекст, никогда не раздувая короткий вывод (`<= 30` строк). | `loup test` (`changed`, `--keep-going`, `verify.test_cmd`, скоупинг по пакетам монорепозитория с проверкой врапперов по `BaseRef`), `loup wrap` (`recall`, `discover`, `--sarif`, `--junit`, `--stdin`, `--from-gh`). 1 строка `PASS`, кластеризованная сводка ошибок + Strike-3 Pivot Brief, точный код возврата. |
| **Минимальные хуки для Tier-1 агентов** | Применяет защитные ограничения и доставляет инварианты в момент правки в **4 нативных Tier-1 харнесах** (Claude Code, Codex CLI, Cursor, Google Antigravity) плюс открытый `.agents/skills/loup/SKILL.md` для остальных агентов и `git pre-commit`. | `loup hook` (`install`, `uninstall`, `git-install`, `pre`, `post`, `stop`, `subagent-stop`). `0 мс` на `Read`/`read_file`, in-process `PreToolUse p95 <= 25 мс`, diff-only `Stop p95 <= 150 мс`, opt-in `PostToolUse` O(1) подсказка (`>= 3` зависимых). |
| **Визуальная карта и 30-секундное ревью PR** | Дает разработчикам автономную интерактивную карту архитектуры (с фильтрами шума и 4 объективными осями `Hotspots & Debt`) и 30-секундную сводку ревью (`<= 2500 tok`) с сигнатурами `BEFORE -> AFTER`, поведенческими дельтами и `0` advisory-комментариев в PR. | `loup map` (`--open`, `--refresh-metrics`, `--format mermaid\|ascii`, `--diff`, `--scope`, `--reaches`, `--deps-of`, `--path`, `--flow`), `loup review` (полный паритет `HumanReviewTier` с `loup ci`). |
| **Честная 3-столповая аналитика и авто-демоция** | Подсвечивает реальные хотспоты (`Churn90d x CC`), 14-дневные переделки, скрытые со-изменения файлов, RLE-нормализованные AST-клоны, медленные фазы хуков и автоматически демотирует шумные advisory. | `loup stats --gain` (3-столповый баланс, `hook-trace.tsv`, `AUTO_DEMOTE`, очищенный `--export` и `merge`). 100% локально в `<git-common-dir>/loup/`. |

---

## Уровни поддержки языков

Loup поставляется в виде единого slim-бинарника на чистом Go (`CGO_ENABLED=0`, `<= 25 MB`, 5 грамматик Core-3 в [`scripts/build-tags.txt`](scripts/build-tags.txt)) и построен вокруг честной **2-слойной модели**:

1. **Универсальный слой управления (для любого Git-репозитория, без фреймворковых костылей):**
   - `loup wrap` (сжатие логов без раздувания), `loup hook` (минимальные Tier-1 хуки), `loup kb` (проектная память и база знаний), `loup doctor --context`, `loup stats --gain`, `loup review`, `loup check --worktrees`, поиск секретов, защита политик/конфигов/локфайлов от подмены, защита `@generated`, проверка SQL-миграций на чистом Go, оркестрация внешних линтеров и SAST (`[[adapters]]` / `--ingest`) и тихие исключения кешей/ассетов движков (`WorkspaceTopology` для Unity/Godot/Unreal и монореп).
   - **Компиляторно-точный граф для любого другого языка (`C#`, `Rust`, `Java`, `Kotlin`, `C++` и др.):** подключите `index.scip` / `.loup/scip/*.scip` (от `scip-dotnet`, `rust-analyzer`, `scip-java`, `scip-clang` и др.) либо декларативный оверлей `.loup/languages/<lang>.toml` (загружается из `BaseRef`, без перекомпиляции).
2. **Core-3 (встроенный глубокий AST, граф вызовов и анти-чит тестов без внешних индексеров):**
   - **Go**, **TypeScript / TSX / JavaScript** (включая монорепозитории, `tsconfig` references, barrels, CJS, NestJS DI и zero-grammar `.vue`/`.svelte` `<script>` extraction) и **Python** (включая `pyproject.toml`/`uv`/`poetry`, `self.<attr>`, `__all__`, PEP 420, `TYPE_CHECKING` и FastAPI `Depends`), плюс чистый Go-разбор `CREATE/ALTER TABLE` для `.sql`-миграций.
   - Языковой линтинг стиля и багов намеренно делегируется нативным инструментам (`golangci-lint`, `ruff`, `mypy`, `eslint`, `biome`) через `[[adapters]]` / `--ingest`.

---

## Архитектура

Loup сам проверяет собственный строгий **8-уровневый ациклический DAG пакетов** через [`.loup/rules/loup-dag.toml`](.loup/rules/loup-dag.toml) по всем пакетам репозитория.

```mermaid
flowchart TD
    L7["cmd/loup (CLI и раннер хуков)"]
    L6A["internal/hooks (мост Tier-1 агентных хуков)"]
    L6B["internal/setup (Init / Doctor / Skill)"]
    L6C["internal/analytics (выживаемость / энтропия / прогоны / хотспоты)"]

    L5A["internal/verify (гейт целостности и автофиксы)"]
    L5B["internal/docs (аудит контекста и loup ctx)"]
    L5C["internal/digest (сжатие логов и адаптеры)"]
    L5D["internal/review (30s ревью коммита и SARIF/GitHub)"]
    L5E["internal/view (ASCII / Mermaid / Diff / запросы)"]
    L5F["internal/mapgen (офлайн-студия карты архитектуры)"]
    L5G["internal/worktree (read-only поиск конфликтов)"]
    L5H["internal/index (инкрементальная индексация и кеширование)"]

    L4["internal/rules (TOML и ast-grep) + internal/docindex (KB, память и BM25)"]
    L3A["internal/graph (CSR-граф, PageRank, потоки, SCIP, кеш CBOR+Zstd)"]
    L3B["internal/layout (чистый Go Sugiyama Layout — 0 внутренних зависимостей)"]
    L2["internal/astcore (Core-3 чистый Go AST + .loup/languages)"]
    L1["internal/gitrepo + internal/config"]
    L0["internal/model (общие типы и коды возврата)"]

    L7 --> L6A & L6B & L6C & L5A & L5B & L5C & L5D & L5E & L5F & L5G & L5H
    L6A --> L5A
    L5A & L5B & L5D & L5E & L5F & L5G & L5H --> L3A
    L5E & L5F --> L3B
    L5A & L5B & L5F & L5G --> L4
    L4 --> L3A --> L2 --> L1 --> L0
```

---

## Справочник CLI (12 канонических команд)

| Команда | Назначение |
| :--- | :--- |
| `loup init [--local\|--team] [--upgrade [--global] [--reset-stats]] [--auto-wrap] [--full-hooks] [--write-agents] [--skill] [--hooks auto\|all\|none] [--ci github\|gitlab\|none] [--dry-run] [--uninstall [--team\|--purge]]` | Локальная настройка без следа в git (по умолчанию `< 5 с`, `0` tracked-файлов) или `--team`, автоопределение архетипа; `--upgrade` удаляет устаревшие хуки/MCP/ключи конфигов/кеши и обновляет хуки/скиллы/CI; базовый `--uninstall` удаляет только локальные кеши/хуки и не трогает отслеживаемые командные файлы. |
| `loup doctor [--context [--strict] [--migrate [--apply]]] [--format text\|json]` | Строго read-only (`0` байт записи) аудит среды, веса бинарника, задержек `hook-trace.tsv`, `index.scip`, Windows OS spawn/Defender и бюджета `AGENTS.md`/`SKILL.md`. |
| `loup check [range \| baseline <capture\|tighten> \| rule <test\|backtest\|pack>] [--staged\|--uncommitted] [--fix] [--fix-tests] [--worktrees] [--ingest <fmt>:<path>] [--adapters] [--review] [--explain] [--format text\|agent\|json\|sarif\|github-review]` | Детерминированная верификация, защита политик из `BaseRef`, встроенные безопасные автофиксы `--fix`, baseline и проверка/бэктест правил. |
| `loup ci [range] [--base ref] [--stage ...] [--mode ...] [--ingest <fmt>:<path>] [--adapters] [--annotations] [--summary-out path] [--sarif-out path] [--review-out path] [--fix-packet-out path] [--receipt-out path]` | Однопроходный CI-гейт: `::error::` аннотации, 30-секундный Step Summary (`2500 tok`), SARIF, `AgentFixPacket` v2 и криптографическая квитанция верификации. |
| `loup ctx [search [--ast "<pat>"] "<query>" \| --diff \| --skeleton <dir\|files> \| --impact\|--refs\|--trace\|--impls\|--from-error [last\|<id>]] [--prompt] [--depth N] [--budget N] [target \| file#Symbol \| file#L10-L40 \| file:line ...]` | Графовый контекст в пределах бюджета, мгновенные AST-скелеты (`--skeleton`), обертка `<loup_context>` для промптов (`--prompt`), 1-shot зона влияния (`--impact`), пакетное чтение символов и диапазонов (`file#Symbol` / `file#L10-L40`), трассировка вызовов (`--trace`), реализации интерфейсов (`--impls`), контекст по последней ошибке (`--from-error last`) и структурный `--ast` + BM25 по KB/памяти. |
| `loup test [changed [--tests] [--format github-outputs\|github-matrix] \| --failed \| --fail-fast \| --base <ref>] [--dry-run] [--allow-wrappers] [--budget N]` | Запуск затронутых диффом тестов по монорепозиторию (0-index fast path на test-only диффах, `--failed` для перезапуска только упавших тестов, проверка врапперов по `BaseRef`, 1 строка `PASS` или сводка падений) и генерация CI-матрицы тестов. |
| `loup wrap [discover \| recall [<id>\|--last] [-C N] \| --sarif\|--junit\|--go-test-json\|--from-gh\|--stdin\|-] [--budget N] -- <cmd> [args...]` | Сжатие логов тестов/сборок/Docker без раздувания коротких выводов, парсинг отчетов сканеров (вкл. Trivy/Pyright/Biome/Ruff/Jest/Vitest), локальный zstd `recall` и Strike-3 Pivot Brief. |
| `loup map [--format mermaid\|ascii] [--diff <working\|range>] [--scope <domain>] [--reaches <t>] [--deps-of <s>] [--path <from> <to>] [--flow <q>] [--refresh-metrics] [--open]` | Офлайн-студия архитектуры и метрик (полнографовый `TarjanSCC` для циклов, `file://`-совместимая, без `git log` по умолчанию, фильтры шума, 4-осевой `Hotspots & Debt`) плюс CLI-диаграммы Mermaid/ASCII и графовые запросы. |
| `loup review [commit\|range] [--base ref] [--ci] [--budget N] [--format text\|agent\|json\|markdown]` | 30-секундная сводка ревью (`2500 tok` по умолчанию + компактный `--format agent`) с диффами сигнатур `BEFORE -> AFTER`, поведенческими дельтами, Diff Mermaid и полным паритетом `HumanReviewTier` с `loup ci`. |
| `loup stats [--gain \| --health \| --adapt [--apply] \| --reset-window \| --all-time] [--days N] [--format text\|json\|markdown] [--open] [--export <path>] \| merge <files...>` | Честный 3-столповый баланс токенов, операционное здоровье (`PhaseMs`, `AgentCounts`, бюджеты хуков), `ROI Verdict`, авто-демоция advisory (`AUTO_DEMOTE`), 14-дневная выживаемость и скрытые со-изменения. |
| `loup kb <add \| new \| list \| check \| handoff \| prune \| forget \| reverify [--stale [--rebind]]>` | Единая база проектных знаний: merge-safe `.loup/memory.jsonl`, `docs/kb/*.md` и inline-комментарии `// loup:invariant:` с проверкой дрейфа AST-якорей и `--rebind` для перенесенных символов. |
| `loup hook <install\|uninstall\|git-install\|pre\|post\|stop\|subagent-stop> [--agent claude\|codex\|cursor\|antigravity\|all] [--profile minimal\|standard\|full]` | Установка и запуск нативных хуков Tier-1 агентов и локального git `pre-commit`. |

### Стабильные коды возврата

| Код | Значение |
| :---: | :--- |
| `0` | Успешно / чисто |
| `1` | Найдены блокеры (падение CI-гейта) |
| `2` | Блокировка хука (`loup hook pre\|post\|stop` передает `stderr` напрямую агенту) / требуется waiver |
| `3` | Ошибка запуска, конфигурации или аргументов |

---

## Ограничения и где инструмент не нужен

- **Не заменяет компиляторы, type-checker и полноценный SAST:** CSR-граф на tree-sitter дает высокую точность на Tier-1 стеках без запуска LSP. Для компиляторной точности динамической диспетчеризации и глубокого межпроцедурного taint-анализа подключайте `index.scip` или внешние сканеры (`gitleaks`, `golangci-lint`, `semgrep`, `ruff`, `biome`) через `--ingest` / `[[adapters]]`.
- **Цена запуска процесса в Windows Defender:** внутренняя логика `PreToolUse` укладывается в `<= 25 мс`, но проверка Windows Defender в реальном времени может добавлять `100–200 мс` на каждый запуск `loup.exe`, пока каталог бинарника не добавлен в исключения (`loup doctor` сам измеряет это и выводит точную команду).
- **Небольшие однофайловые скрипты и одноразовые прототипы:** если в проекте 1–2 файла без тестов и модульных границ, обычного `git` и базовых инструментов агента достаточно.
- **Никакого LLM-ревью и автогенерации прозы:** Loup принципиально тратит `$0` на вызовы LLM и не генерирует за разработчика документацию или субъективные стилистические замечания.

---

## Интеграция с GitHub Actions

Используйте Composite Action без зависимости от Node.js в любом workflow:

```yaml
name: Loup Commit Integrity
on: [push, pull_request]

permissions:
  contents: read

jobs:
  loup:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: seaG7/Loup/action@main # после публикации релиза закрепите тег версии
        with:
          args: "ci"
          sarif-out: "loup.sarif"
          fix-packet-out: "loup-fix-packet.json"
          receipt-out: "loup-receipt.json"
```

---

## Безопасность и модель защиты от обхода

- **Доверие строго к `BaseRef` для политик и врапперов:** `loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml` и `.loup/languages/*.toml` загружаются из `BaseRef` / `HEAD`, поэтому коммит не может ослабить собственную проверку; `loup test` сверяет локальные врапперы (`./gradlew`, `./mvnw`) с `BaseRef` перед запуском.
- **Необходные `HardBlocker`-правила:** удаление тестов, ослабление проверок, безусловный пропуск тестов, `RULE_TAMPERING_IN_CODE_COMMIT`, `RULES_FILE_BACKDOOR` и `LOCKFILE_HASH_TAMPERING` игнорируют inline-исключения `// loup:allow`, `disabled_rules` и `exclude_paths`.
- **Fail-Closed офлайн-режим и очистка телеметрии:** `LOUP_OFFLINE=1` или `offline = true` жестко отключают опциональные сетевые вызовы (`--from-gh`, `phantom_package_check`). Для опциональных сетевых режимов используются системные `gh` (приоритетно) или `curl` (через stdin `-K -`, без передачи токенов в argv), благодаря чему в slim-бинарнике нет зависимостей `net/http` и `crypto/tls`. Локальная телеметрия (`runs.jsonl`, `hook-trace.tsv` и `loup stats --export`) автоматически очищает домашние пути, Bearer-токены, пароли в URI, секретные флаги CLI и префиксы API-ключей.
- **Изоляция чтения на уровне ОС и точность `--staged`:** чтение фрагментов кода, `--fix` и запись в `.loup/` используют `os.OpenRoot` (защита от выхода за границы репозитория через симлинки), `loup check --staged` читает точные `:0:<path>` Git index blobs вместо рабочей копии на диске, а проверка параллельных веток (`loup check --worktrees`) выполняется строго в режиме read-only.

Подробности см. в [SECURITY.md](SECURITY.md), [BENCHMARKS.md](BENCHMARKS.md) и [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Лицензия

Распространяется под лицензией [Apache License 2.0](LICENSE).
