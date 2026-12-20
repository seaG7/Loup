<div align="center">

# Loup

**Детерминированный контроль целостности кода и графовый контекст по требованию ($0 LLM)**

[![CI](https://github.com/seaG7/Loup/actions/workflows/ci.yml/badge.svg)](https://github.com/seaG7/Loup/actions/workflows/ci.yml)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Languages](https://img.shields.io/badge/AST%20Grammars-202%2B%20Languages-6366f1)](#универсальный-движок-на-202-языка)
[![Zero LLM](https://img.shields.io/badge/LLM%20Cost-%240%20Deterministic-10b981)](#почему-loup-устроен-иначе)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Один статический бинарный файл на чистом Go (`CGO_ENABLED=0`). **0 МБ RAM в простое. 0 фоновых демонов. $0 на вызовы LLM. 100% офлайн CI.**  
Работает с **любым ИИ-агентом** — Claude Code, Codex CLI, Cursor, OpenCode, Gemini CLI, Google Antigravity, Windsurf, Grok Build, Kimi, DeepSeek, Aider — или просто с `git`.

<p align="center">
  <a href="README.md">English</a> · <strong>Русский</strong>
</p>

</div>

---

## Почему Loup устроен иначе

Большинство ИИ-инструментов для разработки ломаются на практике по понятным причинам: автогенерируемая документация раздувает контекст и **снижает качество решений**, шумных ревью-ботов отключают после пары ложных тревог, хуки на каждое чтение файла тормозят сессию, а обычные линтеры не видят межмодульных поломок и тихого обхода тестов.

Loup спроектирован вокруг того, что измеримо помогает разработке, и намеренно отказывается от практик, которые мешают:

| Частая проблема | Как это решено в Loup |
| :--- | :--- |
| **Раздутый `AGENTS.md` и автогенерируемая документация** перегружают контекст и сжигают стартовые токены. | **Никакой автогенерируемой прозы для ИИ.** По умолчанию `loup init` создает `0` производных документов и `0` стартовых промпт-файлов. Карты архитектуры и документация для команды открываются по запросу, а знания проекта подгружаются точечно (JIT) только для редактируемых файлов. |
| **Инструменты конкурируют с нативными `Read`/`grep`**, вынуждая агента делать лишние вызовы. | **Четкое разделение ответственности в скилле.** Агент продолжает использовать нативное чтение и поиск для рутинных задач, а к Loup обращается за детерминированными фактами графа, которые модель не может надежно вычислить сама: зона влияния правок (`--impact`), дифф ветки (`--diff`), сжатие шумных логов и проектная память. |
| **Хуки на каждое чтение файла** дают 20–50 лишних запусков процессов за сессию. | **Нулевой оверхед на чтение.** Стандартные матчеры `PreToolUse` срабатывают только на мутирующие команды и правки (`0 мс` на `Read`/`read_file`), остаются полностью тихими без совпавших правил/инвариантов, а чистые `Stop`-проверки кешируются по содержимому дерева (`<2 мс` на повторе) с жестким fail-open таймаутом. |
| **Универсальные настройки «для всех»** ломают Unity/Unreal-проекты и монорепозитории нерелевантными проверками. | **Тихая автоадаптация под архетип проекта.** Loup сам распознает Unity, Godot, Unreal, монорепозитории, веб-фронтенды, бэкенд-сервисы и CLI/ботов — автоматически исключает кеши и ассеты движков и подстраивает запуск тестов и подсказки скилла без ручной настройки. |
| **Мягкие проверки легко обойти, а шумные боты вызывают усталость.** | **Необходные `BaseRef`-гейты + спокойная приоритизация ревью.** Политики загружаются строго из `BaseRef`/`HEAD`, правила уровня `HardBlocker` нельзя заглушить комментарием, а `loup review` выставляет откалиброванный, строго информационный `Triage` (`routine`, `quick-scan`, `recommended`), который никогда не стопит CI. |
| **Неизмеряемый инструмент может незаметно замедлять работу.** | **Честный локальный баланс эффективности.** `loup stats --gain` считает `Tokens Saved - Tokens Injected`, суммарное время работы хуков, задержки `p50`/`p95` по каждой фазе и выдает прямой 1-строчный `ROI Verdict` (`NET POSITIVE`, `OVERHEAD WARNING`, `LATENCY WARNING`). |

---

## Попробуйте за 30 секунд (без установки в проект и записи на диск)

```bash
# Проверить существующие AGENTS.md / CLAUDE.md / .cursorrules на раздувание и битые ссылки (0 байт записи)
loup docs audit

# Прогнать детерминированную проверку целостности на текущем диффе
loup check --explain

# Сжать шумный вывод тестов или сборки в 1 строку PASS или сгруппированную сводку ошибок
loup wrap -- go test ./...

# Посмотреть честный баланс токенов, суммарное время хуков и ROI Verdict
loup stats --gain
```

---

## Быстрый старт

### 1. Установка (готовый статический бинарник — Go не требуется)

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.sh | sh

# Windows (PowerShell)
irm https://raw.githubusercontent.com/seaG7/Loup/main/scripts/install.ps1 | iex
```

Или сборка из исходников (Go 1.26+):

```bash
go install -tags gotreesitter_no_copyleft github.com/seaG7/Loup/cmd/loup@latest
```

### 2. Единоразовая инициализация в любом репозитории

```bash
# Локальный режим без следа в git (по умолчанию: 0 tracked-файлов через .git/info/exclude, минимальные хуки, автоопределение архетипа)
loup init

# Опциональный локальный git pre-commit гейт (`loup check --mode fast --staged`)
loup hook git-install

# Либо командная настройка в репозитории (loup.toml + CI workflow + условный скилл + опциональный 6-tool Micro-MCP)
loup init --team --skill --mcp
```

### 3. Ежедневный цикл из 8 команд

```bash
# 1. Проверить зону влияния перед изменением публичного API или быстро войти в контекст ветки
loup ctx --impact internal/auth/token.go#VerifyToken
loup ctx --diff

# 2. Запустить только тесты, затронутые текущим диффом (1 строка PASS или краткая сводка падений)
loup test

# 3. Обернуть любой шумный тест, билд или read-only команду git/gh/docker/kubectl (сжатие на 60-90%)
loup wrap -- go test ./...

# 4. Выполнить детерминированную проверку локально или за один проход в CI
loup check --explain
loup ci --sarif-out loup.sarif --fix-packet-out fix-packet.json --receipt-out receipt.json

# 5. Открыть автономную интерактивную карту архитектуры и метрик (HTML/SVG, только для команды)
loup map --open

# 6. Проверить честный Net-Token ROI, время хуков и здоровье правил
loup stats --gain
```

Полный список служебных команд доступен по `loup help --all` (`search`, `rule`, `remember`, `review`, `changed`, `docs`, `kb`, `baseline`, `doctor`, `tune`, `wt`).

---

## Ключевые возможности

| Модуль | Зачем нужен | Команды и гарантии |
| :--- | :--- | :--- |
| **Детерминированный контроль коммитов и CI** | Ловит дефекты, которые пропускают обычные линтеры: удаление и ослабление тестов (`TEST_DELETED`, `ASSERTION_WEAKENED`, `SUT_MOCKED`), подмену правил/конфигов и локфайлов, поломку вызывающих модулей, опасный SQL, утечки секретов, раздутые PR и расхождения с дизайн-системой. | `loup check` (`--staged`, `--fix`, `--mutate`, `--ingest`, `--adapters`), `loup ci`, `loup baseline`. Политики загружаются строго из `BaseRef`; `HardBlocker` не обходятся; за один проход формируются SARIF, Agent Fix Packet и криптографическая квитанция проверки. |
| **Графовый контекст по требованию и структурный поиск** | Заменяет чтение длинных файлов и раздутые промпты точечной выдачей из графа: точный список вызывающих модулей, определение обрамляющего символа (`file:line`), пакетное чтение тел AST-символов (`file#Symbol`), трассировка вызовов и поиск BM25F + триграммы + `--ast`. | `loup ctx` (`--impact`, `--diff`, `--task`, `--refs`, `--trace`), `loup search`, `loup mcp` (опциональный 6-tool stdio Micro-MCP). **$0 LLM**, CLI-first без налога на MCP-схемы по умолчанию. |
| **База знаний с привязкой к коду и глоссарий** | Держит архитектурные правила, тонкие инварианты и доменные термины синхронизированными с живыми AST-символами вместо устаревающих вики и громоздких промпт-файлов. | `.loup/rules/*.toml`, `// loup:invariant:`, `loup remember` (`--kind invariant\|pitfall\|term\|decision\|convention`, `--anchor <path#Sym>`), `loup kb`, `loup docs audit`. Автоматическая пометка `[STALE]` при изменении якоря. |
| **Выборочный запуск тестов и сжатие логов** | Избавляет от прогона всей тестовой базы на мелких правках и не дает тысячам строк логов забивать контекст. | `loup test` (по графу символов и пакетам монорепозитория с проверкой локальных врапперов по `BaseRef`), `loup wrap`, `loup digest`. Сжатие на 60–90%, 1 строка на `PASS`, кластеризованная сводка ошибок + Strike-3 Pivot Brief, точный код возврата. |
| **Универсальные агентные хуки без лишней нагрузки** | Применяет защитные ограничения и доставляет нужные инварианты в момент правки в **8 нативных системах** (Claude Code, Codex CLI, Cursor, OpenCode, Gemini CLI, Antigravity, Windsurf, Grok Build) плюс git pre-commit. | `loup hook` (`install`, `uninstall`, `git-install`, `pre`, `post`, `stop`, `pre-compact`, `session-start`). `0 мс` на `Read`/`read_file`, `<20 мс` `PreToolUse`, `<2 мс` на повторном чистом `Stop`, сохранение контекста при сжатии сессии в базовом профиле. |
| **Визуальная карта архитектуры и откалиброванное ревью** | Дает разработчикам и техлидам автономную интерактивную схему архитектуры, карту зоны влияния правок и самодостаточную сводку ревью с сигнатурами `BEFORE -> AFTER`, поведенческими дельтами и `CODEOWNERS`. | `loup map --open`, `loup review` (откалиброванный информационный `Triage: routine \| quick-scan \| recommended`, не блокирующий CI), `loup wt` (поиск семантических конфликтов между параллельными git worktree). Нулевой шум в git (`output_mode = "ephemeral"`). |
| **Локальная ROI-аналитика и безопасная самонастройка** | Подсвечивает хрупкие модули, 14-дневные переделки кода, скрытые со-изменения файлов без прямых импортов, AST-клоны и медленные этапы хуков, доказывая реальную пользу инструмента. | `loup stats --gain`, `loup tune` (предложения с автоматическим бэктестом на 30 прошлых коммитах — шумные правила >20% отклоняются). 100% локально в `<git-common-dir>/loup/`, автоматическая очистка PII и секретов при записи и `--export`. |

---

## Единая модель проектных знаний

Каждый вид знаний хранится ровно в одном месте — `AGENTS.md` / `CLAUDE.md` остаются чистыми (`Grade A`, ~0 стартовых токенов), а нужные ограничения приходят ровно тогда, когда они нужны:

| Что фиксировать | Где хранится | Как видят разработчики и агенты |
| :--- | :--- | :--- |
| Жесткое архитектурное или кодовое правило | `.loup/rules/*.toml` | Детерминированно проверяется в `loup check` / `loup ci` + JIT при правках (тестируется через `loup rule test` и `backtest`) |
| Локальный инвариант конкретного файла | `// loup:invariant: <text>` | Тихо подставляется через `PreToolUse` только при редактировании этого файла |
| Решение, ловушка или доменный термин | `.loup/memory.jsonl` (`loup remember --kind ...`) | Безопасный при слиянии JSONL; проверяет AST-якоря `--anchor` в CI; выдается через scoped JIT и `loup ctx` |
| Подробное архитектурное обоснование (опционально) | `docs/kb/*.md` / `docs/adr/*.md` | Валидируется `loup kb check`; подтягивается по запросу в `loup ctx`, `loup review` или по явному `applies_to` JIT |

---

## Универсальный движок на 202+ языка

Внутри Loup работает **единый движок на чистом Go** — без привязки к стеку, без CGo и без докачки рантаймов:

1. **Глубокие нативные анализаторы:** Go (`go/parser` + `go/ast`), TypeScript / TSX / JavaScript, Python, Rust и SQL DDL.
2. **202 пермиссивные Tree-Sitter грамматики (`-tags gotreesitter_no_copyleft`):** встроенное извлечение AST-символов, импортов, маршрутов, тестов и анти-чит проверок для Java, C#, Kotlin, C/C++, PHP, Ruby, Swift, Dart/Flutter, Elixir, Scala, Zig, HCL, Protobuf, GraphQL, Dockerfile, Bash и еще 180+ языков в одном статическом бинарнике.
3. **Подключение кастомных языков без перекомпиляции (`.loup/languages/<lang>.toml` и `.scm`):** добавьте в репозиторий компактное TOML-описание паттернов (для корпоративных и предметных языков вроде 1C/BSL, ABAP, COBOL или внутренних DSL) либо `.scm`-оверлей запросов Tree-sitter — они безопасно загружаются из `BaseRef`.

---

## Архитектура

Loup сам проверяет собственный строгий **8-уровневый ациклический DAG пакетов** через [`.loup/rules/loup-dag.toml`](.loup/rules/loup-dag.toml) и удерживает каждый исходный файл в пределах 800 строк (`loup doctor`).

```mermaid
flowchart TD
    L7["cmd/loup (CLI и раннер хуков)"]
    L6A["internal/hooks (мост агентных хуков)"]
    L6B["internal/setup (Init / Doctor)"]
    L6C["internal/tune (самонастройка)"]
    L6D["internal/analytics (выживаемость / энтропия / прогоны)"]

    L5A["internal/verify (гейт целостности и мутатор)"]
    L5B["internal/docs (доки по запросу и loup ctx)"]
    L5C["internal/digest (сжатие логов и адаптеры)"]
    L5D["internal/review (сводка ревью коммита)"]
    L5E["internal/view (ASCII / Mermaid / Flow / Diff)"]
    L5F["internal/mapgen (офлайн-карта архитектуры)"]
    L5G["internal/worktree (семантические конфликты)"]

    L4["internal/rules (TOML и ast-grep) + internal/docindex (KB и BM25)"]
    L3A["internal/graph (CSR-граф, PageRank, кеш CBOR+Zstd)"]
    L3B["internal/layout (чистый Go Sugiyama Layout — 0 внутренних зависимостей)"]
    L2["internal/astcore (AST на 202 языка + .loup/languages)"]
    L1["internal/gitrepo + internal/config"]
    L0["internal/model (общие типы и коды возврата)"]

    L7 --> L6A & L6B & L6C & L6D & L5A & L5B & L5C & L5D & L5E & L5F & L5G
    L6A --> L5A
    L6C --> L6D
    L5A & L5B & L5D & L5E & L5F & L5G --> L3A
    L5E & L5F --> L3B
    L5A & L5B & L5F & L5G --> L4
    L4 --> L3A --> L2 --> L1 --> L0
```

---

## Справочник CLI

| Команда | Назначение |
| :--- | :--- |
| `loup init [--local\|--team] [--auto-wrap] [--full-hooks] [--skill] [--mcp] [--hooks auto\|all\|none] [--ci github\|gitlab\|none] [--dry-run] [--uninstall [--purge]]` | Локальная настройка без следа в git (по умолчанию) или `--team`, автоопределение архетипа (Unity/Godot/Unreal/monorepo/web/backend/CLI), обнаружение линтеров и дизайн-системы, скилл и чистое удаление. |
| `loup ctx [--task "<intent>"] [--diff] [--impact\|--refs\|--trace] [--budget N] [file\|module\|file#Symbol\|file:line...]` | Графовый контекст в пределах бюджета, 1-shot оценка зоны влияния (`--impact`), чтение обрамляющего символа (`file:line`), пакетное чтение AST-символов (`file#Symbol`), 1-hop вызывающие (`--refs`) и трассировка вызовов (`--trace`). |
| `loup test [--base <ref>] [--dry-run] [--allow-wrappers] [--budget N]` | Запуск только затронутых диффом тестов по CSR-графу символов в монорепозиториях напрямую через `exec.Command` (проверка врапперов по `BaseRef`, 1 строка `PASS` или кластеризованная сводка ошибок + Strike-3 Pivot Brief). |
| `loup search [--limit N] [--include-tests] [--ast "<pattern>"] [--lang <lang>] "<query>"` | Инкрементальный поиск BM25F + триграммы по коду, памяти и документации + структурный CST-поиск `--ast` (и опциональные локальные эмбеддинги на loopback). |
| `loup check [range] [--staged\|--uncommitted] [--ingest <fmt>:<path>] [--adapters] [--fix] [--review] [--ci] [--mutate] [--worktrees] [--format text\|agent\|json\|sarif\|gitlab-codequality\|github-review]` | Детерминированная верификация (анти-чит тестов, защита политик и конфигов по `BaseRef`, Anti-AI-Slop и дрейф дизайн-токенов, импорт и baseline внешних сканеров, `$0` inline-ревью в GitHub, мутации диффа в изолированном worktree). |
| `loup wrap [discover \| recall <id>] [--budget N] [--sarif\|--junit\|--go-test-json\|--stdin\|-] -- <cmd> [args...]` | Запуск тестов/сборок или read-only потоков `git`/`gh`/`docker`/`kubectl` со сжатием на 60–90%, локальным zstd-архивом (`recall`), Strike-3 Pivot Brief и точным кодом возврата. |
| `loup remember "<text>" --for <path\|glob\|domain> [--kind invariant\|pitfall\|term\|decision\|convention] [--anchor <path#Sym>] \| --reverify <id> \| --supersede <id> \| --forget <id> \| --list \| --prune` | Безопасная при слиянии проектная память и глоссарий с AST-якорями в `.loup/memory.jsonl` и автоматическим детектом `[STALE]` при изменении сигнатур в `ctx`, `mcp` и `check`. |
| `loup mcp [--allow-memory-write] [--allow-autofix]` | Опциональный 6-tool NDJSON stdio Micro-MCP сервер (`loup_context`, `loup_symbol`, `loup_search`, `loup_impact`, `loup_verify`, `loup_memory`) без фонового демона и с предупреждениями о конфликтах worktree. |
| `loup ci [range] [--base ref] [--stage ...] [--mode ...] [--annotations] [--summary-out path] [--sarif-out path] [--fix-packet-out path] [--receipt-out path] [--docs-out dir]` | Однопроходный CI-гейт: аннотации, пакет ревью PR, SARIF, Agent Fix Packet, криптографическая квитанция верификации и опциональные артефакты документации. |
| `loup baseline <capture [--base ref] [--repo] [--repo-kb] \| tighten>` | Фиксация существующих замечаний (или legacy KB/boundary правил через `--repo`) в `.loup/baseline.json` (только в сторону ужесточения) и очистка решенных записей. |
| `loup changed [--tests] [--base ref] [--format text\|json\|github-outputs\|github-matrix]` | Выбор затронутых тестовых файлов и команд по текущему диффу для ускорения CI и локальных проверок. |
| `loup review [commit\|range] [--base ref] [--ci] [--format text\|json\|markdown]` | Самодостаточная сводка ревью коммита: блокеры, откалиброванный информационный `Triage` (`routine \| quick-scan \| recommended`), диффы сигнатур `BEFORE -> AFTER`, поведенческие дельты, `CODEOWNERS` и PageRank blast radius. |
| `loup kb <new\|list\|check> [args...]` | Создание и проверка атомарных заметок базы знаний (`docs/kb/`, `docs/adr/`, YAML frontmatter `applies_to`, `[[wikilinks]]`, ссылки на символы и пути). |
| `loup docs <audit [--strict] [--migrate [--apply]] \| show \| update \| check>` | Аудит `AGENTS.md`/`CLAUDE.md`/скиллов на раздувание и битые ссылки (0 записи), перенос доменных разделов в `docs/kb/*.md` или вывод документации по запросу. |
| `loup hook <install\|uninstall\|git-install\|pre\|post\|stop\|pre-compact\|session-start> [--agent claude\|codex\|cursor\|opencode\|gemini\|antigravity\|windsurf\|grok\|all]` | Установка и запуск нативных хуков для 8 агентов (`0 мс` на `Read`/`read_file`, Auto-Wrap, JIT-инварианты из `HEAD`, Design Capsule, восстановление после сжатия, 3-strike loop breaker) и локальный `pre-commit` (`git-install`). |
| `loup map [--diff <working\|range>] [--scope <domain>] [--max-domains N] [--open]` | Офлайн-студия архитектуры и метрик в HTML/SVG (`file://`-совместимая: адаптивный граф доменов, зона влияния, Net-Token Balance, задержки хуков, предложения по тюнингу). |
| `loup stats [--gain [--format text\|json\|markdown]] [--days N] [--open] [--record] [--export <path>] \| merge <files...>` | Честный баланс токенов с суммарным временем хуков и 1-строчным `ROI Verdict`, субмиллисекундные задержки хуков (`hook-trace.tsv`), здоровье правил, 14-дневная выживаемость кода, скрытые со-изменения и очищенный экспорт/слияние. |
| `loup tune [--proposals \| --apply id [--force] \| --dismiss id --reason why]` | Самонастройка правил на основе фактов с обязательным бэктестом на 30 коммитах (отклоняет >20% срабатываний без `--force`) и алертами при отрицательном балансе токенов или `PreToolUse p95 > 25ms`. |
| `loup doctor [--format text\|json]` | Единый read-only аудит окружения и контекста (локфайлы, CI, локальные и глобальные хуки, наличие бинарника, файлы >800 LOC, валидация `local.toml`, гигиена `AGENTS.md`/`CLAUDE.md`). |
| `loup rule <test \| backtest [--last N] \| pack list\|install <name>>` | Проверка встроенных юнит-тестов правил `.loup/rules/*.toml` и `.loup/sg-rules/*.yml`, прогон по истории git или установка готовых наборов правил. |
| `loup wt <list \| new <branch> [--base ref] [--copy-ignored] [--exec "<cmd>"] \| merge\|rm\|prune\|claim\|release>` | Управление параллельными git worktree с детектом семантических конфликтов, копированием локальных хуков/настроек и общей телеметрией. |

### Стабильные коды возврата

| Код | Значение |
| :---: | :--- |
| `0` | Успешно / чисто |
| `1` | Найдены блокеры (падение CI-гейта) |
| `2` | Блокировка хука (`loup hook pre\|post\|stop` — передает `stderr` напрямую агенту) / требуется waiver |
| `3` | Ошибка запуска, конфигурации или аргументов |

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
      - uses: seaG7/Loup/action@v0.3
        with:
          args: "ci"
          sarif-out: "loup.sarif"
          fix-packet-out: "loup-fix-packet.json"
          receipt-out: "loup-receipt.json"
```

---

## Безопасность и модель защиты от обхода

- **Доверие строго к `BaseRef` для политик и врапперов:** `loup.toml`, `.loup/rules/*.toml`, `.loup/sg-rules/*.yml` и `.loup/languages/*.{toml,scm}` загружаются из `BaseRef` / `HEAD`, поэтому коммит не может ослабить собственную проверку; `loup test` сверяет локальные врапперы (`./gradlew`, `./mvnw`, `phpunit`) и их конфиги с `BaseRef` перед запуском.
- **Необходные `HardBlocker`-правила:** удаление тестов, ослабление проверок, безусловный пропуск тестов, `RULE_TAMPERING_IN_CODE_COMMIT`, `RULES_FILE_BACKDOOR` и `LOCKFILE_HASH_TAMPERING` игнорируют inline-исключения `// loup:allow`, `disabled_rules` и `exclude_paths`.
- **Fail-Closed офлайн-режим и очистка телеметрии:** `LOUP_OFFLINE=1` или `offline = true` жестко отключают любые опциональные сетевые вызовы (`--from-gh`, `phantom_package_check`). Локальная телеметрия (`runs.jsonl`, `hook-trace.tsv` и `loup stats --export`) автоматически очищает домашние пути, Bearer-токены, пароли в URI, секретные флаги CLI и префиксы API-ключей.
- **Изоляция чтения на уровне ОС и временные worktree:** чтение фрагментов кода и запись в `.loup/` используют `os.OpenRoot` (защита от выхода через симлинки), а `--mutate` выполняется во временном detached `git worktree`, не затрагивая рабочую директорию.

Подробности см. в [SECURITY.md](SECURITY.md), [BENCHMARKS.md](BENCHMARKS.md) и [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Лицензия

Распространяется под лицензией [Apache License 2.0](LICENSE).
