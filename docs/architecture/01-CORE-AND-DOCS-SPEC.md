# `Loup` — Ядро анализа, граф и Zero-Token Living Docs (01-CORE-AND-DOCS-SPEC, v7)

> Покрывает `internal/gitrepo`, `internal/astcore`, `internal/graph`, `internal/docindex` и `internal/docs`.
> Главный принцип v7: **100% детерминированная автоматизация документации для ИИ и людей за $0 LLM-токенов и без навязывания правил нейросетям.**

---

## 1. `internal/gitrepo` — Commit-First & Branch-Agnostic Git

1. **Автоопределение базы (`ResolveDefaultBranch`):** `--base <ref>` → `loup.toml` (`default_branch != "auto"`) → CI env (`$GITHUB_BASE_REF`, `$GITHUB_EVENT_REPOSITORY_DEFAULT_BRANCH`, `$CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `$CI_DEFAULT_BRANCH`) → `git symbolic-ref --short refs/remotes/origin/HEAD` → `HEAD`. Ноль хардкода `main`!
2. **Универсальный Commit + Working-Tree Diff:**
   - Локально (`loup check`): сравнивает `merge-base(<base>, HEAD)` (или `HEAD~1`, если на дефолтной ветке без изменений в дереве) с **Working Tree** (staged + unstaged + untracked).
   - С явным диапазоном (`loup check A..B` / `--ci`): сравнивает ровно указанные коммиты/диапазон пуша.
   - Устойчивые флаги: `git -c core.quotepath=false -c diff.renameLimit=10000 diff --raw -z -M40%`, фильтрация submodules (`mode == 160000`), `filepath.ToSlash`, нормализация **CRLF (`\r\n → \n`)** до хэширования.
   - `loup check --history N` всегда использует `--first-parent`, чтобы не ловить WIP-коммиты внутри влитых веток.
3. **Worktree-изоляция, Blob OID, Shallow Guard и `CODEOWNERS`:**
   - Кэш и локальные прогоны лежат в `<git-dir>/loup/` (уникально для каждого worktree).
   - `git ls-files -s -z` → **Git Blob OID** (полностью устраняет `racy git`).
   - Shallow-Clone Guard проверяет `git rev-parse --is-shallow-repository` и `git merge-base`, честно сообщая `insufficient_history` (Exit `3`) при невозможности сравнения.
   - Лёгкий парсер `CODEOWNERS` (~100 LOC) для владельцев доменов в `OVERVIEW.md` и `loup review`.

---

## 2. `internal/astcore` — Единый универсальный 3-слойный AST-движок (202+ языков, $0 сети)

- **Слой 1 — Единый Pure-Go AST-рантайм (`gotreesitter_no_copyleft`):** все **202** свободно лицензируемые грамматики (Go, TS/TSX/JS, Python, Rust, SQL, Java, C#, C, C++, PHP, Ruby, Kotlin, Swift, Dart, Elixir, Scala, Bash, HCL, GraphQL, Protobuf, Lua, Zig, OCaml, F#, Haskell, Clojure, Erlang, Solidity, Vue, Svelte, PowerShell, ObjC и др.) встроены в один статический бинарник `CGO_ENABLED=0` (~35.9 MiB) с ленивой LRU-распаковкой (0 MB RAM для неиспользуемых языков) и `sync.Pool` парсеров. Для Go дополнительно используется stdlib `go/parser` + `go/ast`, для Markdown — `github.com/yuin/goldmark`.
- **Слой 2 — Единый универсальный экстрактор поверх AST:** `grammars.ResolveTagsQuery(entry)` (`NewTagger` на 84 языка из коробки) + семантический обход семейств AST-узлов (`*_declaration`/`*_definition`/`*_item`, `import*`/`use_*`/`include*`/`using_*`/`require*`, тесты/скипы/тавтологии/пустые `catch`/TLS-даунгрейды) + пользовательские оверрайды `.loup/languages/<lang>/*.scm`.
- **Слой 3 — Расширение без перекомпиляции (языки вне 202 — 1C/BSL, COBOL, ABAP, DSL):** Spacegrep-подобный CST (отступы + скобки/блоки) + декларативный `.loup/languages/<lang>.toml` прямо в репозитории.
- **Node-Level Error Containment:** не пропускаем весь файл на `tree.HasError()` — изолируем только `ErrorSpans`, продолжая разбирать валидные функции/тесты/таблицы (закрывает вектор обхода античита и парсинг SQL-диалектов).
- **Извлекаемые факты (`FileFacts`):** пакет, импорты, символы (с **MinHash сигнатурой** по нормализованным токенам для Type-2/3 клонов и переносов тестов), вызовы, HTTP/CLI роуты, SQL/ORM таблицы, статические дефолты, тесты + суб-кейсы и директивы `loup:allow`.

---

## 3. `internal/graph` — Export-Only CSR, Универсальный Suffix-Trie Резолвер и Blob-OID Кэш

- **Export-Only CSR-граф:** хранит `NodeFile`, `NodeModule`, `NodeExportedSymbol`, `NodeRoute`, `NodeTable`, `NodeDocSection`.
- **Универсальный резолвер импортов:** единый Repo Suffix-Trie + path/package резолвер для всех 202+ языков (Java `com.acme.Foo`, C# `using`, C/C++ `#include`, PHP `use`, Ruby `require_relative`, Rust `crate::`/`super::`/`Cargo.toml`, TS `tsconfig.json` `paths`/`baseUrl`, Go `go.mod`/`go.work`, Python `src/`/relative).
- **Кэш `<git-dir>/loup/`:** `facts.cbor.zst` (индексируется через `git ls-files -s -z` Blob OID для чистых файлов + live SHA-256 для грязных файлов; `fxamacker/cbor/v2` + `klauspost/compress/zstd` с `WithLowerEncoderMem(true)`, атомарный `CreateTemp` + `Rename` с Windows retry 5/15/40 мс). Несовпадение `SchemaVersion` → тихая пересборка.
- **Алгоритмы поверх графа:** Reverse-BFS Blast Radius (1-hop; 2-hop при смене экспортируемой сигнатуры/роута/схемы) и 4×4 LSH MinHash-индекс Type-2/3 клонов функций (≥10 строк, порог сходства ≥ 0.80, O(N)).

---

## 4. `internal/docindex` (Слой 4) и `internal/docs` (Слой 5) — Zero-Token Automated Living Docs

> **Главный принцип v7:** нейросеть **не тратит ни одного токена** на написание и поддержку проектной документации, и в её промпт **не добавляются** процедурные правила.

### 4.1. Две автоматические проекции ($0 LLM, обновляются детерминированно)

1. **Проекция для ИИ (`<cacheDir>/docs/REPO_MAP.md`, ранее committed `REPO_MAP.md` + по доменам при росте репо):**
   - Не проза, а **плотный структурный индекс** (строго в бюджете токенов `startup_token_budget = 1800`):
     - домены, точки входа (`Entrypoints → Services → Storage`), публичные контракты (экспортируемые сигнатуры, HTTP/CLI роуты, SQL-таблицы, статические дефолты конфигов);
     - **автоматические факты риска из Git/Analytics (1 строка на факт, самоубираются при стабилизации):** доказанные пары `Hidden Co-Change` и модули в топе `14-Day Rework`.
   - **Ноль правил на нейронку:** в корневом `AGENTS.md` / `CLAUDE.md` — максимум 2 строки-указателя на готовый индекс (никаких инструкций «обязательно вызывай команды» или «пиши спецкомментарии»).
   - `loup ctx <file|module|symbol>` (< 80 мс, 100% стерильный вывод без баннеров) — доступен опционально для точечного чтения.
2. **Проекция для разработчиков и руководителя (`docs/loup/`):**
   - `OVERVIEW.md` (гибрид без `DO NOT EDIT` в шапке: 1-строчные бизнес-описания доменов вне `<!-- loup:auto -->` + авто-карта доменов, владельцы из `CODEOWNERS`, точки входа, метрики здоровья).
   - `ARCHITECTURE.md` (иерархия диаграмм по доменам в `<details>`, `≤ 15` узлов / `≤ 28` рёбер + Hub-деклаттеринг).
   - `DATA.md` (SQL DDL, OpenAPI/Proto, CLI-флаги, статические дефолты; динамические помечаются `<runtime/env>`).
   - `METRICS.md` (сводка 5 суровых метрик из `internal/analytics`).

### 4.2. Работа с существующей документацией проекта (`docs/*.md`, `README.md`)

- `internal/docindex` индексирует обычные Markdown-файлы через `goldmark` с **TF-IDF взвешенным скоупингом** (вес символа `1 / domains_with_symbol`), **unit-нормализатором** (`30s == 30000ms`, `25 bps == 0.25%`) и исключением архивов (`CHANGELOG.md`, `MIGRATION*.md`, `docs/adr/**`, `docs/rfcs/**`, `docs/archive/**`).
- **`sync_agent_rules = "none"` по умолчанию:** ноль 4× копипасты прозы в `.claude/rules/` / `.cursor/rules/` / `.github/instructions/`. Вендорные срезы включаются только явно (`opt-in`), с обходом багов агентов (сингл-глоб `paths:` для Claude Code `#33581`, единый `.github/copilot-instructions.md` для Copilot CLI) и защитой `GENERATED_FILE_HAND_EDIT`.
- В CI по умолчанию `tier2_docs_mode = "check-only"` (проверка актуальности без бот-пушей в защищённые ветки); автообновление (`loup docs update` локально или opt-in auto-PR) — на выбор команды.
