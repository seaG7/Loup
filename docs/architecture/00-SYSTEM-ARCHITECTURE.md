# `Loup` — Системная архитектура v7 (00-SYSTEM-ARCHITECTURE)

> Центральный архитектурный документ `Loup` v7. Задаёт строгий **8-слойный ациклический Package DAG**, каноническую модель данных (`internal/model`), контракты стабильности (Exit-коды, `SchemaVersion`, Zero-Egress, CRLF) и 3 стенда измеримости `eval/`.
>
> Расширение платформы до v1.0 (Волны 5–8: Zero-Rule Auto-Wrap Hooks, Obsidian-native Knowledge Base, Pure-Go Sugiyama `loup map`/`loup view` v2, Symbol Call-Graph и Algorithmic Review v2) зафиксировано в [05-V1-PLATFORM-DESIGN.md](./05-V1-PLATFORM-DESIGN.md).

---

## 1. Архитектурные инварианты v7

1. **Commit + CI Native (без `solo/team`, без PR-привязки, без хардкода `main`):**
   - Базовая единица анализа — **любой коммит, диапазон коммитов или Working Tree**.
   - Дефолтная ветка (`<default_branch>`) определяется динамически (`--base` → `loup.toml` → CI env → `origin/HEAD` → `HEAD`).
   - Никаких бот-коммитов в защищённые ветки и никаких гонок в PR-комментариях.
2. **Ноль правил на нейросеть ($0 токенов ИИ на обслуживание `Loup`):**
   - Документация для ИИ (`.loup/context/`) и людей (`docs/loup/`), проверки, разбор коммитов и аналитика строятся детерминированно на Go **поверх** репозитория.
   - `Loup` не внедряет в `AGENTS.md` списки процедурных правил, не просит ИИ писать `// loup:invariant` или запускать `loup tune` и никогда не засоряет stdout баннерами в горячем coding loop.
3. **Zero-Egress / Air-Gapped by Default:**
   - Все локальные команды (`check`, `review`, `view`, `ctx`, `docs`, `doctor`, `stats`, `tune`) работают при **нулевом сетевом трафике** по умолчанию.
   - HTTP-клиент физически изолирован в 2 строго opt-in местах (`digest --from-gh` и `phantom_package_check = true`) и полностью отключается через `LOUP_OFFLINE=1` или `offline = true`.
   - При записи метрик выполняется автоматический **PII/Secret Scrubbing** (никогда не сохраняем фрагменты кода, значения секретов, email или домашние пути).
4. **Контракты стабильности ДО кода:**
   - **Фиксированные Exit-коды:** `0` = pass, `1` = blocker findings, `2` = out-of-band override required (`WAIVER_REQUIRED`), `3` = ошибка конфигурации / shallow-clone / runtime.
   - **Версионирование схем (`SchemaVersion`):** несовпадение версии локального кэша (`facts.cbor.zst` / `graph.cbor.zst`) → тихая пересборка; JSONL-метрики (`runs.jsonl` / `snapshots.jsonl`) строго forward-compatible (игнорирование неизвестных полей).
   - **Windows First-Class + CRLF:** перед вычислением AST-хэшей и MinHash все файлы нормализуются (`\r\n → \n`); все пути в `internal/model` строго POSIX (`filepath.ToSlash`); матрица CI `ubuntu + windows + macos` с Дня 1.
   - **Partial Monorepo Adoption:** `include_paths` / `exclude_paths` и `[scopes.<name>]` (`advisory` на legacy, `blocker` на целевых сервисах) + лёгкий парсер `CODEOWNERS` (~100 LOC в `gitrepo`).

---

## 2. Строгий 8-слойный ациклический Package DAG (`internal/*`)

```text
loup/
├── cmd/loup/                 # Слой 8: Тонкий CLI (check, review, docs, view/ctx, digest, stats, tune, init/doctor/changed)
├── internal/
│   ├── model/                # Слой 0: Чистые структуры данных и Exit-коды (0 импортов из internal/*)
│   ├── config/               # Слой 1: Парсер loup.toml (pelletier/go-toml/v2), scopes, offline-guard
│   ├── gitrepo/              # Слой 1: Commit-first Git/worktree/working-tree diff (-z -M40%)/shallow-guard/blob-OID/CODEOWNERS
│   ├── astcore/              # Слой 2: Единый универсальный движок: gotreesitter_no_copyleft (202 языка) + .scm/AST-family экстрактор + .loup/languages/*.toml (1C/BSL/DSL) + go/parser + goldmark
│   ├── graph/                # Слой 3: Export-Only CSR-граф + blob-OID кэш (CBOR/zstd) + Reverse-BFS + MinHash AST-клоны
│   ├── docindex/             # Слой 4: Read-only индекс Markdown, TF-IDF скоупинг, статические дефолты + unit-нормализатор (имп. graph)
│   ├── rules/                # Слой 4: Read-only загрузчик и матчеры .loup/rules/*.toml + ast-grep JSON адаптер (имп. graph)
│   ├── docs/                 # Слой 5: Zero-Token Living Docs (авто-контекст ИИ + слоистые docs/loup/ + sync/audit)
│   ├── view/                 # Слой 5: Adaptive Visualization (ASCII для TTY/CLI, Mermaid v10 с Hub-деклаттерингом)
│   ├── review/               # Слой 5: Deterministic Commit Triage (4 корзины диффа, топологический порядок, External Surface Delta)
│   ├── verify/               # Слой 5: Commit Integrity Gate (Anti-Cheat v6, Prod Reward-Hacking, Agent Sec, Doc Drift, Worktrees)
│   ├── digest/               # Слой 5: Typed Tool Adapters (SARIF + native JSON) + Go GitHub API (16 МБ) + LogDx-CI Parser
│   ├── analytics/            # Слой 6: 5 суровых метрик (14d Survival, Failure-to-Green, AST Slop, Suppression, Loup Self-Audit) + HTML Dashboard
│   ├── tune/                 # Слой 7: Zero-Rule Self-Tuning (Prune Redundant Prose, rule test/backtest, prune_dead_rule, tuning-state)
│   └── setup/                # Слой 7: Day-0 Read-Only loup doctor + Workspace-aware loup init / manifest-tracked uninstall (hujson)
├── action/                   # Composite GitHub Action (loup-dev/action@v1, 0 Node.js) + GitLab CI template
└── eval/                     # 3 измеримых стенда: eval/pr-integrity, eval/docs-roi, eval/adapt-analytics
```

**Железный инвариант слоёв (проверяется на самом `Loup` собственным `boundary_deny` с конца Этапа 1!):**
- Пакеты одного слоя **никогда** не импортируют друг друга.
- Зависимости направлены строго вниз (`Слой N` → `Слои 0..N-1`).

---

## 3. Каноническая модель данных (`internal/model`)

```go
package model

import "time"

// --- 0. Стабильные Exit-коды ---
const (
    ExitOK             = 0
    ExitBlocker        = 1
    ExitWaiverRequired = 2
    ExitRuntimeError   = 3
)

// --- 1. Export-Only CSR-граф ---
type NodeKind uint8
const (
    NodeFile NodeKind = iota + 1
    NodeModule
    NodeExportedSymbol
    NodeRoute
    NodeTable
    NodeDocSection
)

type EdgeKind uint8
const (
    EdgeImports EdgeKind = iota + 1
    EdgeCalls
    EdgeHandles
    EdgeQueries
    EdgeDocuments
)

type EdgeConfidence uint8
const (
    ConfExact    EdgeConfidence = 3
    ConfManifest EdgeConfidence = 2
    ConfAST      EdgeConfidence = 1
)

type Node struct {
    ID          uint32   `cbor:"1,keyasint" json:"id"`
    CanonicalID string   `cbor:"2,keyasint" json:"cid"`
    Kind        NodeKind `cbor:"3,keyasint" json:"kind"`
    Name        string   `cbor:"4,keyasint" json:"name"`
    File        string   `cbor:"5,keyasint" json:"file,omitempty"`
    StartLine   uint32   `cbor:"6,keyasint" json:"sl,omitempty"`
    EndLine     uint32   `cbor:"7,keyasint" json:"el,omitempty"`
    Domain      string   `cbor:"8,keyasint" json:"domain,omitempty"`
}

type Edge struct {
    From       uint32         `cbor:"1,keyasint" json:"s"`
    To         uint32         `cbor:"2,keyasint" json:"t"`
    Kind       EdgeKind       `cbor:"3,keyasint" json:"k"`
    Confidence EdgeConfidence `cbor:"4,keyasint" json:"c"`
}

// --- 2. Находки верификатора ---
type Severity string
const (
    SevBlocker  Severity = "blocker"
    SevAdvisory Severity = "advisory"
)

type Finding struct {
    RuleID       string   `json:"rule_id"`
    Category     string   `json:"category"` // test-integrity | prod-integrity | doc-integrity | agent-sec | custom-rule | parse-degradation
    Severity     Severity `json:"severity"`
    HardBlocker  bool     `json:"hard_blocker,omitempty"` // true => inline // loup:allow НЕ действует!
    File         string   `json:"file"`
    Line         int      `json:"line"`
    EndLine      int      `json:"end_line,omitempty"`
    Message      string   `json:"message"`
    Evidence     string   `json:"evidence,omitempty"`
    ReproCmd     string   `json:"repro_cmd,omitempty"`
    FixHint      string   `json:"fix_hint,omitempty"`
    OverriddenBy string   `json:"overridden_by,omitempty"` // "" | "inline-advisory" | "ci-allow-once" | "tty-waive"
}

// --- 3. Событие коммита/CI (runs.jsonl / CI artifact — без гонок в PR-комментариях!) ---
type FailureClass string
const (
    FailInfraFlaky        FailureClass = "infra_flaky"
    FailCompileType       FailureClass = "compile_type"
    FailTestAssertion     FailureClass = "test_assertion"
    FailLintStyle         FailureClass = "lint_style"
    FailIntegrityBlock    FailureClass = "integrity_block"
    FailContractBreak     FailureClass = "contract_break"
)

type CommitRunEvent struct {
    SchemaVersion       int                  `json:"v"`
    Timestamp           time.Time            `json:"ts"`
    Branch              string               `json:"branch"`
    CommitSHA           string               `json:"sha"`
    ParentSHA           string               `json:"parent,omitempty"`
    Passed              bool                 `json:"passed"`
    FindingsByRule      map[string]int       `json:"findings,omitempty"`
    OverridesByRule     map[string]int       `json:"overrides,omitempty"`
    SuppressionPressure map[string]int       `json:"suppressions,omitempty"` // @ts-ignore, # noqa, // nolint, // loup:allow
    FailureClasses      map[FailureClass]int `json:"failures,omitempty"`
    ASTCloneRatio       float64              `json:"ast_clone_ratio,omitempty"`
    LinesChanged        int                  `json:"loc_changed,omitempty"`
    BlastRadiusNodes    int                  `json:"blast_radius,omitempty"`
    DigestRawLines      int                  `json:"digest_raw,omitempty"`
    DigestOutLines      int                  `json:"digest_out,omitempty"`
}
```

---

## 4. Три обязательных стенда измеримости (`eval/`)

| Бенчмарк | Набор данных | Критерий приёмки |
| :--- | :--- | :--- |
| **`eval/pr-integrity`** | 500 реальных OSS коммитов/PR (Go, TS, Python) + 120 атак AI reward-hacking (включая `AUTH_OR_TLS_DOWNGRADED`, `ENV_SECRET_EXPOSED_TO_CLIENT`, попытки `// loup:allow`, `testutil/`-саботаж, `ErrorSpan`-инъекцию). | **Recall ≥ 95%**, **0% обхода** через inline `// loup:allow`, **EFPR < 1.0%**; скорость **< 1.5 с** (холодный) / **< 300 мс** (кэш). |
| **`eval/docs-roi`** | Многодокументные проекты (~300 КБ доков) и чистые проекты без доков. | Автоматическая генерация компактного AI-индекса за **$0 LLM**, 0 правил в `AGENTS.md`, 0 FP на эмодзи / `30s==30000ms` / ADR. |
| **`eval/adapt-analytics`** | 10 реальных OSS-репо (разные ветки и стратегии мержа, bulk-коммиты) + синтетические `infra_flaky` и шторм `// loup:allow`. | **0 мусорных правил** из 1-commit/bulk; точный 1-проходный `14-Day Code Survival`; **0 правил** из `infra_flaky`; **0 отравления** от подавлений. |
