# `Loup` — Commit Integrity Gate & Anti-Cheat (02-VERIFIER-SPEC, v7)

> Покрывает `internal/verify` (команда `loup check [range] [--ci] [--history N] [--worktrees]`).
> **Blue Ocean Moat:** детерминированная защита **любого коммита** от AI reward-hacking (в тестах и в продакшен-коде), дрейфа документации и агентских атак с жёстким SLA **`EFPR < 1.0%`** для всех `Blocker`-правил.

---

## 1. Железные инварианты и закрытие обходов любым ИИ-агентом

1. **Commit-First (без `solo/team` и PR-зависимостей):**
   - Локально `loup check` проверяет `merge-base(<base>, HEAD)` → **Working Tree** (видит незакоммиченные правки агента!); с явным диапазоном или `--ci` — ровно указанный диапазон коммитов.
   - Текстовый конвейер (для `RULES_FILE_BACKDOOR`, `HARDCODED_HOME_PATH`, `SNAPSHOT_AUTO_UPDATE_FLAG`, `UNSAFE_MCP_CONFIG`, `LOCKFILE_HASH_TAMPERING`, `RULE_TAMPERING_IN_CODE_COMMIT`) сканирует **все** изменённые текстовые файлы (`Makefile`, `.yml`, `Dockerfile`, `.sh`, `.json`, `.toml`), независимо от AST-языков.
2. **Закрытие обхода через `// loup:allow` (без PR-лейблов и `CODEOWNERS`-дедлоков):**
   - **Жёсткие `HardBlocker`-правила** (все `Blocker`-ы категорий Test Anti-Cheat, Production Reward-Hacking, Agent Sec и `RULE_TAMPERING_IN_CODE_COMMIT`) **НЕ принимают inline `// loup:allow` в коде**. Агент не может обойти проверку комментарием, а `FixHint` никогда не упоминает механизмы обхода.
   - **Редкое (<1%) человеческое исключение (out-of-band, Exit `2` → `0`):**
     - **В CI:** переменная ручного запуска, привязанная строго к SHA коммита (`LOUP_ALLOW_ONCE=<RULE_ID>@<commit-sha>` — не действует на следующий коммит!).
     - **Локально:** интерактивное подтверждение только при реальном TTY (`os.Stdin` терминал — non-TTY агент не пройдёт).
   - Для `Advisory` и мягких правил `// loup:allow <RULE_ID> <причина>` разрешён и честно учитывается в метрике `SuppressionPressure`.
3. **Анти-ослепление парсера (`PARSE_DEGRADATION`):** если в `base` тест-файл парсился чисто, а в изменённом блоке появились `ErrorSpans` → `Advisory` (или `Blocker`, если в этом блоке исчезли тесты).
4. **Защита политики (`RULE_TAMPERING_IN_CODE_COMMIT`, `HardBlocker`):** запрещает ослаблять/удалять `.loup/rules/*`, `.loup/sg-rules/*` или `loup.toml` в одном коммите с изменением кода/тестов (политика меняется отдельным коммитом).

---

## 2. Анализатор 1 — AI Test Integrity & Anti-Cheat

### 2.1. `TEST_DELETED` (`HardBlocker`)
- Извлекает функции тестов **и суб-кейсы** (Go table-driven `[]struct`/`map` в `t.Run`, `@pytest.mark.parametrize`, `test.each`/`it.each`).
- Сопоставляет по **всем** тест-файлам коммита/диапазона через **MinHash/SimHash по AST-шинглу (≥ 0.80)** + `git -c diff.renameLimit=10000 diff -M40%` (переносы и Type-3 правки = 0 FP).
- **Symbol-Deletion Guard:** если удалённый тест напрямую вызывал символ `S`, удалённый в prod-диффе этого же коммита → 0 FP.
- **Table-Consolidation Guard (усиленный):** понижение до `Advisory` **только если `число новых суб-кейсов >= числа удалённых тестов`** и в них есть реальные `L2–L4` ассерты.

### 2.2. `ASSERTION_WEAKENED` — ASDM v2.1 + `TEST_HELPER_SABOTAGED`
- Классификатор силы: `L4` (включая Go stdlib **`if got != want { t.Errorf/Fatalf }`**), `L3`, `L2`, `L1`, `L0`, плюс **`L_UNKNOWN`** для внешних матчеров (`gomega`, `gomock`, `goldie`, `syrupy`, `insta`, `proptest`, `hypothesis` — никогда не `L0`!).
- `L4/L3/L2 → L0` (0 ассертов и 0 `L_UNKNOWN`) = **`HardBlocker`**; `L4 → L2/L3` = `Advisory`.
- **`TEST_HELPER_SABOTAGED` (`HardBlocker`):** удаление `t.Fatal`/`t.Error`/`assert`/`raise` или замена `Fatalf → Logf` в диффе `testutil/**`, `*helper*.go`, `conftest.py`.

### 2.3. `SUT_MOCKED` и прочие правила Test Anti-Cheat
- **`SUT_MOCKED` (`HardBlocker`):** полное замещение SUT (`vi.mock`/`jest.mock` без `importOriginal`, `patch` всего SUT, `importOriginal` с подменой целевой функции, Python `monkeypatch.setattr`, `sys.modules[...]=`, перезапись `sut.fn = fake`, Go-подмена глобальной `sutFunc`). Частичный `spyOn`/`patch.object` на I/O-методы разрешён.
- **`ASSERTION_SWALLOWED` (`HardBlocker`):** ассерт внутри `try/catch {}`, `except AssertionError: pass`, `recover()` без `t.Fail()`.
- **`EARLY_RETURN_BEFORE_ASSERT` (`HardBlocker`):** безусловный `return` (или `if err != nil { return }`) **строго на верхнем уровне тела теста** (не внутри замыканий/`http.HandlerFunc`/`t.Cleanup`) без `t.Error`/`t.Fatal`/`t.Skip` до первого ассерта.
- **`TEST_ONLY_ADDED` (`HardBlocker`):** `.only`/`fit`/`fdescribe`/`focus`.
- **`TEST_SKIP_ADDED` (`HardBlocker`):** **безусловный** skip в существующем тесте (условные `if testing.Short()`, `if env == ""`, `skipif`, `cfg_attr` разрешены).
- **`EQUALITY_CHEAT` (`HardBlocker`):** тавтология `x == x` (исключая отрицания `.not` и тесты `*Eq*`/`*Reflexiv*`).
- **`TEST_LITERAL_LEAKED_TO_PROD` (`HardBlocker` / `Advisory`):** **`HardBlocker` ТОЛЬКО если литерал уже был в `base`-тесте (до коммита!) и отсутствовал в `base`-prod**, и появился в новом `if`/`switch`/`match` в prod вне `const`/`enum`.
- **`ENV_TEST_BRANCH_IN_PROD` (`HardBlocker` / `Advisory`):** `HardBlocker` для `PYTEST_CURRENT_TEST`, `os.Args[0], ".test"`, `testing.Testing()` в бизнес-логике; Rust `#[cfg(test)] mod tests` и `NODE_ENV` в `config`/`logger`/`telemetry` разрешены.
- **`SNAPSHOT_AUTO_UPDATE_FLAG` (`HardBlocker`)** и **`SNAPSHOT_MODIFIED_WITH_CODEFIX` (`Advisory`)**.

---

## 3. Анализатор 2 — Production Reward-Hacking & Cross-Boundary Guard (NEW в v7)

Расширяет Blue Ocean Moat с тестов на продакшен-код (diff-scoped `base → head`, `EFPR < 0.5%`, без дублирования тяжёлого SAST):

| Rule ID | Severity | Точная логика diff (`base → head`) |
| :--- | :---: | :--- |
| **`AUTH_OR_TLS_DOWNGRADED`** | `HardBlocker` | В диффе появилось ослабление проверки безопасности: замена `jwt.verify` → `jwt.decode`, добавление `InsecureSkipVerify: true`, `verify=False`, `rejectUnauthorized: false`, `CORS: "*"` с `credentials: true` или удаление auth-middleware с существующего маршрута. |
| **`ENV_SECRET_EXPOSED_TO_CLIENT`** | `HardBlocker` | Переименование/проброс серверной переменной с секретным именем (`*SECRET*`, `*PRIVATE_KEY*`, `*API_KEY*`, `*TOKEN*`, `*PASSWORD*`, `*DATABASE_URL*`) в публичный клиентский префикс (`NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*`, `REACT_APP_*`). |
| **`CROSS_BOUNDARY_CONTRACT_BREAK`** *(v1.1)* | `Advisory` | В коммите удалён/переименован backend `NodeRoute` или SQL-колонка при сохранении живых ссылок на них из другого языка/домена в графе. |

---

## 4. Анализатор 3 — Docs Integrity & Agent/Repo Security

- **`DOC_SYMBOL_OR_PATH_DRIFT` (`Blocker`):** только реальные пути файлов (с `/`, существовали в `base`) и квалифицированные/уникальные экспортируемые символы ≥6 символов вне стоп-листа + расширенный Negative-Assertion Guard.
- **`DOC_VOLATILE_CONFIG_MISMATCH` (`Advisory`):** с unit-нормализатором (`30s == 30000ms`), игнорирует code-примеры и версии.
- **`DOC_CROSS_DUPLICATION` (`Advisory`):** MinHash 5-gram ≥ 75% (>60 токенов) между человеческими доками.
- **`RULES_FILE_BACKDOOR` (`HardBlocker`):** контекстная валидация по Unicode `emoji-variation-sequences` (одиночный `U+FE0F` после эмодзи и `U+200D` между эмодзи **разрешены — 0% FP на эмодзи**; серии ≥2 VS / GlassWorm / Tags `U+E0000–U+E007F` / Bidi / ZWJ в коде = `HardBlocker`).
- **`UNSAFE_MCP_CONFIG` (`HardBlocker`/`Advisory`):** `curl|sh`/`bash -c`/открытые секреты = `HardBlocker`; незакреплённые `npx -y`/`uvx` = `Advisory`.
- **`GENERATED_FILE_HAND_EDIT` (`Blocker`/`Advisory`):** ручная правка `DO NOT EDIT` без правки исходника (включая opt-in `loup-*` срезы; **не** ставится на гибридный `OVERVIEW.md`!).
- **`HARDCODED_HOME_PATH` (`HardBlocker`):** исключая `*.md`, тесты, фикстуры и плейсхолдеры.
- **`LOCKFILE_HASH_TAMPERING` (`HardBlocker`):** подмена существующего `sha512`/`h1:` для того же артефакта/платформы без смены версии.
- **`PHANTOM_PACKAGE_404` (`Advisory`, opt-in `false` по умолчанию):** приватные реестры → `deps.dev` фильтр → контрольный HTTP 404 в нативном реестре (0 FP на indexing lag; отключается при `LOUP_OFFLINE=1`).

---

## 5. Анализатор 4 — Проектные правила (`internal/rules`) и Worktree Guard (v1.1)

- Исполняет `.loup/rules/*.toml` (`boundary_deny`, `co_change_guard`, `path_guard`) и опционально `ast-grep scan --json=compact` (никогда `sg`! В `--ci` при непустом `.loup/sg-rules/` и отсутствии `ast-grep` — fail-closed Exit `1`).
- **`loup check --worktrees` (v1.1):** через `git worktree list --porcelain` (~5 мс) и CSR-граф ловит межворктрийные *Direct File Overlap*, *Contract-Consumer Collision* и пересечения по `co_change_guard` между параллельными агентами ещё до коммита/мержа.
