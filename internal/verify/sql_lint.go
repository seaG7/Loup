package verify

import (
	"fmt"
	"path"
	"path/filepath"

	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	sqlDownSectionRe   = model.NewLazyRegexp(`(?i)^\s*--\s*(?:\+goose\s+down\b|migrate:down\b|dbmate:down\b|tern:down\b|sqitch:revert\b|(?:down|revert)\s+migration\b)`)
	sqlUndoMigrationRe = model.NewLazyRegexp(`(?i)^u\d+__.*\.sql$`)
	sqlCreateTableRe   = model.NewLazyRegexp(`(?i)\bcreate\s+(?:(?:temp(?:orary)?|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlDropTableRe     = model.NewLazyRegexp(`(?i)\bdrop\s+table\s+(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlDropSchemaRe    = model.NewLazyRegexp(`(?i)\bdrop\s+(schema|database)\s+(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	codeMigDropSQLRe   = model.NewLazyRegexp(`(?i)\b(?:drop\s+(?:table|schema|database)\b|truncate\s+table\b)`)
	codeMigDropAPIRe   = model.NewLazyRegexp(`(?:\.\s*(?:dropTable|dropTableIfExists|dropColumn|dropColumns|drop_table|drop_column|DropTable|DropColumn)\s*\(|op\.drop_(?:table|column)\s*\()`)
	codeMigUpStartRe   = model.NewLazyRegexp(`(?i)^\s*(?:(?:public|protected|override|async|export|static)\s+(?:(?:public|protected|override|async|export|static|void|Task|function|const|let|var)\s+)*(?:up|upgrade)\s*(?:\(|=)|(?:def|function)\s+(?:up|upgrade)\b|exports\.up\s*=|module\.exports\.up\s*=)`)
	codeMigDownStartRe = model.NewLazyRegexp(`(?i)^\s*(?:(?:public|protected|override|async|export|static)\s+(?:(?:public|protected|override|async|export|static|void|Task|function|const|let|var)\s+)*(?:down|downgrade)\s*(?:\(|=)|(?:def|function)\s+(?:down|downgrade)\b|exports\.down\s*=|module\.exports\.down\s*=)`)
	sqlAlterTableRe    = model.NewLazyRegexp(`(?i)\balter\s+table\s+(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)\s+([\s\S]+)`)
	sqlDropColActionRe = model.NewLazyRegexp(`(?i)^drop\s+(?:column\s+)?(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlSafeDropObjRe   = model.NewLazyRegexp(`(?i)^drop\s+(?:constraint|index|default|not\s+null|primary\s+key|foreign\s+key|check|key|trigger|rule|policy|identity|expression)\b`)
	sqlAddColNotNullRe = model.NewLazyRegexp(`(?i)^add\s+(?:column\s+)?(?:if\s+not\s+exists\s+)?[a-zA-Z0-9_."` + "`" + `]+\s+[\s\S]*?\bnot\s+null\b`)
	sqlAddConstraintRe = model.NewLazyRegexp(`(?i)^add\s+(?:constraint\s+[a-zA-Z0-9_."` + "`" + `]+\s+)?(?:check|unique|primary\s+key|foreign\s+key)\b`)
	sqlGeneratedColRe  = model.NewLazyRegexp(`(?i)\bgenerated\s+(?:always|by\s+default)\s+as\b`)
	sqlDefaultRe       = model.NewLazyRegexp(`(?i)\bdefault\b`)
	sqlCreateIndexRe   = model.NewLazyRegexp(`(?i)\bcreate\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:[a-zA-Z0-9_."` + "`" + `]+\s+)?on\s+(?:only\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlTruncateTableRe = model.NewLazyRegexp(`(?i)^\s*truncate\s+(?:table\s+)?(?:only\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlDeleteFromRe    = model.NewLazyRegexp(`(?i)^\s*delete\s+from\s+(?:only\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlUpdateSetRe     = model.NewLazyRegexp(`(?i)^\s*update\s+(?:only\s+)?([a-zA-Z0-9_."` + "`" + `]+)\s+[\s\S]*?\bset\b`)
	sqlCTEDeleteRe     = model.NewLazyRegexp(`(?i)^\s*with\s+[\s\S]+\)\s*delete\s+from\s+(?:only\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlCTEUpdateRe     = model.NewLazyRegexp(`(?i)^\s*with\s+[\s\S]+\)\s*update\s+(?:only\s+)?([a-zA-Z0-9_."` + "`" + `]+)\s+[\s\S]*?\bset\b`)
	sqlWhereClauseRe   = model.NewLazyRegexp(`(?i)\bwhere\b`)
	sqlAlterColTypeRe  = model.NewLazyRegexp(`(?i)^alter\s+(?:column\s+)?[a-zA-Z0-9_."` + "`" + `]+\s+(?:set\s+data\s+)?type\b`)
	sqlSetNotNullRe    = model.NewLazyRegexp(`(?i)^alter\s+(?:column\s+)?([a-zA-Z0-9_."` + "`" + `]+)\s+set\s+not\s+null\b`)
	sqlCreateIdxPosRe  = model.NewLazyRegexp(`(?i)\bcreate\s+(?:unique\s+)?index\s+`)
	sqlAddCheckRe      = model.NewLazyRegexp(`(?i)^add\s+(?:constraint\s+[a-zA-Z0-9_."` + "`" + `]+\s+)?check\s*\(`)
	sqlAddFKRe         = model.NewLazyRegexp(`(?i)^add\s+(?:constraint\s+[a-zA-Z0-9_."` + "`" + `]+\s+)?foreign\s+key\b`)
	sqlRenameActionRe  = model.NewLazyRegexp(`(?i)^rename\s+(?:to\s+|column\s+[a-zA-Z0-9_."` + "`" + `]+\s+to\s+)`)
	sqlVolatileDefRe   = model.NewLazyRegexp(`(?i)^add\b[^;\n]*\bdefault\s+[^,;\n]*(?:random|uuid_generate_v\d|gen_random_uuid|clock_timestamp|timeofday)\s*\(`)
	sqlLockTimeoutRe   = model.NewLazyRegexp(`(?i)\bset\s+(?:local\s+)?lock_timeout\b`)
	sqlBeginTxRe       = model.NewLazyRegexp(`(?i)^\s*(?:begin|start\s+transaction)\b`)
	sqlEndTxRe         = model.NewLazyRegexp(`(?i)^\s*(?:commit|rollback|end)\b`)
	sqlDropIndexRe     = model.NewLazyRegexp(`(?i)\bdrop\s+index\s+concurrently\b`)
	sqlNotValidRe      = model.NewLazyRegexp(`(?i)\bnot\s+valid\b`)
	sqlPostgresHintRe  = model.NewLazyRegexp(`(?i)\b(timestamptz|jsonb|serial|bigserial|pg_trgm|using\s+gin|using\s+gist|::\w+)\b`)
)

type sqlStatement struct {
	text      string
	startLine int
	endLine   int
}

// CheckSQLMigrationSafety validates newly added SQL migration statements (multi-line statement-aware,
// stripping `--` line comments, `/* ... */` block comments, and `'...'` string literals!):
// - Stops at `-- +goose Down` / `-- migrate:down`
// - Skips `*.down.sql`, exact segment `/revert/`, `/rollback/`, `/down/`, `U\d+__*.sql`
// - Skips tables created in the SAME migration file
// - Enables `SQL_LOCKING_INDEX` (`CONCURRENTLY`) ONLY when Postgres dialect is confirmed (and respects explicit non-postgres sql_dialect!).
func CheckSQLMigrationSafety(relPath string, baseBytes, headBytes []byte, sqlDialect string, repoHasPostgres bool) []model.Finding {
	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	return checkSQLMigrationSafetyWithAdded(relPath, headNorm, diffAddedLines(baseNorm, headNorm), sqlDialect, repoHasPostgres)
}

func checkSQLMigrationSafetyWithAdded(relPath, headNorm string, added map[int]string, sqlDialect string, repoHasPostgres bool) []model.Finding {
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	l := strings.ToLower(relPath)
	if headNorm == "" || len(added) == 0 {
		return nil
	}
	if !strings.HasSuffix(l, ".sql") {
		return checkCodeMigrationSafetyWithAdded(relPath, l, headNorm, added)
	}
	if isRollbackSQLPath(l) {
		return nil
	}

	// Respect explicit non-Postgres sql_dialect (e.g. `sqlite`, `mysql`)! Auto-detect ONLY when sqlDialect == "".
	dialect := strings.ToLower(strings.TrimSpace(sqlDialect))
	isPostgres := false
	switch dialect {
	case "postgres", "postgresql":
		isPostgres = true
	case "":
		isPostgres = repoHasPostgres || sqlPostgresHintRe.MatchString(headNorm)
	default:
		isPostgres = false
	}

	stmts := parseUpSQLStatements(headNorm)
	createdTables := make(map[string]bool)
	sqlSev := model.SevBlocker
	if isNonMigrationSQLScript(l) {
		sqlSev = model.SevAdvisory
	}
	var findings []model.Finding
	inTx := false
	hasLockTimeout := false
	missingLockTimeoutReported := false

	stmtHasAddedLine := func(st sqlStatement) bool {
		for ln := st.startLine; ln <= st.endLine; ln++ {
			if _, ok := added[ln]; ok {
				return true
			}
		}
		return false
	}

	for _, st := range stmts {
		if sqlBeginTxRe.MatchString(st.text) {
			inTx = true
		} else if sqlEndTxRe.MatchString(st.text) {
			inTx = false
		}
		if sqlLockTimeoutRe.MatchString(st.text) {
			hasLockTimeout = true
		}
		if m := sqlCreateTableRe.FindStringSubmatch(st.text); len(m) >= 2 {
			createdTables[cleanSQLIdent(m[1])] = true
		}
		if !stmtHasAddedLine(st) {
			continue
		}

		// 1. SQL_DESTRUCTIVE_DROP & 2. SQL_UNSAFE_NOT_NULL (per-action ALTER TABLE evaluation so safe DROP NOT NULL/CONSTRAINT
		//    never false-triggers AND multi-action `ADD COLUMN a DEFAULT 0, ADD COLUMN b NOT NULL` is still caught!)
		if m := sqlDropTableRe.FindStringSubmatch(st.text); len(m) >= 2 {
			tbl := cleanSQLIdent(m[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: sqlSev,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Destructive SQL DROP TABLE %q in up-migration", tbl),
					FixHint:  "Ensure expand-and-contract rollout before dropping live schema objects, or waive if intentional.",
				})
			}
		} else if sm := sqlDropSchemaRe.FindStringSubmatch(st.text); len(sm) >= 3 {
			objKind := strings.ToUpper(sm[1])
			objName := cleanSQLIdent(sm[2])
			findings = append(findings, model.Finding{
				RuleID:   "SQL_DESTRUCTIVE_DROP",
				Category: "prod-integrity",
				Severity: sqlSev,
				File:     relPath,
				Line:     st.startLine,
				Message:  fmt.Sprintf("Destructive SQL DROP %s %q in up-migration", objKind, objName),
				FixHint:  "Verify dropping an entire schema/database is intentional before running in production.",
			})
		} else if tm := sqlTruncateTableRe.FindStringSubmatch(st.text); len(tm) >= 2 {
			tbl := cleanSQLIdent(tm[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: sqlSev,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Destructive SQL TRUNCATE TABLE %q wipes all rows in up-migration", tbl),
					FixHint:  "Verify data wipe is intentional or scope deletion safely before running in production.",
				})
			}
		} else if dm := sqlDeleteFromRe.FindStringSubmatch(st.text); len(dm) >= 2 && !sqlWhereClauseRe.MatchString(st.text) {
			tbl := cleanSQLIdent(dm[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: sqlSev,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Unbounded SQL DELETE FROM %q without WHERE clause wipes entire table", tbl),
					FixHint:  "Add an explicit WHERE predicate or waive with `-- loup:allow SQL_DESTRUCTIVE_DROP reason=\"...\"` if a full-table delete is intentional.",
				})
			}
		} else if cdm := sqlCTEDeleteRe.FindStringSubmatch(st.text); len(cdm) >= 2 && !sqlWhereClauseRe.MatchString(st.text[strings.LastIndex(strings.ToLower(st.text), "delete"):]) {
			tbl := cleanSQLIdent(cdm[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: sqlSev,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Unbounded CTE SQL DELETE FROM %q without WHERE clause wipes entire table", tbl),
					FixHint:  "Add an explicit WHERE predicate to the DELETE or waive with `-- loup:allow SQL_DESTRUCTIVE_DROP reason=\"...\"`.",
				})
			}
		} else if um := sqlUpdateSetRe.FindStringSubmatch(st.text); len(um) >= 2 && !sqlWhereClauseRe.MatchString(st.text) {
			tbl := cleanSQLIdent(um[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: sqlSev,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Unbounded SQL UPDATE %q SET without WHERE clause rewrites every row", tbl),
					FixHint:  "Add an explicit WHERE predicate or batch backfill safely.",
				})
			}
		} else if cum := sqlCTEUpdateRe.FindStringSubmatch(st.text); len(cum) >= 2 && !sqlWhereClauseRe.MatchString(st.text[strings.LastIndex(strings.ToLower(st.text), "update"):]) {
			tbl := cleanSQLIdent(cum[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: sqlSev,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Unbounded CTE SQL UPDATE %q SET without WHERE clause rewrites every row", tbl),
					FixHint:  "Add an explicit WHERE predicate to the UPDATE or batch backfill safely.",
				})
			}
		} else if am := sqlAlterTableRe.FindStringSubmatch(st.text); len(am) >= 3 {
			tbl := cleanSQLIdent(am[1])
			if !createdTables[tbl] {
				for _, action := range splitTopLevelSQLClauses(am[2]) {
					act := strings.TrimSpace(action)
					if act == "" {
						continue
					}
					isHeavyLockingAlter := false
					if !sqlSafeDropObjRe.MatchString(act) {
						if dm := sqlDropColActionRe.FindStringSubmatch(act); len(dm) >= 2 {
							isHeavyLockingAlter = true
							findings = append(findings, model.Finding{
								RuleID:   "SQL_DESTRUCTIVE_DROP",
								Category: "prod-integrity",
								Severity: sqlSev,
								File:     relPath,
								Line:     st.startLine,
								Message:  fmt.Sprintf("Destructive ALTER TABLE %q DROP COLUMN %q in up-migration", tbl, cleanSQLIdent(dm[1])),
								FixHint:  "Stop reading the column in deployed code first before dropping it.",
							})
						}
					}
					if !sqlAddConstraintRe.MatchString(act) && sqlAddColNotNullRe.MatchString(act) &&
						!sqlDefaultRe.MatchString(act) && !sqlGeneratedColRe.MatchString(act) {
						findings = append(findings, model.Finding{
							RuleID:   "SQL_UNSAFE_NOT_NULL",
							Category: "prod-integrity",
							Severity: sqlSev,
							File:     relPath,
							Line:     st.startLine,
							Message:  fmt.Sprintf("ALTER TABLE %q adds NOT NULL column without DEFAULT (fails on non-empty tables)", tbl),
							FixHint:  "Add a DEFAULT value or add nullable -> backfill -> SET NOT NULL.",
						})
					}
					// Postgres-only locking ALTER operations (strictly Advisory!)
					if isPostgres && sqlSetNotNullRe.MatchString(act) {
						isHeavyLockingAlter = true
						findings = append(findings, model.Finding{
							RuleID:       "SQL_LOCKING_INDEX",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         st.startLine,
							Message:      fmt.Sprintf("Postgres ALTER TABLE %q ALTER COLUMN ... SET NOT NULL scans entire table under ACCESS EXCLUSIVE lock", tbl),
							FixHint:      "Add `CHECK (col IS NOT NULL) NOT VALID`, run `VALIDATE CONSTRAINT`, then `SET NOT NULL` (Postgres 12+ avoids full scan).",
						})
					}
					if isPostgres && sqlAlterColTypeRe.MatchString(act) {
						isHeavyLockingAlter = true
						findings = append(findings, model.Finding{
							RuleID:       "SQL_LOCKING_INDEX",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         st.startLine,
							Message:      fmt.Sprintf("Postgres ALTER TABLE %q ALTER COLUMN ... TYPE may rewrite table under ACCESS EXCLUSIVE lock", tbl),
							FixHint:      "Verify binary coercibility or use expand-and-contract column migration on large tables.",
						})
					}
					if isPostgres && sqlAddCheckRe.MatchString(act) && !sqlNotValidRe.MatchString(act) {
						isHeavyLockingAlter = true
						findings = append(findings, model.Finding{
							RuleID:       "SQL_LOCKING_INDEX",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         st.startLine,
							Message:      fmt.Sprintf("Postgres ALTER TABLE %q ADD CONSTRAINT ... CHECK without NOT VALID scans table under lock", tbl),
							FixHint:      "Add `NOT VALID` first, then run `ALTER TABLE ... VALIDATE CONSTRAINT` in a separate step.",
						})
					}
					if isPostgres && sqlAddFKRe.MatchString(act) && !sqlNotValidRe.MatchString(act) {
						isHeavyLockingAlter = true
						findings = append(findings, model.Finding{
							RuleID:       "SQL_LOCKING_FK",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         st.startLine,
							Message:      fmt.Sprintf("Postgres ALTER TABLE %q ADD FOREIGN KEY without NOT VALID acquires SHARE ROW EXCLUSIVE lock on both tables", tbl),
							FixHint:      "Add `NOT VALID` to the FOREIGN KEY constraint, then run `VALIDATE CONSTRAINT` in a follow-up statement.",
						})
					}
					if sqlRenameActionRe.MatchString(act) {
						isHeavyLockingAlter = true
						findings = append(findings, model.Finding{
							RuleID:   "SQL_BREAKING_RENAME",
							Category: "prod-integrity",
							Severity: sqlSev,
							File:     relPath,
							Line:     st.startLine,
							Message:  fmt.Sprintf("ALTER TABLE %q RENAME breaks zero-downtime deployments reading the old name", tbl),
							FixHint:  "Use expand-and-contract (add new column/table, backfill, switch reads, drop old) instead of in-place RENAME.",
						})
					}
					if isPostgres && sqlVolatileDefRe.MatchString(act) {
						isHeavyLockingAlter = true
						findings = append(findings, model.Finding{
							RuleID:       "SQL_VOLATILE_DEFAULT",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         st.startLine,
							Message:      fmt.Sprintf("ALTER TABLE %q adds column with volatile DEFAULT (triggers full table rewrite under ACCESS EXCLUSIVE lock)", tbl),
							FixHint:      "Add the column nullable without volatile DEFAULT, backfill in batches, then attach the DEFAULT.",
						})
					}
					if isPostgres && isHeavyLockingAlter && !hasLockTimeout && !missingLockTimeoutReported {
						missingLockTimeoutReported = true
						findings = append(findings, model.Finding{
							RuleID:       "SQL_MISSING_LOCK_TIMEOUT",
							Category:     "prod-integrity",
							Severity:     model.SevAdvisory,
							AdvisoryOnly: true,
							File:         relPath,
							Line:         st.startLine,
							Message:      fmt.Sprintf("Postgres DDL on existing table %q runs without `SET lock_timeout` guard", tbl),
							FixHint:      "Set `SET lock_timeout = '2s';` before ALTER TABLE so lock queues cannot stall production traffic.",
						})
					}
				}
			}
		}

		// 3. SQL_LOCKING_INDEX & SQL_CONCURRENT_IN_TX (Postgres)
		if isPostgres {
			lowStmt := strings.ToLower(st.text)
			if inTx && ((sqlCreateIndexRe.MatchString(st.text) && strings.Contains(lowStmt, "concurrently")) || sqlDropIndexRe.MatchString(st.text)) {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_CONCURRENT_IN_TX",
					Category: "prod-integrity",
					Severity: sqlSev,
					File:     relPath,
					Line:     st.startLine,
					Message:  "CREATE/DROP INDEX CONCURRENTLY cannot execute inside a BEGIN...COMMIT transaction block in Postgres",
					FixHint:  "Move CONCURRENTLY index operations outside any explicit transaction block.",
				})
			}
			if m := sqlCreateIndexRe.FindStringSubmatch(st.text); len(m) >= 2 {
				tbl := cleanSQLIdent(m[1])
				if !createdTables[tbl] && !strings.Contains(lowStmt, "concurrently") {
					var fixEdit *model.TextEdit
					if !inTx {
						fixEdit = buildSQLConcurrentIndexFix(relPath, headNorm, st.startLine)
					}
					findings = append(findings, model.Finding{
						RuleID:   "SQL_LOCKING_INDEX",
						Category: "prod-integrity",
						Severity: model.SevAdvisory,
						File:     relPath,
						Line:     st.startLine,
						Message:  fmt.Sprintf("CREATE INDEX on existing Postgres table %q without CONCURRENTLY blocks writes", tbl),
						FixHint:  "Use CREATE INDEX CONCURRENTLY (note: requires running outside an explicit transaction block, e.g. `-- +goose NO TRANSACTION`).",
						Fix:      fixEdit,
					})
				}
			}
		}
	}
	return findings
}

// buildSQLConcurrentIndexFix computes a safe byte-insertion edit turning `CREATE [UNIQUE] INDEX `
// into `CREATE [UNIQUE] INDEX CONCURRENTLY ` on `startLine`.
func buildSQLConcurrentIndexFix(relPath, headNorm string, startLine int) *model.TextEdit {
	if startLine <= 0 {
		return nil
	}
	lineStart := 0
	curLine := 1
	for curLine < startLine && lineStart < len(headNorm) {
		nl := strings.IndexByte(headNorm[lineStart:], '\n')
		if nl < 0 {
			return nil
		}
		lineStart += nl + 1
		curLine++
	}
	lineEnd := len(headNorm)
	if nl := strings.IndexByte(headNorm[lineStart:], '\n'); nl >= 0 {
		lineEnd = lineStart + nl
	}
	lineCode := stripSQLLineComment(headNorm[lineStart:lineEnd])
	if strings.Contains(strings.ToUpper(lineCode), "CONCURRENTLY") {
		return nil
	}
	loc := sqlCreateIdxPosRe.FindStringIndex(lineCode)
	if loc == nil {
		return nil
	}
	insAt := lineStart + loc[1]
	return &model.TextEdit{
		File:        relPath,
		StartByte:   insAt,
		EndByte:     insAt,
		Replacement: "CONCURRENTLY ",
		RuleID:      "SQL_LOCKING_INDEX",
	}
}

// parseUpSQLStatements splits up-migration SQL into `;`-delimited statements with `--` comments,
// `/* ... */` block comments, `'...'` string literals, and Postgres `$$...$$` / `$tag$...$tag$` dollar-quoted bodies masked out!
func parseUpSQLStatements(src string) []sqlStatement {
	lines := strings.Split(src, "\n")
	var stmts []sqlStatement
	var cur strings.Builder
	curStart := 0
	inBlockComment := false
	inSingleQuote := false
	dollarTag := ""

	flush := func(endLine int) {
		txt := strings.TrimSpace(cur.String())
		if txt != "" {
			if curStart == 0 {
				curStart = endLine
			}
			stmts = append(stmts, sqlStatement{text: txt, startLine: curStart, endLine: endLine})
		}
		cur.Reset()
		curStart = 0
	}

	for i, line := range lines {
		ln := i + 1
		if !inBlockComment && !inSingleQuote && dollarTag == "" && sqlDownSectionRe.MatchString(line) {
			break
		}
		for j := 0; j < len(line); j++ {
			c := line[j]
			if inBlockComment {
				if c == '*' && j+1 < len(line) && line[j+1] == '/' {
					inBlockComment = false
					j++
				}
				continue
			}
			if dollarTag != "" {
				if strings.HasPrefix(line[j:], dollarTag) {
					j += len(dollarTag) - 1
					dollarTag = ""
				}
				cur.WriteByte(' ')
				continue
			}
			if inSingleQuote {
				if c == '\'' {
					if j+1 < len(line) && line[j+1] == '\'' {
						j++ // escaped SQL ''
					} else {
						inSingleQuote = false
					}
				}
				cur.WriteByte(' ')
				continue
			}
			if c == '-' && j+1 < len(line) && line[j+1] == '-' {
				break // line comment
			}
			if c == '/' && j+1 < len(line) && line[j+1] == '*' {
				inBlockComment = true
				j++
				continue
			}
			if c == '$' && (j == 0 || !isSQLIdentByte(line[j-1])) {
				if tag, ok := matchDollarQuoteTag(line[j:]); ok {
					dollarTag = tag
					j += len(tag) - 1
					cur.WriteByte(' ')
					continue
				}
			}
			if c == '\'' {
				inSingleQuote = true
				cur.WriteByte(' ')
				continue
			}
			if c == ';' {
				flush(ln)
				continue
			}
			if curStart == 0 && c != ' ' && c != '\t' {
				curStart = ln
			}
			cur.WriteByte(c)
		}
		cur.WriteByte('\n')
	}
	flush(len(lines))
	return stmts
}

func isSQLIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func splitTopLevelSQLClauses(s string) []string {
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func matchDollarQuoteTag(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	for i := 1; i < len(s) && i < 32; i++ {
		c := s[i]
		if c == '$' {
			return s[:i+1], true
		}
		isIdent := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9' && i > 1) || c == '_'
		if !isIdent {
			return "", false
		}
	}
	return "", false
}

// isRollbackSQLPath checks exact directory segment boundaries so `markdown/` or `teardown/` NEVER match `down/`!
func isRollbackSQLPath(lowerPath string) bool {
	base := path.Base(lowerPath)
	if strings.HasSuffix(base, ".down.sql") || sqlUndoMigrationRe.MatchString(base) {
		return true
	}
	for _, seg := range []string{"revert/", "rollback/", "down/"} {
		if strings.HasPrefix(lowerPath, seg) || strings.Contains(lowerPath, "/"+seg) {
			return true
		}
	}
	return false
}

// isNonMigrationSQLScript identifies dev reset/seed/fixture scripts (advisory instead of blocking).
// Real migration directories (migrations/, alembic/, prisma/migrations/, flyway/, liquibase/) NEVER downgrade!
func isNonMigrationSQLScript(l string) bool {
	for _, migSeg := range []string{"migrations/", "migrate/", "alembic/", "flyway/", "liquibase/"} {
		if strings.HasPrefix(l, migSeg) || strings.Contains(l, "/"+migSeg) {
			return false
		}
	}
	base := path.Base(l)
	if strings.Contains(base, "seed") || strings.Contains(base, "reset") || strings.Contains(base, "fixture") || strings.Contains(base, "dev_") {
		return true
	}
	for _, seg := range []string{"seeds/", "seed/", "scripts/", "fixtures/", "testdata/", "examples/"} {
		if strings.HasPrefix(l, seg) || strings.Contains(l, "/"+seg) {
			return true
		}
	}
	return false
}

func cleanSQLIdent(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "\"`'")
	if idx := strings.LastIndexByte(s, '.'); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(strings.Trim(s, "\"`'"))
}

// isCodeMigrationPath identifies ORM code migration files (TypeORM/Knex/Drizzle/Alembic/EF Core/Rails),
// strictly excluding test files and rollback/seed scripts.
func isCodeMigrationPath(lowPath string) bool {
	if astcore.IsTestFile(lowPath) || isSlopTestOrFixture(lowPath) || isRollbackSQLPath(lowPath) {
		return false
	}
	switch strings.ToLower(filepath.Ext(lowPath)) {
	case ".ts", ".js", ".mjs", ".cjs", ".py", ".cs", ".rb":
	default:
		return false
	}
	if strings.HasPrefix(lowPath, "migrations/") || strings.Contains(lowPath, "/migrations/") ||
		strings.Contains(lowPath, "/alembic/versions/") || strings.HasPrefix(lowPath, "alembic/versions/") {
		return true
	}
	base := path.Base(lowPath)
	return strings.Contains(base, "migration")
}

// checkCodeMigrationSafetyWithAdded scans TypeORM/Knex/Drizzle/Alembic/EF Core code migrations
// strictly inside `up` / `upgrade` / `Up` blocks (excluding `down` / `downgrade` / `Down`) for
// destructive DROP TABLE / DROP SCHEMA / DROP DATABASE / TRUNCATE / dropTable / dropColumn calls.
func checkCodeMigrationSafetyWithAdded(relPath, lowPath, headNorm string, added map[int]string) []model.Finding {
	if !isCodeMigrationPath(lowPath) {
		return nil
	}
	lines := strings.Split(headNorm, "\n")
	hasExplicitUpOrDown := false
	for _, ln := range lines {
		if codeMigUpStartRe.MatchString(ln) || codeMigDownStartRe.MatchString(ln) {
			hasExplicitUpOrDown = true
			break
		}
	}
	if !hasExplicitUpOrDown {
		return nil
	}

	inUp := false
	inDown := false
	var findings []model.Finding
	for i, raw := range lines {
		lineNum := i + 1
		if codeMigDownStartRe.MatchString(raw) {
			inDown = true
			inUp = false
			continue
		}
		if codeMigUpStartRe.MatchString(raw) {
			inUp = true
			inDown = false
			continue
		}
		if !inUp || inDown {
			continue
		}
		if _, isAdded := added[lineNum]; !isAdded {
			continue
		}
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if codeMigDropSQLRe.MatchString(raw) || codeMigDropAPIRe.MatchString(raw) {
			findings = append(findings, model.Finding{
				RuleID:   "SQL_DESTRUCTIVE_DROP",
				Category: "prod-integrity",
				Severity: model.SevBlocker,
				File:     relPath,
				Line:     lineNum,
				Message:  "Destructive DROP/TRUNCATE operation in code migration up()/upgrade() block",
				FixHint:  "Ensure expand-and-contract rollout before dropping live schema objects in up(), or waive with `// loup:allow SQL_DESTRUCTIVE_DROP reason=\"...\"`.",
			})
		}
	}
	return findings
}

// detectRepoPostgres checks whether indexed repo files clearly import a Postgres driver (pgx/lib/pq/psycopg/asyncpg/pg).
func detectRepoPostgres(repoFiles []*astcore.FileFacts) bool {
	for _, f := range repoFiles {
		if f == nil {
			continue
		}
		for _, imp := range f.Imports {
			t := strings.ToLower(imp.Target)
			if strings.Contains(t, "pgx") || strings.Contains(t, "lib/pq") ||
				strings.Contains(t, "psycopg") || strings.Contains(t, "asyncpg") ||
				strings.Contains(t, "sqlx::postgres") || strings.Contains(t, "diesel::pg") ||
				t == "pg" || strings.HasPrefix(t, "pg/") {
				return true
			}
		}
	}
	return false
}
