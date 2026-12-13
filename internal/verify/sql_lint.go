package verify

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

var (
	sqlDownSectionRe   = regexp.MustCompile(`(?i)^\s*--\s*(?:\+goose\s+down|migrate:down|down\b|revert\b)`)
	sqlUndoMigrationRe = regexp.MustCompile(`(?i)^u\d+__.*\.sql$`)
	sqlCreateTableRe   = regexp.MustCompile(`(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlDropTableRe     = regexp.MustCompile(`(?i)\bdrop\s+table\s+(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlAlterDropColRe  = regexp.MustCompile(`(?i)\balter\s+table\s+(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)[\s\S]*?\bdrop\s+(?:column\s+)?(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlAlterNotNullRe  = regexp.MustCompile(`(?i)\balter\s+table\s+(?:if\s+exists\s+)?([a-zA-Z0-9_."` + "`" + `]+)[\s\S]*?\badd\s+(?:column\s+)?[\s\S]*?\bnot\s+null\b`)
	sqlDefaultRe       = regexp.MustCompile(`(?i)\bdefault\b`)
	sqlCreateIndexRe   = regexp.MustCompile(`(?i)\bcreate\s+(?:unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:[a-zA-Z0-9_."` + "`" + `]+\s+)?on\s+(?:only\s+)?([a-zA-Z0-9_."` + "`" + `]+)`)
	sqlPostgresHintRe  = regexp.MustCompile(`(?i)\b(timestamptz|jsonb|serial|bigserial|pg_trgm|using\s+gin|using\s+gist|::\w+)\b`)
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
	relPath = strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/")
	l := strings.ToLower(relPath)
	if !strings.HasSuffix(l, ".sql") || isRollbackSQLPath(l) || len(headBytes) == 0 {
		return nil
	}

	headNorm := strings.ReplaceAll(string(headBytes), "\r\n", "\n")
	baseNorm := strings.ReplaceAll(string(baseBytes), "\r\n", "\n")
	added := diffAddedLines(baseNorm, headNorm)
	if len(added) == 0 {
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
	var findings []model.Finding

	stmtHasAddedLine := func(st sqlStatement) bool {
		for ln := st.startLine; ln <= st.endLine; ln++ {
			if _, ok := added[ln]; ok {
				return true
			}
		}
		return false
	}

	for _, st := range stmts {
		if m := sqlCreateTableRe.FindStringSubmatch(st.text); len(m) >= 2 {
			createdTables[cleanSQLIdent(m[1])] = true
		}
		if !stmtHasAddedLine(st) {
			continue
		}

		// 1. SQL_DESTRUCTIVE_DROP (Blocker, waivable via // loup:allow or LOUP_ALLOW_ONCE)
		if m := sqlDropTableRe.FindStringSubmatch(st.text); len(m) >= 2 {
			tbl := cleanSQLIdent(m[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: model.SevBlocker,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Destructive SQL DROP TABLE %q in up-migration", tbl),
					FixHint:  "Ensure expand-and-contract rollout before dropping live schema objects, or waive if intentional.",
				})
			}
		} else if m := sqlAlterDropColRe.FindStringSubmatch(st.text); len(m) >= 3 {
			tbl := cleanSQLIdent(m[1])
			if !createdTables[tbl] {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_DESTRUCTIVE_DROP",
					Category: "prod-integrity",
					Severity: model.SevBlocker,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("Destructive ALTER TABLE %q DROP COLUMN %q in up-migration", tbl, cleanSQLIdent(m[2])),
					FixHint:  "Stop reading the column in deployed code first before dropping it.",
				})
			}
		}

		// 2. SQL_UNSAFE_NOT_NULL (multi-line aware! Checks `\bdefault\b` across the full statement!)
		if m := sqlAlterNotNullRe.FindStringSubmatch(st.text); len(m) >= 2 {
			tbl := cleanSQLIdent(m[1])
			if !createdTables[tbl] && !sqlDefaultRe.MatchString(st.text) {
				findings = append(findings, model.Finding{
					RuleID:   "SQL_UNSAFE_NOT_NULL",
					Category: "prod-integrity",
					Severity: model.SevBlocker,
					File:     relPath,
					Line:     st.startLine,
					Message:  fmt.Sprintf("ALTER TABLE %q adds NOT NULL column without DEFAULT (fails on non-empty tables)", tbl),
					FixHint:  "Add a DEFAULT value or add nullable -> backfill -> SET NOT NULL.",
				})
			}
		}

		// 3. SQL_LOCKING_INDEX (Advisory, ONLY when Postgres dialect is confirmed!)
		if isPostgres {
			if m := sqlCreateIndexRe.FindStringSubmatch(st.text); len(m) >= 2 {
				tbl := cleanSQLIdent(m[1])
				if !createdTables[tbl] && !strings.Contains(strings.ToLower(st.text), "concurrently") {
					findings = append(findings, model.Finding{
						RuleID:   "SQL_LOCKING_INDEX",
						Category: "prod-integrity",
						Severity: model.SevAdvisory,
						File:     relPath,
						Line:     st.startLine,
						Message:  fmt.Sprintf("CREATE INDEX on existing Postgres table %q without CONCURRENTLY blocks writes", tbl),
						FixHint:  "Use CREATE INDEX CONCURRENTLY (note: requires running outside an explicit transaction block, e.g. `-- +goose NO TRANSACTION`).",
					})
				}
			}
		}
	}
	return findings
}

// parseUpSQLStatements splits up-migration SQL into `;`-delimited statements with `--` comments,
// `/* ... */` block comments, and `'...'` string literals masked out (stopping at `-- +goose Down` / `-- migrate:down`).
func parseUpSQLStatements(src string) []sqlStatement {
	lines := strings.Split(src, "\n")
	var stmts []sqlStatement
	var cur strings.Builder
	curStart := 0
	inBlockComment := false
	inSingleQuote := false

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
		if !inBlockComment && !inSingleQuote && sqlDownSectionRe.MatchString(line) {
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

func cleanSQLIdent(s string) string {
	s = strings.Trim(strings.TrimSpace(s), "\"`'")
	if idx := strings.LastIndexByte(s, '.'); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(strings.Trim(s, "\"`'"))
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
