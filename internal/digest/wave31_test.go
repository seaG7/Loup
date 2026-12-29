package digest

import (
	"strings"
	"testing"
)

func TestWave31_P0C4_Core3DigestParsersAndTrivyAndTailLogs(t *testing.T) {
	// 1. pyright / basedpyright
	pyrightLog := []byte("  src/auth.py:12:5 - error: Type \"int\" is not assignable to \"str\" (reportAssignmentType)\n1 error, 0 warnings\n")
	bPy := ParseRawLog(pyrightLog)
	if len(bPy.Failures) == 0 {
		t.Fatalf("expected pyright error parsed, got 0 failures")
	}

	// 2. biome check default CLI + 5-letter Ruff code
	lintLog := []byte("src/app.ts:10:3 lint/style/useConst\n  This let declares a variable that is only assigned once.\napp/worker.py:4:1: ASYNC100 Missing await\n")
	bLint := ParseRawLog(lintLog)
	if len(bLint.Failures) < 2 {
		t.Fatalf("expected both biome check and 5-letter Ruff ASYNC100 parsed, got %+v", bLint.Failures)
	}

	// 3. Jest `FAIL` + `describe` + `✕` (U+2715) dedup + single-test repro synthesis (timing suffix stripped!)
	jestLog := []byte("FAIL  src/calc.test.ts\n  Calculator\n    ✕ adds numbers (5 ms)\n      Expected: 3\n      Received: 4\n")
	bJest := ParseRawLog(jestLog)
	if len(bJest.Failures) != 1 || !strings.Contains(bJest.Failures[0].ReproCmd, "src/calc.test.ts") || strings.Contains(bJest.Failures[0].ReproCmd, "5 ms") {
		t.Fatalf("expected 1 deduped Jest failure with clean -t repro (no timing), got %+v", bJest.Failures)
	}

	// 4. Trivy JSON ingest (Vulnerabilities + Secrets singular DedupDomain + auto-sniff + traversal reject)
	trivyJSON := []byte(`{"SchemaVersion":2,"Results":[{"Target":"go.mod","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"foo","InstalledVersion":"1.0.0","FixedVersion":"1.0.1","Severity":"HIGH","Title":"Test vuln"}]},{"Target":"src/cfg.go","Secrets":[{"RuleID":"aws-key","Title":"AWS Key","Severity":"CRITICAL","StartLine":9}]},{"Target":"../../etc/passwd","Secrets":[{"RuleID":"evil","Title":"Escape","Severity":"CRITICAL","StartLine":1}]}]}`)
	trivyFs, err := DetectAndParseExternal("auto", trivyJSON, t.TempDir())
	if err != nil || len(trivyFs) != 2 || trivyFs[0].RuleID != "TRIVY:CVE-2026-0001" || trivyFs[1].DedupDomain != "secret" {
		t.Fatalf("expected 2 Trivy findings (traversal skipped, secret singular domain), err=%v fs=%+v", err, trivyFs)
	}

	// 5. docker logs tail-preserving compaction + oversized final line clipping
	bigTail := []string{"2026-12-29T10:00:01Z INFO start", strings.Repeat("Z", 5000)}
	clipped := capCompactOutputKeepTail(bigTail, 800)
	if len(clipped) > 850 {
		t.Fatalf("expected oversized final line to be clipped to budget, got len=%d", len(clipped))
	}
	var sb strings.Builder
	sb.WriteString("2026-12-29T10:00:01Z INFO server started\n")
	for i := range 200 {
		sb.WriteString("2026-12-29T10:00:02Z DEBUG heartbeat tick\n")
		if i%2 == 0 {
			sb.WriteString("2026-12-29T10:00:03Z INFO request line " + strings.Repeat("x", 40) + "\n")
		}
	}
	sb.WriteString("2026-12-29T10:05:00Z FATAL panic: nil pointer dereference at worker.go:99\n")
	compact, used := CompactStream([]string{"docker", "logs", "api"}, []byte(sb.String()), 250, nil)
	if !used || !strings.Contains(compact, "FATAL panic: nil pointer dereference") {
		t.Fatalf("expected docker logs compaction to preserve crash TAIL, got used=%v compact=%s", used, compact)
	}

	// 6. RecallWrapLogWithContext (`-C 1`) + adjacent matches get `:` + LatestWrapLogID
	tmp := t.TempDir()
	logID, err := SaveWrapLogWithMeta(tmp, []string{"pytest"}, []byte("line1\nline2\nBOOM_1\nBOOM_2\nline5\n"), 1)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := LatestWrapLogID(tmp)
	if err != nil || latest != logID {
		t.Fatalf("expected latest=%s, got %s err=%v", logID, latest, err)
	}
	recalled, err := RecallWrapLogWithContext(tmp, logID, 0, 0, "BOOM_", 1, 80, 4000)
	if err != nil || !strings.Contains(recalled, "2- line2") || !strings.Contains(recalled, "3: BOOM_1") || !strings.Contains(recalled, "4: BOOM_2") || !strings.Contains(recalled, "5- line5") {
		t.Fatalf("expected -C 1 grep context with `:` on adjacent matches, got %q err=%v", recalled, err)
	}
}
