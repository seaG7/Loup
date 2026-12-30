package digest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave36_Core3DigestParsers(t *testing.T) {
	// 1. Go 1.24+ test -json `ImportPath` build-fail / build-output
	goJSON := strings.Join([]string{
		`{"Action":"build-output","ImportPath":"example.com/app/internal/auth","Output":"internal/auth/token.go:42:5: undefined: verifySig\n"}`,
		`{"Action":"build-fail","ImportPath":"example.com/app/internal/auth"}`,
	}, "\n") + "\n"
	goBrief := ParseGoTestJSON([]byte(goJSON))
	if len(goBrief.Failures) != 1 || !strings.Contains(goBrief.Failures[0].Title, "example.com/app/internal/auth") {
		t.Fatalf("expected Go 1.24 ImportPath build-fail parsed, got %+v", goBrief.Failures)
	}

	// 2. tsc --pretty preserves code frame and `The expected type comes from...` across blank line!
	tscRaw := "src/api.ts:14:7 - error TS2322: Type 'string' is not assignable to type 'number'.\n\n" +
		"14   const id: number = rawId;\n" +
		"           ~~\n\n" +
		"  The expected type comes from property 'id' which is declared here on type 'User'\n"
	tscBrief := ParseRawLog([]byte(tscRaw))
	if len(tscBrief.Failures) != 1 {
		t.Fatalf("expected 1 tsc failure, got %+v", tscBrief.Failures)
	}
	if !strings.Contains(tscBrief.Failures[0].Details, "The expected type comes from") {
		t.Fatalf("expected tsc --pretty details to preserve root-cause continuation across blank line, got:\n%s", tscBrief.Failures[0].Details)
	}

	// 3. Vitest v2/v3 `FAIL  ` + Expected/Received diff + pnpm repro detection
	vitestDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(vitestDir, "pnpm-lock.yaml"), []byte("lockfileVersion: '9.0'\n"), 0o644)
	t.Chdir(vitestDir)
	vitestRaw := " FAIL  src/math.test.ts > add > adds negatives\n" +
		"AssertionError: expected -3 to be -2\n" +
		"- Expected\n+ Received\n- -2\n+ -3\n" +
		" ❯ src/math.test.ts:12:17\n"
	vBrief := ParseRawLog([]byte(vitestRaw))
	if len(vBrief.Failures) == 0 {
		t.Fatalf("expected Vitest FAIL parsed")
	}
	if !strings.Contains(vBrief.Failures[0].Details, "Expected") || !strings.Contains(vBrief.Failures[0].Details, "Received") {
		t.Fatalf("expected Vitest Expected/Received diff preserved, got:\n%s", vBrief.Failures[0].Details)
	}
	if !strings.Contains(vBrief.Failures[0].ReproCmd, "pnpm exec vitest") {
		t.Fatalf("expected pnpm exec vitest repro command, got %q", vBrief.Failures[0].ReproCmd)
	}

	// 4. Pytest `--tb=short` + `ERROR at setup of` repro normalization
	pytestRaw := "_____________ ERROR at setup of test_checkout_flow _____________\n" +
		"tests/test_checkout.py:18: in db_fixture\n" +
		"    raise RuntimeError('connection refused')\n" +
		"E   RuntimeError: connection refused\n"
	pyBrief := ParseRawLog([]byte(pytestRaw))
	if len(pyBrief.Failures) == 0 {
		t.Fatalf("expected pytest setup ERROR parsed")
	}
	if !strings.Contains(pyBrief.Failures[0].ReproCmd, "test_checkout_flow") || strings.Contains(pyBrief.Failures[0].ReproCmd, "ERROR at setup") {
		t.Fatalf("expected normalized pytest repro for ERROR at setup, got %q", pyBrief.Failures[0].ReproCmd)
	}

	// 5. Ruff 50-file `F401` collapses into 1 cluster via FailLintStyle path-prefix stripping!
	var ruffLines strings.Builder
	for i := range 50 {
		fmt.Fprintf(&ruffLines, "src/mod_%02d.py:1:8: F401 [*] `os` imported but unused\n", i)
	}
	ruffBrief := ParseRawLog([]byte(ruffLines.String()))
	if len(ruffBrief.Failures) != 1 {
		t.Fatalf("expected 50 identical Ruff F401 lint findings to collapse into 1 cluster, got %d: %+v", len(ruffBrief.Failures), ruffBrief.Failures)
	}
	if ruffBrief.Failures[0].Occurrences != 50 {
		t.Fatalf("expected Occurrences=50 on collapsed Ruff F401 cluster, got %d", ruffBrief.Failures[0].Occurrences)
	}
}

func TestWave36_StreamingWrapLogRecallAndSecretScrub(t *testing.T) {
	cacheDir := t.TempDir()
	fakeKey := "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretline1\nMIIEowIBAAKCAQEAsecretline2\n-----END RSA " + "PRIVATE KEY-----\n"
	var raw strings.Builder
	for i := 1; i <= 30; i++ {
		fmt.Fprintf(&raw, "line %02d normal output\n", i)
	}
	raw.WriteString("Error: TimeoutExceeded in payment gateway\n")
	raw.WriteString(fakeKey)
	for i := 35; i <= 60; i++ {
		fmt.Fprintf(&raw, "line %02d trailing output\n", i)
	}

	id, err := SaveWrapLogWithMeta(cacheDir, []string{"go", "test", "./..."}, []byte(raw.String()), 1)
	if err != nil || id == "" {
		t.Fatalf("SaveWrapLogWithMeta failed: id=%q err=%v", id, err)
	}

	// ListWrapLogs returns saved entry
	listed, err := ListWrapLogs(cacheDir)
	if err != nil || len(listed) != 1 || listed[0].ID != id {
		t.Fatalf("expected ListWrapLogs to return %q, got %+v err=%v", id, listed, err)
	}

	// Case-insensitive grep + context lines + secret scrubbing!
	recalled, err := RecallWrapLogWithContext(cacheDir, id, 0, 0, "(?i)timeoutexceeded", 1, 0, 12000)
	if err != nil {
		t.Fatalf("RecallWrapLogWithContext grep -i failed: %v", err)
	}
	if !strings.Contains(recalled, "TimeoutExceeded") {
		t.Fatalf("expected case-insensitive grep hit, got:\n%s", recalled)
	}
	if strings.Contains(recalled, "MIIEowIBAAKCAQEA") {
		t.Fatalf("PEM private key leaked through streaming ScrubLogSecrets:\n%s", recalled)
	}

	// Streaming --tail ring buffer
	tailOut, err := RecallWrapLogWithContext(cacheDir, id, 0, 0, "", 0, 3, 12000)
	if err != nil {
		t.Fatalf("RecallWrapLogWithContext --tail failed: %v", err)
	}
	if !strings.Contains(tailOut, "line 60 trailing output") || strings.Contains(tailOut, "line 01 normal output") {
		t.Fatalf("unexpected --tail output:\n%s", tailOut)
	}

	// MF-2: Co-located secret on PEM start/end lines MUST be scrubbed AND corrupt zstd MUST return an error!
	ghTok := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	colocated := "token=" + ghTok + " -----BEGIN RSA " + "PRIVATE KEY-----trailingKeyBytes\nbody\n-----END RSA " + "PRIVATE KEY----- after=" + ghTok + "\n"
	scrubbed := string(ScrubLogSecrets([]byte(colocated)))
	if strings.Contains(scrubbed, ghTok) || strings.Contains(scrubbed, "trailingKeyBytes") {
		t.Fatalf("co-located secret or PEM boundary payload leaked: %s", scrubbed)
	}
	corruptID := "deadbeef1234"
	_ = os.WriteFile(filepath.Join(cacheDir, wrapLogsDirName, corruptID+".log.zst"), []byte("not-valid-zstd-payload"), 0o600)
	if _, rErr := RecallWrapLogWithContext(cacheDir, corruptID, 0, 0, "", 0, 10, 1000); rErr == nil {
		t.Fatalf("expected error decompressing corrupt wrap log")
	}
}
