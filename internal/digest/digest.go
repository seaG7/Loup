package digest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

var (
	ansiRe      = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	ghTsRe      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z\s+`)
	infraRe      = regexp.MustCompile(`(?i)(ETIMEDOUT|ECONNRESET|502 Bad Gateway|503 Service Unavailable|rate limit exceeded|TLS handshake timeout|Killed\s*$|exit (code|status) 137|OOMKilled|signal: killed|out of memory|connection refused|context deadline exceeded)`)
	compileRe    = regexp.MustCompile(`(?i)(syntax error|undefined:|cannot use .* as|TS\d{4}:|error\[E\d{4}\]|ModuleNotFoundError|ImportError|cannot find package|no required module provides|unresolved import|mismatched types)`)
	failStartRe  = regexp.MustCompile(`(--- FAIL:|FAIL[\t ]+\S|\bFAILED\b|AssertionError|Expected:|Received:|got .* want|panic:|error\[E\d{4}\]|^\s*●\s+\S|^_{4,}\s+\S|^----\s+\S+.*stdout\s+----)`)
	blockSplitRe = regexp.MustCompile(`^(--- FAIL:|●\s+\S|FAILED\s+\S|____+\s+\S|----\s+\S+.*stdout\s+----)`)
	noiseLineRe = regexp.MustCompile(`(?i)^(\s*--- PASS:|\s*PASS\b|go: downloading |Downloading |npm warn |added \d+ packages|##\[endgroup\]|\s*ok\s+\S+\s+\d)`)
	ownerRepoRe = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)
	runIDRe     = regexp.MustCompile(`^\d+$`)
)

// FailureItem is a single structured failure preserving full assertion diffs and project stack frames.
type FailureItem struct {
	Source        string             `json:"source"`
	FailureClass  model.FailureClass `json:"failure_class"`
	Title         string             `json:"title"`
	Details       string             `json:"details"` // NEVER truncated to 120 chars! Preserves full diffs!
	Snippet       string             `json:"snippet,omitzero"`
	ReproCmd      string             `json:"repro_cmd,omitzero"`
	Occurrences   int                `json:"occurrences,omitzero"`
	RelatedTitles []string           `json:"related_titles,omitzero"`
}

// Brief is the LogDx-CI distilled Repair Brief.
type Brief struct {
	RawLines       int                        `json:"raw_lines"`
	OutLines       int                        `json:"out_lines"`
	FailureClasses map[model.FailureClass]int `json:"failure_classes"`
	Failures       []FailureItem              `json:"failures"`
	ToolFindings   []model.Finding            `json:"tool_findings,omitzero"`
}

// ParseRawLog runs the streaming Tier-B LogDx-CI Hybrid Anchor+Window parser over raw CI/test logs.
// Uses bufio.Scanner with 16 MB line buffer (zero 3x string copies), resets cleanly on job boundaries,
// and preserves full assertion diffs & project stack frames.
func ParseRawLog(raw []byte) *Brief {
	brief := &Brief{
		FailureClasses: make(map[model.FailureClass]int),
	}

	// Fixed 150-line ring buffer for OOM/crash tail fallback (zero 60-90 MB RAM retention on 32 MB logs!).
	const tailCap = 150
	tailRing := make([]string, tailCap)
	tailCount := 0
	var lastRunCmd string
	var currentBlock []string
	inFailure := false
	truncated := false
	blankStreak := 0

	flushBlock := func() {
		if len(currentBlock) == 0 {
			return
		}
		if truncated {
			currentBlock = append(currentBlock, "... (truncated at 120 lines — inspect full job log if needed)")
		}
		text := strings.Join(currentBlock, "\n")
		fc := classifyText(text)
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "raw-log",
			FailureClass: fc,
			Title:        strings.TrimSpace(currentBlock[0]),
			Details:      text,
			ReproCmd:     lastRunCmd,
		})
		brief.OutLines += len(currentBlock)
		currentBlock = nil
		inFailure = false
		truncated = false
		blankStreak = 0
	}

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		brief.RawLines++
		line := strings.TrimRight(sc.Text(), "\r")
		line = ansiRe.ReplaceAllString(line, "")
		line = ghTsRe.ReplaceAllString(line, "")

		// Multi-job boundary resets failure block and repro command cleanly!
		if strings.HasPrefix(line, "=== JOB: ") {
			flushBlock()
			lastRunCmd = ""
			continue
		}

		if cmd, ok := strings.CutPrefix(strings.TrimSpace(line), "##[group]Run "); ok {
			cmd = strings.TrimSpace(cmd)
			// Skip GitHub Actions meta-steps (e.g. actions/checkout@v4) from ReproCmd!
			if !strings.Contains(cmd, "@v") && !strings.HasPrefix(cmd, "actions/") {
				lastRunCmd = cmd
			}
			continue
		}
		if noiseLineRe.MatchString(line) {
			if inFailure {
				flushBlock()
			}
			continue
		}
		if isFrameworkNoiseFrame(line) {
			if inFailure && (len(currentBlock) == 0 || !strings.HasPrefix(currentBlock[len(currentBlock)-1], "  [...")) {
				currentBlock = append(currentBlock, "  [... framework/runtime frames collapsed]")
			}
			continue
		}
		tailRing[tailCount%tailCap] = line
		tailCount++

		if failStartRe.MatchString(line) || compileRe.MatchString(line) || infraRe.MatchString(line) ||
			integrityBlockRe.MatchString(line) || contractBreakRe.MatchString(line) || lintStyleRe.MatchString(line) {
			if inFailure && blockSplitRe.MatchString(strings.TrimSpace(line)) {
				flushBlock()
			}
			inFailure = true
			blankStreak = 0
			if len(currentBlock) < 120 {
				currentBlock = append(currentBlock, line)
			} else {
				truncated = true
			}
			continue
		}
		if inFailure {
			if strings.TrimSpace(line) == "" {
				blankStreak++
				if blankStreak >= 2 {
					flushBlock()
					continue
				}
			} else {
				blankStreak = 0
			}
			if len(currentBlock) < 120 {
				currentBlock = append(currentBlock, line)
			} else {
				truncated = true
			}
		}
	}
	flushBlock()
	if err := sc.Err(); err != nil {
		brief.FailureClasses[model.FailInfraFlaky]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "raw-log",
			FailureClass: model.FailInfraFlaky,
			Title:        "Log scanner error (truncated line >16 MB)",
			Details:      err.Error(),
		})
	}

	// OOM / Crash Fallback (exit 137 / SIGSEGV without summary): emit last <=150 clean lines ONLY if log shows failure/crash!
	if len(brief.Failures) == 0 && tailCount > 0 {
		n := min(tailCount, tailCap)
		tail := make([]string, 0, n)
		startIdx := 0
		if tailCount > tailCap {
			startIdx = tailCount % tailCap
		}
		for i := range n {
			tail = append(tail, tailRing[(startIdx+i)%tailCap])
		}
		text := strings.Join(tail, "\n")
		if looksLikeUnstructuredFailure(text) {
			fc := classifyText(text)
			brief.FailureClasses[fc]++
			brief.Failures = append(brief.Failures, FailureItem{
				Source:       "tail-fallback",
				FailureClass: fc,
				Title:        "Crash / OOM / unstructured failure (last lines preserved)",
				Details:      text,
				ReproCmd:     lastRunCmd,
			})
			brief.OutLines += len(tail)
		}
	}
	brief.ClusterFailures()
	return brief
}

func looksLikeUnstructuredFailure(s string) bool {
	l := strings.ToLower(s)
	for _, kw := range []string{"error", "fail", "panic", "fatal", "killed", "oom", "sigsegv", "exit code", "exit status", "exception", "traceback", "segfault"} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

type junitFail struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

type junitCase struct {
	Classname string     `xml:"classname,attr"`
	Name      string     `xml:"name,attr"`
	Failure   *junitFail `xml:"failure"`
	Error     *junitFail `xml:"error"`
}

type junitSuite struct {
	Suites []junitSuite `xml:"testsuite"` // supports nested <testsuite> (Vitest/Jest/JUnit5)!
	Cases  []junitCase  `xml:"testcase"`
}

// ParseJUnitXML parses Tier-A JUnit XML reports recursively with zero interleaving.
func ParseJUnitXML(raw []byte) (*Brief, error) {
	var root junitSuite
	if err := xml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse junit xml: %w", err)
	}
	var allCases []junitCase
	var collect func(s junitSuite)
	collect = func(s junitSuite) {
		allCases = append(allCases, s.Cases...)
		for _, sub := range s.Suites {
			collect(sub)
		}
	}
	collect(root)

	brief := &Brief{
		RawLines:       bytes.Count(raw, []byte("\n")) + 1,
		FailureClasses: make(map[model.FailureClass]int),
	}
	for _, tc := range allCases {
		f := tc.Failure
		if f == nil {
			f = tc.Error
		}
		if f == nil {
			continue
		}
		details := strings.TrimSpace(f.Message + "\n" + strings.TrimSpace(f.Text))
		fc := classifyText(details)
		if fc == model.FailLintStyle {
			fc = model.FailTestAssertion
		}
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "junit",
			FailureClass: fc,
			Title:        strings.TrimSpace(tc.Classname + "::" + tc.Name),
			Details:      details,
		})
		brief.OutLines += strings.Count(details, "\n") + 2
	}
	brief.ClusterFailures()
	return brief, nil
}

// ParseGoTestJSON parses Tier-A `go test -json` streams deterministically, including build-fail and package panics.
func ParseGoTestJSON(raw []byte) *Brief {
	type goEvent struct {
		Action  string `json:"Action"`
		Package string `json:"Package"`
		Test    string `json:"Test"`
		Output  string `json:"Output"`
	}
	brief := &Brief{
		RawLines:       bytes.Count(raw, []byte("\n")) + 1,
		FailureClasses: make(map[model.FailureClass]int),
	}
	logsByKey := make(map[string][]string)
	failedKeys := make(map[string]bool)

	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		var ev goEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		target := ev.Test
		if target == "" {
			target = "(package)"
		}
		key := ev.Package + "::" + target
		switch ev.Action {
		case "output", "build-output":
			logsByKey[key] = append(logsByKey[key], strings.TrimRight(ev.Output, "\r\n"))
		case "fail", "build-fail":
			if ev.Test != "" || ev.Action == "build-fail" || len(logsByKey[key]) > 0 {
				failedKeys[key] = true
			}
		}
	}

	// Deduplicate Go parent/subtest noise AND redundant `pkg::(package)` summary rows when a test in pkg already failed!
	pkgHasFailedTest := make(map[string]bool)
	for key := range failedKeys {
		pkg, testName, _ := strings.Cut(key, "::")
		if testName != "(package)" {
			pkgHasFailedTest[pkg] = true
		}
		if testName == "(package)" || !strings.Contains(testName, "/") {
			continue
		}
		parent := testName
		for idx := strings.LastIndexByte(parent, '/'); idx > 0; idx = strings.LastIndexByte(parent, '/') {
			parent = parent[:idx]
			pKey := pkg + "::" + parent
			if failedKeys[pKey] && !goParentHasUniqueError(logsByKey[pKey]) {
				delete(failedKeys, pKey)
			}
		}
	}
	for pkg := range pkgHasFailedTest {
		pKey := pkg + "::(package)"
		if failedKeys[pKey] && !goPkgHasUniqueError(logsByKey[pKey]) {
			delete(failedKeys, pKey)
		}
	}

	// Deterministic ordering via Go 1.23+ slices.Sorted(maps.Keys(...))!
	for _, key := range slices.Sorted(maps.Keys(failedKeys)) {
		pkg, testName, _ := strings.Cut(key, "::")
		details := strings.Join(logsByKey[key], "\n")
		fc := classifyText(details)
		repro := fmt.Sprintf("go test %s", pkg)
		if testName != "(package)" {
			repro = fmt.Sprintf("go test %s -run '%s'", pkg, escapeGoSubtestRegex(testName))
		}
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "go-test-json",
			FailureClass: fc,
			Title:        key,
			Details:      details,
			ReproCmd:     repro,
		})
		brief.OutLines += len(logsByKey[key]) + 1
	}
	brief.ClusterFailures()
	return brief
}

func goParentHasUniqueError(lines []string) bool {
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "=== RUN") || strings.HasPrefix(t, "=== PAUSE") ||
			strings.HasPrefix(t, "=== CONT") || strings.HasPrefix(t, "=== NAME") ||
			strings.HasPrefix(t, "--- FAIL:") || strings.HasPrefix(t, "--- PASS:") ||
			strings.HasPrefix(t, "--- SKIP:") {
			continue
		}
		return true
	}
	return false
}

func goPkgHasUniqueError(lines []string) bool {
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || t == "FAIL" || strings.HasPrefix(t, "FAIL\t") || strings.HasPrefix(t, "FAIL ") ||
			strings.HasPrefix(t, "exit status ") || strings.HasPrefix(t, "PASS") {
			continue
		}
		return true
	}
	return false
}

// escapeGoSubtestRegex wraps each `/` segment in `^...$` so `-run` matches the exact subtest!
func escapeGoSubtestRegex(testName string) string {
	parts := strings.Split(testName, "/")
	for i, p := range parts {
		parts[i] = "^" + regexp.QuoteMeta(strings.ReplaceAll(p, "'", "")) + "$"
	}
	return strings.Join(parts, "/")
}

// FetchFailedGitHubRunLogs fetches failed job logs directly via GitHub REST API (16 MB/job, 32 MB total cap).
func FetchFailedGitHubRunLogs(ctx context.Context, ownerRepo, runID, token string, offline bool) ([]byte, error) {
	if offline {
		return nil, errors.New("network egress disabled (offline mode / LOUP_OFFLINE=1)")
	}
	if !ownerRepoRe.MatchString(ownerRepo) {
		return nil, fmt.Errorf("invalid owner/repo %q", ownerRepo)
	}
	if !runIDRe.MatchString(runID) {
		return nil, fmt.Errorf("invalid run ID %q", runID)
	}

	client := &http.Client{Timeout: 20 * time.Second}
	jobsURL := fmt.Sprintf("https://api.github.com/repos/%s/actions/runs/%s/jobs?per_page=100", ownerRepo, runID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jobsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch github jobs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github jobs API returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Jobs []struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			Conclusion string `json:"conclusion"`
		} `json:"jobs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}

	const maxTotalBytes = 32 * 1024 * 1024
	var combined bytes.Buffer
	var fetchErrs []error
	for _, job := range payload.Jobs {
		if job.Conclusion != "failure" && job.Conclusion != "timed_out" {
			continue
		}
		if combined.Len() >= maxTotalBytes {
			break
		}
		logBytes, err := fetchSingleJobLog(ctx, client, ownerRepo, job.ID, token)
		if err != nil {
			fetchErrs = append(fetchErrs, fmt.Errorf("job %s: %w", job.Name, err))
			continue
		}
		fmt.Fprintf(&combined, "=== JOB: %s ===\n", job.Name)
		remaining := maxTotalBytes - combined.Len()
		if remaining <= 0 {
			break
		}
		if len(logBytes) > remaining {
			logBytes = logBytes[:remaining]
		}
		combined.Write(logBytes)
		combined.WriteByte('\n')
	}
	if combined.Len() == 0 && len(fetchErrs) > 0 {
		return nil, errors.Join(fetchErrs...)
	}
	return combined.Bytes(), nil
}

func fetchSingleJobLog(ctx context.Context, client *http.Client, ownerRepo string, jobID int64, token string) ([]byte, error) {
	logURL := fmt.Sprintf("https://api.github.com/repos/%s/actions/jobs/%d/logs", ownerRepo, jobID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, logURL, nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
}

// FormatText renders the LogDx-CI Repair Brief cleanly within the default 3000-token budget.
func (b *Brief) FormatText() string {
	return b.FormatTextWithBudget(3000)
}

func isFrameworkNoiseFrame(line string) bool {
	l := strings.ToLower(line)
	return strings.Contains(l, "/node_modules/") || strings.Contains(l, `\node_modules\`) ||
		strings.Contains(l, "/site-packages/") || strings.Contains(l, "runtime/panic.go:") ||
		strings.Contains(l, "testing/testing.go:")
}
