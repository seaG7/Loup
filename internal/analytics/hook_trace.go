package analytics

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/model"
)

const (
	// HookTraceFileName stores ultra-lightweight 1-line TSV hook invocation traces
	// (`<unix_ts>\t<phase>\t<agent>\t<outcome>\t<dur_us>[\t<reason>]\n`) with zero JSON encoding or lock contention.
	HookTraceFileName   = "hook-trace.tsv"
	StatsWindowFileName = "stats-window.json"
	maxHookTraceBytes   = 512 * 1024
	keepHookTraceLines  = 4000
)

var (
	piiPathExtendedRe = model.NewLazyRegexp(`(?i)(/Users/[^/\s]+/|/home/[^/\s]+/|/root/|/mnt/[a-z]/Users/[^/\s]+/|[A-Z]:[/\\]Users[/\\][^/\\\s]+[/\\])`)
	uriCredsRe        = model.NewLazyRegexp(`(://)[^:@\s/]+:[^@\s/]+(@)`)
	cliSecretFlagRe   = model.NewLazyRegexp(`(?i)(--?(?:token|secret|password|passwd|pwd|api[-_]?key|auth(?:orization)?|client[-_]?secret|access[-_]?key)\s*[= ]\s*)(?:"[^"]*"|'[^']*'|\S+)`)
	envSecretAssignRe = model.NewLazyRegexp(`(?i)\b([A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|PWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?SECRET|AUTH(?:_?TOKEN)?|CREDENTIAL|DATABASE_URL|CONN(?:ECTION)?_?STR(?:ING)?)|[A-Za-z0-9_]+_KEY|password|token|secret|passwd)\s*=\s*(?:"[^"]*"|'[^']*'|\S+)`)
	bearerSecretRe    = model.NewLazyRegexp(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	knownTokenRe      = model.NewLazyRegexp(`\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b`)
)

// ScrubPII redacts user home directories across POSIX, macOS, WSL, and Windows paths.
func ScrubPII(s string) string {
	if s == "" || (!strings.ContainsRune(s, '/') && !strings.ContainsRune(s, '\\')) {
		return s
	}
	return piiPathExtendedRe.ReplaceAllString(s, "<home>/")
}

// ScrubCmdText redacts home directories AND inline CLI secrets/credentials/tokens before writing to runs.jsonl or exports.
func ScrubCmdText(s string) string {
	if s == "" {
		return ""
	}
	// Fast-path skip regex compilation for short safe telemetry strings like "hook:pre", "ctx_symbol", "go test"!
	if len(s) <= 256 && !mayContainScrubbableSecretOrPath(s) {
		return s
	}
	s = ScrubPII(s)
	if strings.Contains(s, "://") && strings.ContainsRune(s, '@') {
		s = uriCredsRe.ReplaceAllString(s, "${1}<redacted>${2}")
	}
	if strings.ContainsRune(s, '-') {
		s = cliSecretFlagRe.ReplaceAllString(s, "${1}<redacted>")
	}
	if strings.ContainsRune(s, '=') {
		s = envSecretAssignRe.ReplaceAllString(s, "${1}=<redacted>")
	}
	if strings.Contains(strings.ToLower(s), "bearer ") {
		s = bearerSecretRe.ReplaceAllString(s, "${1}<redacted>")
	}
	if strings.ContainsAny(s, "_-.") || strings.Contains(s, "AKIA") || strings.Contains(s, "AIza") || strings.Contains(s, "eyJ") {
		s = knownTokenRe.ReplaceAllString(s, "<redacted>")
	}
	if len(s) > 256 {
		s = s[:253] + "..."
	}
	return s
}

func mayContainScrubbableSecretOrPath(s string) bool {
	if strings.ContainsAny(s, `/\@-_=.`) {
		return true
	}
	if strings.Contains(s, "AKIA") || strings.Contains(s, "AIza") || strings.Contains(s, "eyJ") || strings.Contains(strings.ToLower(s), "bearer ") {
		return true
	}
	return false
}

// ScrubRunEvent sanitizes all user-facing string fields in a CommitRunEvent in place.
func ScrubRunEvent(ev *model.CommitRunEvent) {
	if ev == nil {
		return
	}
	ev.Branch = ScrubPII(ev.Branch)
	ev.CmdClass = ScrubCmdText(ev.CmdClass)
	ev.CmdTarget = ScrubCmdText(ev.CmdTarget)
	ev.RecallOf = ScrubCmdText(ev.RecallOf)
	ev.Stage = strings.ToLower(strings.TrimSpace(ev.Stage))
	ev.Agent = strings.ToLower(strings.TrimSpace(ev.Agent))
}

// RunEventDedupKey returns the single canonical deduplication key shared by MergeRunFiles and loadRepoRunEvents.
func RunEventDedupKey(ev model.CommitRunEvent) string {
	return fmt.Sprintf("%d|%s|%s|%s|%s|%t|%d|%d|%d|%d",
		ev.Timestamp.UTC().UnixNano(),
		ScrubPII(ev.Branch),
		ev.CommitSHA,
		ev.Source,
		ScrubCmdText(ev.CmdClass),
		ev.Passed,
		ev.TokensSavedEst,
		ev.TokensInjectedEst,
		ev.HookBlocked,
		ev.AutofixesApplied,
	)
}

// FilterEventsSince returns events with Timestamp >= since (returns all events when since.IsZero()).
func FilterEventsSince(events []model.CommitRunEvent, since time.Time) []model.CommitRunEvent {
	if since.IsZero() || len(events) == 0 {
		return events
	}
	out := make([]model.CommitRunEvent, 0, len(events))
	for _, ev := range events {
		if !ev.Timestamp.IsZero() && !ev.Timestamp.Before(since) {
			out = append(out, ev)
		}
	}
	return out
}

// StatsWindow persists the active soft-reset timestamp for `loup stats --reset-window`
// without deleting any historical events from runs.jsonl or hook-trace.tsv.
type StatsWindow struct {
	SchemaVersion int       `json:"schema_version"`
	ResetAt       time.Time `json:"reset_at"`
	Reason        string    `json:"reason,omitempty"`
}

// SaveStatsWindow atomically writes `<cacheDir>/stats-window.json`.
func SaveStatsWindow(cacheDir string, resetAt time.Time, reason string) error {
	if cacheDir == "" {
		return nil
	}
	if resetAt.IsZero() {
		resetAt = time.Now().UTC()
	}
	payload, err := json.MarshalIndent(StatsWindow{
		SchemaVersion: 1,
		ResetAt:       resetAt.UTC(),
		Reason:        strings.TrimSpace(reason),
	}, "", "  ")
	if err != nil {
		return err
	}
	return model.AtomicWriteFile(filepath.Join(cacheDir, StatsWindowFileName), append(payload, '\n'), 0o644)
}

// LoadStatsWindow loads `<cacheDir>/stats-window.json` if present and valid.
func LoadStatsWindow(cacheDir string) (StatsWindow, bool) {
	if cacheDir == "" {
		return StatsWindow{}, false
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, StatsWindowFileName))
	if err != nil || len(raw) == 0 {
		return StatsWindow{}, false
	}
	var w StatsWindow
	if json.Unmarshal(raw, &w) != nil || w.ResetAt.IsZero() {
		return StatsWindow{}, false
	}
	return w, true
}

// FilterEventsByDays returns events with Timestamp >= now - days*24h (returns all events when days <= 0).
func FilterEventsByDays(events []model.CommitRunEvent, days int, now time.Time) []model.CommitRunEvent {
	if days <= 0 || len(events) == 0 {
		return events
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return FilterEventsSince(events, now.AddDate(0, 0, -days))
}

// HookPhaseStats summarizes exact invocation counts & microsecond-accurate latency percentiles for one hook phase.
type HookPhaseStats struct {
	Phase     string `json:"phase"`
	Calls     int    `json:"calls"`
	NoOp      int    `json:"noop,omitzero"`
	JIT       int    `json:"jit,omitzero"`
	AutoWrap  int    `json:"autowrap,omitzero"`
	Blocked   int    `json:"blocked,omitzero"`
	LoopBreak int    `json:"loopbreak,omitzero"`
	Restore   int    `json:"restore,omitzero"`
	Snapshot  int    `json:"snapshot,omitzero"`
	Timeout   int    `json:"timeout,omitzero"`
	P50Ms     int    `json:"p50_ms"`
	P95Ms     int    `json:"p95_ms"`
	P50Us     int    `json:"p50_us,omitzero"`
	P95Us     int    `json:"p95_us,omitzero"`
}

// HookTraceSummary aggregates all hook invocations from hook-trace.tsv (including silent no-op hooks!).
type HookTraceSummary struct {
	TotalCalls     int              `json:"total_calls"`
	NoOpCalls      int              `json:"noop_calls,omitzero"`
	AutoWraps      int              `json:"autowraps,omitzero"`
	Restores       int              `json:"restores,omitzero"`
	Timeouts       int              `json:"timeouts,omitzero"`
	ByPhase        []HookPhaseStats `json:"by_phase,omitzero"`
	ByAgent        map[string]int   `json:"by_agent,omitzero"`
	TimeoutReasons map[string]int   `json:"timeout_reasons,omitzero"`
	SlowReasons    map[string]int   `json:"slow_reasons,omitzero"`
	OverallP50     int              `json:"overall_p50_ms"`
	OverallP95     int              `json:"overall_p95_ms"`
	PreCalls       int              `json:"pre_calls,omitzero"`
	PreP95Ms       int              `json:"pre_p95_ms,omitzero"`
	StopCalls      int              `json:"stop_calls,omitzero"`
	StopTimeouts   int              `json:"stop_timeouts,omitzero"`
	StopP95Ms      int              `json:"stop_p95_ms,omitzero"`
	TotalWallUs    int64            `json:"total_wall_us,omitzero"`
}

// AppendHookTrace appends a ~35-byte TSV line via atomic O_APPEND (<0.15ms, zero JSON, zero lock, zero rotation on hot path!).
func AppendHookTrace(cacheDir, phase, agent, outcome string, durUs int) {
	AppendHookTraceWithReason(cacheDir, phase, agent, outcome, "", durUs)
}

// AppendHookTraceWithReason appends an optional 6th `<reason>` column (e.g. `clean`, `dirty:3`, `timeout:diff`)
// while remaining 100% backwards-compatible with 5-column historical hook-trace.tsv rows.
func AppendHookTraceWithReason(cacheDir, phase, agent, outcome, reason string, durUs int) {
	if cacheDir == "" || phase == "" {
		return
	}
	if durUs < 1 {
		durUs = 1
	}
	cleanField := func(s string) string {
		s = strings.TrimSpace(strings.ToLower(s))
		s = strings.NewReplacer("\t", "_", "\n", "_", "\r", "_").Replace(s)
		if s == "" {
			return "-"
		}
		return s
	}
	var line string
	if cleanR := strings.TrimSpace(reason); cleanR != "" {
		line = fmt.Sprintf("%d\t%s\t%s\t%s\t%d\t%s\n",
			time.Now().UTC().Unix(),
			cleanField(phase),
			cleanField(agent),
			cleanField(outcome),
			durUs,
			cleanField(cleanR),
		)
	} else {
		line = fmt.Sprintf("%d\t%s\t%s\t%s\t%d\n",
			time.Now().UTC().Unix(),
			cleanField(phase),
			cleanField(agent),
			cleanField(outcome),
			durUs,
		)
	}
	tracePath := filepath.Join(cacheDir, HookTraceFileName)
	f, err := os.OpenFile(tracePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		if os.MkdirAll(cacheDir, 0o755) != nil {
			return
		}
		f, err = os.OpenFile(tracePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return
		}
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

// DefaultStopP95BudgetMs returns the scale-aware Stop hook p95 latency budget aligned with North Star §7
// (<= 150ms standard, <= 300ms large repo across all platforms so Windows slowness is surfaced honestly).
func DefaultStopP95BudgetMs(_ string, largeRepo bool) int {
	if largeRepo {
		return 300
	}
	return 150
}

func ceilUsToMs(us int) int {
	if us <= 0 {
		return 0
	}
	return (us + 999) / 1000
}

type hookPhaseAcc struct {
	st   HookPhaseStats
	durs []int
}

func finalizeHookTraceSummary(sum HookTraceSummary, allDurs []int, byPhase map[string]*hookPhaseAcc, byAgent map[string]int) HookTraceSummary {
	if len(allDurs) > 0 {
		slices.Sort(allDurs)
		sum.OverallP50 = ceilUsToMs(allDurs[(len(allDurs)-1)*50/100])
		sum.OverallP95 = ceilUsToMs(allDurs[(len(allDurs)-1)*95/100])
	}
	if len(byAgent) > 0 {
		sum.ByAgent = byAgent
	}
	phaseOrder := map[string]int{"pre": 1, "post": 2, "stop": 3, "pre-compact": 4, "session-start": 5, "subagent-stop": 6}
	rows := make([]HookPhaseStats, 0, len(byPhase))
	for _, pa := range byPhase {
		slices.Sort(pa.durs)
		p50Us := pa.durs[(len(pa.durs)-1)*50/100]
		p95Us := pa.durs[(len(pa.durs)-1)*95/100]
		pa.st.P50Us = p50Us
		pa.st.P95Us = p95Us
		pa.st.P50Ms = ceilUsToMs(p50Us)
		pa.st.P95Ms = ceilUsToMs(p95Us)
		if pa.st.Phase == "pre" {
			sum.PreCalls = pa.st.Calls
			sum.PreP95Ms = pa.st.P95Ms
		}
		if pa.st.Phase == "stop" {
			sum.StopCalls = pa.st.Calls
			sum.StopTimeouts = pa.st.Timeout
			sum.StopP95Ms = pa.st.P95Ms
		}
		rows = append(rows, pa.st)
	}
	slices.SortFunc(rows, func(a, b HookPhaseStats) int {
		oa, ob := phaseOrder[a.Phase], phaseOrder[b.Phase]
		if oa == 0 {
			oa = 99
		}
		if ob == 0 {
			ob = 99
		}
		if c := cmp.Compare(oa, ob); c != 0 {
			return c
		}
		return cmp.Compare(a.Phase, b.Phase)
	})
	sum.ByPhase = rows
	return sum
}

func recordTraceReason(sum *HookTraceSummary, phase, outcome, reason string, durUs int) {
	r := strings.TrimSpace(reason)
	if r == "" || r == "-" {
		return
	}
	if outcome == "timeout" {
		if sum.TimeoutReasons == nil {
			sum.TimeoutReasons = make(map[string]int)
		}
		sum.TimeoutReasons[r]++
		return
	}
	slow := (phase == "pre" && durUs >= 20000) ||
		(phase == "stop" && durUs >= 150000) ||
		(phase != "pre" && phase != "stop" && durUs >= 50000)
	if slow {
		if sum.SlowReasons == nil {
			sum.SlowReasons = make(map[string]int)
		}
		sum.SlowReasons[phase+":"+r]++
	}
}

// LoadHookTraceRolling loads recent hook invocations bounded by BOTH maxAgeDays (e.g. 14d) and
// at most maxRecentPerPhase (e.g. 200) trailing calls per phase so ROI Verdict reflects live
// post-fix hook health instead of staying permanently poisoned by old historical timeouts.
func LoadHookTraceRolling(cacheDir string, maxAgeDays, maxRecentPerPhase int) HookTraceSummary {
	if cacheDir == "" {
		return HookTraceSummary{}
	}
	tracePath := filepath.Join(cacheDir, HookTraceFileName)
	f, err := os.Open(tracePath)
	if err != nil {
		return HookTraceSummary{}
	}
	defer f.Close()

	type traceRow struct {
		phase   string
		agent   string
		outcome string
		reason  string
		durUs   int
	}
	cutoffUnix := int64(0)
	if maxAgeDays > 0 {
		cutoffUnix = time.Now().UTC().AddDate(0, 0, -maxAgeDays).Unix()
	}
	byPhaseRows := make(map[string][]traceRow)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) < 5 {
			continue
		}
		ts, err1 := strconv.ParseInt(parts[0], 10, 64)
		durUs, err2 := strconv.Atoi(parts[4])
		if err1 != nil || err2 != nil || durUs < 0 {
			continue
		}
		if cutoffUnix > 0 && ts < cutoffUnix {
			continue
		}
		reason := ""
		if len(parts) >= 6 {
			reason = parts[5]
		}
		r := traceRow{phase: parts[1], agent: parts[2], outcome: parts[3], reason: reason, durUs: durUs}
		byPhaseRows[r.phase] = append(byPhaseRows[r.phase], r)
	}

	byPhase := make(map[string]*hookPhaseAcc, len(byPhaseRows))
	byAgent := make(map[string]int)
	var allDurs []int
	var sum HookTraceSummary

	for ph, rows := range byPhaseRows {
		if maxRecentPerPhase > 0 && len(rows) > maxRecentPerPhase {
			rows = rows[len(rows)-maxRecentPerPhase:]
		}
		pa := &hookPhaseAcc{st: HookPhaseStats{Phase: ph}}
		byPhase[ph] = pa
		for _, r := range rows {
			pa.st.Calls++
			pa.durs = append(pa.durs, r.durUs)
			allDurs = append(allDurs, r.durUs)
			sum.TotalCalls++
			sum.TotalWallUs += int64(r.durUs)
			if r.agent != "" && r.agent != "-" {
				byAgent[r.agent]++
			}
			switch r.outcome {
			case "noop":
				pa.st.NoOp++
				sum.NoOpCalls++
			case "jit":
				pa.st.JIT++
			case "autowrap":
				pa.st.AutoWrap++
				sum.AutoWraps++
			case "block":
				pa.st.Blocked++
			case "loopbreak":
				pa.st.LoopBreak++
			case "restore":
				pa.st.Restore++
				sum.Restores++
			case "snapshot":
				pa.st.Snapshot++
			case "timeout":
				pa.st.Timeout++
				sum.Timeouts++
			}
			recordTraceReason(&sum, ph, r.outcome, r.reason, r.durUs)
		}
	}
	return finalizeHookTraceSummary(sum, allDurs, byPhase, byAgent)
}

// LoadHookTrace reads and aggregates `<cacheDir>/hook-trace.tsv` (filtered to `cutoff` when non-zero).
// Strictly 0-byte read-only (P0-D3 / North Star §7): NEVER mutates or trims files on disk during reads!
func LoadHookTrace(cacheDir string, cutoff time.Time) HookTraceSummary {
	if cacheDir == "" {
		return HookTraceSummary{}
	}
	tracePath := filepath.Join(cacheDir, HookTraceFileName)
	f, err := os.Open(tracePath)
	if err != nil {
		return HookTraceSummary{}
	}
	defer f.Close()

	byPhase := make(map[string]*hookPhaseAcc)
	byAgent := make(map[string]int)
	var allDurs []int
	var sum HookTraceSummary
	cutoffUnix := int64(0)
	if !cutoff.IsZero() {
		cutoffUnix = cutoff.UTC().Unix()
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) < 5 {
			continue
		}
		ts, err1 := strconv.ParseInt(parts[0], 10, 64)
		durUs, err2 := strconv.Atoi(parts[4])
		if err1 != nil || err2 != nil || durUs < 0 {
			continue
		}
		if cutoffUnix > 0 && ts < cutoffUnix {
			continue
		}
		phase := parts[1]
		agent := parts[2]
		outcome := parts[3]
		reason := ""
		if len(parts) >= 6 {
			reason = parts[5]
		}

		pa := byPhase[phase]
		if pa == nil {
			pa = &hookPhaseAcc{st: HookPhaseStats{Phase: phase}}
			byPhase[phase] = pa
		}
		pa.st.Calls++
		pa.durs = append(pa.durs, durUs)
		allDurs = append(allDurs, durUs)
		sum.TotalCalls++
		sum.TotalWallUs += int64(durUs)
		if agent != "" && agent != "-" {
			byAgent[agent]++
		}
		switch outcome {
		case "noop":
			pa.st.NoOp++
			sum.NoOpCalls++
		case "jit":
			pa.st.JIT++
		case "autowrap":
			pa.st.AutoWrap++
			sum.AutoWraps++
		case "block":
			pa.st.Blocked++
		case "loopbreak":
			pa.st.LoopBreak++
		case "restore":
			pa.st.Restore++
			sum.Restores++
		case "snapshot":
			pa.st.Snapshot++
		case "timeout":
			pa.st.Timeout++
			sum.Timeouts++
		}
		recordTraceReason(&sum, phase, outcome, reason, durUs)
	}

	return finalizeHookTraceSummary(sum, allDurs, byPhase, byAgent)
}

func trimHookTraceFile(cacheDir, tracePath string, keepLines int) {
	lockPath := filepath.Join(cacheDir, "hook-trace.lock")
	_ = model.WithFileLock(lockPath, 5*time.Second, 20, 15*time.Millisecond, func() error {
		raw, err := os.ReadFile(tracePath)
		if err != nil {
			return nil
		}
		lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
		if len(lines) <= keepLines {
			return nil
		}
		kept := strings.Join(lines[len(lines)-keepLines:], "\n") + "\n"
		return model.AtomicWriteFile(tracePath, []byte(kept), 0o600)
	})
}
