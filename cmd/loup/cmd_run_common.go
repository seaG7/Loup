package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

const (
	lastErrorLogFileName    = "last-error.log.zst"
	lastFailedTestsFileName = "last-failed-tests.json"
	maxLastErrorRawBytes    = 512 * 1024
)

var watchModeIndicators = []string{
	"waiting for file changes",
	"watching for file changes",
	"press h to show help",
	"press q to quit",
	"watch usage",
	"rerun failed tests",
	"file change detected",
}

// headTailBuffer safely captures up to headLimit + tailLimit bytes (mutex-protected),
// preserving BOTH early build headers and final crash/failure tails on >32 MB logs,
// while tracking last-write timestamp and interactive watch-mode banners for hang detection.
type headTailBuffer struct {
	mu            sync.Mutex
	head          bytes.Buffer
	headLimit     int
	tail          []byte
	tailLimit     int
	truncated     bool
	lines         int
	lastByte      byte
	hasBytes      bool
	lastWriteNano atomic.Int64
	watchDetected atomic.Bool
}

func newHeadTailBuffer(headLimit, tailLimit int) *headTailBuffer {
	b := &headTailBuffer{headLimit: headLimit, tailLimit: tailLimit}
	b.lastWriteNano.Store(time.Now().UnixNano())
	return b
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}
	b.lastWriteNano.Store(time.Now().UnixNano())
	if len(p) <= 16384 {
		low := strings.ToLower(strings.TrimSpace(digest.StripANSI(string(p))))
		if low != "" {
			matchedWatch := false
			for _, ind := range watchModeIndicators {
				if strings.Contains(low, ind) {
					matchedWatch = true
					break
				}
			}
			b.watchDetected.Store(matchedWatch)
		}
	} else {
		b.watchDetected.Store(false)
	}
	b.lines += bytes.Count(p, []byte{'\n'})
	b.lastByte = p[origLen-1]
	b.hasBytes = true

	rem := b.headLimit - b.head.Len()
	if rem > 0 {
		if len(p) <= rem {
			b.head.Write(p)
			return origLen, nil
		}
		b.head.Write(p[:rem])
		p = p[rem:]
	}
	if b.tailLimit <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) >= b.tailLimit {
		b.truncated = true
		b.tail = append(b.tail[:0], p[len(p)-b.tailLimit:]...)
	} else {
		b.tail = append(b.tail, p...)
		if len(b.tail) > b.tailLimit {
			b.truncated = true
			overflow := len(b.tail) - b.tailLimit
			copy(b.tail, b.tail[overflow:])
			b.tail = b.tail[:b.tailLimit]
		}
	}
	return origLen, nil
}

func (b *headTailBuffer) TotalLines() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hasBytes && b.lastByte != '\n' {
		return b.lines + 1
	}
	return b.lines
}

func (b *headTailBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.tail) == 0 {
		return bytes.Clone(b.head.Bytes())
	}
	var out bytes.Buffer
	out.Write(b.head.Bytes())
	if b.truncated {
		out.WriteString("\n... (middle output omitted by loup wrap 32MB cap) ...\n")
	}
	out.Write(b.tail)
	return out.Bytes()
}

// IsWatchStalled returns true when a watch-mode banner was printed AND the child has been silent for >= idle.
func (b *headTailBuffer) IsWatchStalled(idle time.Duration) bool {
	if !b.watchDetected.Load() {
		return false
	}
	last := time.Unix(0, b.lastWriteNano.Load())
	return time.Since(last) >= idle
}

// startWrapWatchdog emits 10s liveness heartbeats and a one-time stderr warning if a child command
// appears stuck in interactive watch mode (banner seen + >=8s idle).
func startWrapWatchdog(doneCh <-chan struct{}, start time.Time, label string, buf *headTailBuffer) {
	go func() {
		hbTicker := time.NewTicker(10 * time.Second)
		watchTicker := time.NewTicker(2 * time.Second)
		defer hbTicker.Stop()
		defer watchTicker.Stop()
		warnedWatch := false
		for {
			select {
			case <-doneCh:
				return
			case <-watchTicker.C:
				if !warnedWatch && buf != nil && buf.IsWatchStalled(8*time.Second) {
					warnedWatch = true
					fmt.Fprintf(os.Stderr, "loup wrap: WARNING: %s looks stuck in interactive watch mode (idle >8s after watch prompt); pass --run / CI=1 or Ctrl-C.\n", label)
				}
			case <-hbTicker.C:
				lines := 0
				if buf != nil {
					lines = buf.TotalLines()
				}
				fmt.Fprintf(os.Stderr, "loup wrap: running %s (%s elapsed, %d lines captured)...\n",
					label, time.Since(start).Round(time.Second), lines)
			}
		}
	}()
}

// saveLastErrorLog scrubs secrets and persists the latest non-secret failing wrap/test output to
// `<cacheDir>/last-error.log.zst` so `loup ctx --from-error last` never replays raw credentials.
func saveLastErrorLog(cacheDir string, raw []byte) {
	saveLastErrorLogWithBranch(cacheDir, "", raw)
}

func saveLastErrorLogWithBranch(cacheDir, branch string, raw []byte) {
	if cacheDir == "" || len(raw) == 0 {
		return
	}
	payload := raw
	if len(payload) > maxLastErrorRawBytes {
		payload = payload[len(payload)-maxLastErrorRawBytes:]
	}
	payload = digest.ScrubLogBytes(payload)
	if br := strings.TrimSpace(branch); br != "" {
		hdr := []byte("#loup-branch:" + strings.NewReplacer("\r", "", "\n", "").Replace(br) + "\n")
		payload = append(hdr, payload...)
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return
	}
	defer enc.Close()
	compressed := enc.EncodeAll(payload, nil)
	_ = os.MkdirAll(cacheDir, 0o700)
	_ = model.AtomicWriteFile(filepath.Join(cacheDir, lastErrorLogFileName), compressed, 0o600)
}

func clearLastErrorLog(cacheDir string) {
	if cacheDir == "" {
		return
	}
	_ = os.Remove(filepath.Join(cacheDir, lastErrorLogFileName))
}

func readLastErrorLog(cacheDir string) ([]byte, error) {
	raw, _, err := readLastErrorLogWithBranch(cacheDir)
	return raw, err
}

func readLastErrorLogWithBranch(cacheDir string) ([]byte, string, error) {
	if cacheDir == "" {
		return nil, "", fmt.Errorf("cache dir unavailable")
	}
	p := filepath.Join(cacheDir, lastErrorLogFileName)
	comp, err := os.ReadFile(p)
	if err != nil {
		return nil, "", err
	}
	dec, err := zstd.NewReader(bytes.NewReader(comp), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(16<<20))
	if err != nil {
		return nil, "", err
	}
	defer dec.Close()
	raw, err := io.ReadAll(io.LimitReader(dec, maxLastErrorRawBytes+256))
	if err != nil {
		return nil, "", err
	}
	if bytes.HasPrefix(raw, []byte("#loup-branch:")) {
		if nl := bytes.IndexByte(raw, '\n'); nl > 0 {
			br := strings.TrimSpace(string(raw[len("#loup-branch:"):nl]))
			return raw[nl+1:], br, nil
		}
	}
	return raw, "", nil
}

// recordCmdUsageEvent records lightweight `source: "cmd"` usage telemetry (zero token savings/cost)
// so the 60-day Kill Switch (`ComputeUnusedCommands60d`) tracks real secondary command adoption!
func recordCmdUsageEvent(repo *gitrepo.Repo, cfg config.Config, cmdName string) {
	if repo == nil || !cfg.Analytics.Enabled || os.Getenv("CI") != "" || cmdName == "" {
		return
	}
	_ = analytics.AppendRunEvent(sharedRunsDir(repo), model.CommitRunEvent{
		SchemaVersion: 1,
		Timestamp:     time.Now().UTC(),
		Branch:        resolveTelemetryBranch(repo),
		Source:        "cmd",
		CmdClass:      strings.ToLower(strings.TrimSpace(cmdName)),
		Passed:        true,
	})
}

// FailedSuiteRecord records one failed test suite/target for `loup test --failed`.
type FailedSuiteRecord struct {
	Dir        string   `json:"dir,omitempty"`
	Bin        string   `json:"bin"`
	Args       []string `json:"args,omitempty"`
	Ecosystem  string   `json:"ecosystem"` // go | python | js | generic
	TestNames  []string `json:"test_names,omitempty"`
	TestFiles  []string `json:"test_files,omitempty"`
	Packages   []string `json:"packages,omitempty"`
	LocalWrap  bool     `json:"local_wrap,omitempty"`
}

// LastFailedTestsState persists the failed test suites from the most recent failing `loup test` run.
type LastFailedTestsState struct {
	Branch    string              `json:"branch,omitempty"`
	UpdatedAt time.Time           `json:"updated_at"`
	Suites    []FailedSuiteRecord `json:"suites"`
}

func saveLastFailedTests(cacheDir string, st LastFailedTestsState) {
	if cacheDir == "" || len(st.Suites) == 0 {
		return
	}
	st.UpdatedAt = time.Now().UTC()
	data, err := json.Marshal(st)
	if err != nil {
		return
	}
	_ = os.MkdirAll(cacheDir, 0o700)
	_ = model.AtomicWriteFile(filepath.Join(cacheDir, lastFailedTestsFileName), data, 0o600)
}

func loadLastFailedTests(cacheDir string) (*LastFailedTestsState, error) {
	if cacheDir == "" {
		return nil, fmt.Errorf("cache dir unavailable")
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, lastFailedTestsFileName))
	if err != nil {
		return nil, err
	}
	var st LastFailedTestsState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if time.Since(st.UpdatedAt) > 24*time.Hour {
		return nil, fmt.Errorf("last failed test state expired (>24h)")
	}
	return &st, nil
}

func clearLastFailedTests(cacheDir string) {
	if cacheDir == "" {
		return
	}
	_ = os.Remove(filepath.Join(cacheDir, lastFailedTestsFileName))
}
