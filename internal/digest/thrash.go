package digest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const wrapThrashThreshold = 3

var (
	thrashHexAddrRe = regexp.MustCompile(`0x[0-9a-fA-F]{4,}`)
	thrashTimeRe    = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ms|s|ns|µs)\b`)
	thrashDigitRe   = regexp.MustCompile(`\b\d{4,}\b`)
)

// WrapThrashState persists the last failing wrap failure signature per branch to detect
// 3 consecutive identical test/build thrash loops without burning agent tokens.
type WrapThrashState struct {
	CmdClass  string    `json:"cmd_class"`
	Signature string    `json:"signature"`
	Count     int       `json:"count"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WrapThrashDiagnostic is the concise 2-line pivot hint appended on strike >= 3.
const WrapThrashDiagnostic = "[LOOP BREAKER] Same failure repeated 3x consecutively. Stop repeating minor edits; inspect the failing caller/contract with 'loup ctx --diff' or ask the user before retrying."

func wrapThrashPath(cacheDir, branch string) string {
	if cacheDir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(branch)))
	return filepath.Join(cacheDir, "wrap-thrash-"+hex.EncodeToString(sum[:6])+".json")
}

// NormalizeFailureSignature strips ANSI codes, memory addresses, timings, and collapses whitespace
// so identical repeated failures produce the exact same signature across runs.
func NormalizeFailureSignature(raw string) string {
	s := StripANSI(raw)
	s = thrashHexAddrRe.ReplaceAllString(s, "0xADDR")
	s = thrashTimeRe.ReplaceAllString(s, "0s")
	s = thrashDigitRe.ReplaceAllString(s, "N")
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// RecordWrapOutcome updates per-branch wrap-thrash state atomically.
// Resets cleanly on PASS or new failure signature; returns (true, count) when count >= 3.
func RecordWrapOutcome(cacheDir, branch, cmdClass, primarySig string, passed bool) (loopBroken bool, count int) {
	p := wrapThrashPath(cacheDir, branch)
	if p == "" {
		return false, 0
	}
	if passed {
		_ = os.Remove(p)
		return false, 0
	}
	normSig := NormalizeFailureSignature(primarySig)
	if normSig == "" {
		return false, 0
	}

	var st WrapThrashState
	if raw, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	if st.CmdClass == cmdClass && st.Signature == normSig && time.Since(st.UpdatedAt) <= 2*time.Hour {
		st.Count++
	} else {
		st.CmdClass = cmdClass
		st.Signature = normSig
		st.Count = 1
	}
	st.UpdatedAt = time.Now().UTC()

	_ = os.MkdirAll(cacheDir, 0o755)
	if encoded, err := json.Marshal(st); err == nil {
		tmp := p + ".tmp"
		if os.WriteFile(tmp, encoded, 0o600) == nil {
			if os.Rename(tmp, p) != nil {
				_ = os.Remove(tmp)
				_ = os.WriteFile(p, encoded, 0o600)
			}
		}
	}
	return st.Count >= wrapThrashThreshold, st.Count
}

// ReadLastWrapThrash returns a short summary of the most recent active wrap failure on branch
// (used by Layer 8 `loup hook pre-compact` for compaction continuity without violating DAG rules).
func ReadLastWrapThrash(cacheDir, branch string) string {
	p := wrapThrashPath(cacheDir, branch)
	if p == "" {
		return ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	var st WrapThrashState
	if json.Unmarshal(raw, &st) != nil || st.Signature == "" || time.Since(st.UpdatedAt) > 2*time.Hour {
		return ""
	}
	return st.Signature
}
