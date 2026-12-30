package digest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/seaG7/Loup/internal/model"
	"strings"
	"time"
)

const wrapThrashThreshold = 3

var (
	thrashHexAddrRe    = model.NewLazyRegexp(`0x[0-9a-fA-F]{4,}`)
	thrashTimeRe       = model.NewLazyRegexp(`\b\d+(?:\.\d+)?(?:ms|s|ns|µs)\b`)
	thrashDigitRe      = model.NewLazyRegexp(`\b\d{4,}\b`)
	thrashGluedDigitRe = model.NewLazyRegexp(`([A-Za-z_/-])\d{5,}`)
)

// WrapThrashState persists the last failing wrap failure signature per (branch, cmdClass) to detect
// 3 consecutive identical test/build thrash loops without cross-command state stomping.
type WrapThrashState struct {
	CmdClass  string    `json:"cmd_class"`
	Signature string    `json:"signature"`
	ReproCmd  string    `json:"repro_cmd,omitempty"`
	RecallID  string    `json:"recall_id,omitempty"`
	Count     int       `json:"count"`
	UpdatedAt time.Time `json:"updated_at"`
}

// WrapThrashDiagnostic is the concise 2-line pivot hint appended on strike >= 3.
const WrapThrashDiagnostic = "[LOOP BREAKER] Same failure repeated 3x consecutively. Stop repeating minor edits; inspect the failing caller/contract with 'loup ctx --diff' or ask the user before retrying."

func wrapThrashBranchPrefix(branch string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(branch)))
	return "wrap-thrash-" + hex.EncodeToString(sum[:6]) + "-"
}

func wrapThrashPath(cacheDir, branch, cmdClass string) string {
	if cacheDir == "" {
		return ""
	}
	cls := strings.ToLower(strings.TrimSpace(cmdClass))
	if cls == "" {
		cls = "default"
	}
	clsSum := sha256.Sum256([]byte(cls))
	return filepath.Join(cacheDir, wrapThrashBranchPrefix(branch)+hex.EncodeToString(clsSum[:4])+".json")
}

// NormalizeFailureSignature strips ANSI codes, memory addresses, timings, temp-dir glued digits,
// and collapses whitespace (UTF-8 rune-safe <=160 runes) so identical repeated failures match cleanly.
func NormalizeFailureSignature(raw string) string {
	s := StripANSI(raw)
	s = thrashHexAddrRe.ReplaceAllString(s, "0xADDR")
	s = thrashTimeRe.ReplaceAllString(s, "0s")
	s = thrashGluedDigitRe.ReplaceAllString(s, "${1}<N>")
	s = thrashDigitRe.ReplaceAllString(s, "N")
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if rs := []rune(s); len(rs) > 160 {
		s = string(rs[:160])
	}
	return s
}

// RecordWrapOutcome updates per-(branch, cmdClass) wrap-thrash state atomically via unique CreateTemp.
// Resets cleanly on PASS or new failure signature; returns (true, count) when count >= 3.
func RecordWrapOutcome(cacheDir, branch, cmdClass, primarySig string, passed bool) (loopBroken bool, count int) {
	return RecordWrapOutcomeWithMeta(cacheDir, branch, cmdClass, primarySig, "", "", passed)
}

// PeekWrapThrashStrike returns the current consecutive failure strike count for (branch, cmdClass, primarySig)
// without mutating disk state, so callers can evaluate Zero-Inflation before saving a recall log or recording thrash state.
func PeekWrapThrashStrike(cacheDir, branch, cmdClass, primarySig string) int {
	p := wrapThrashPath(cacheDir, branch, cmdClass)
	if p == "" {
		return 0
	}
	normSig := NormalizeFailureSignature(primarySig)
	if normSig == "" {
		return 0
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	var st WrapThrashState
	if json.Unmarshal(raw, &st) != nil {
		return 0
	}
	if st.CmdClass == cmdClass && st.Signature == normSig && time.Since(st.UpdatedAt) <= 2*time.Hour {
		return st.Count
	}
	return 0
}

// RecordWrapOutcomeWithMeta persists the failure signature plus optional repro command and recall ID
// so PreCompact/SessionStart can restore exact actionable debugging context without re-running tests.
func RecordWrapOutcomeWithMeta(cacheDir, branch, cmdClass, primarySig, reproCmd, recallID string, passed bool) (loopBroken bool, count int) {
	p := wrapThrashPath(cacheDir, branch, cmdClass)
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
	st.ReproCmd = strings.TrimSpace(reproCmd)
	st.RecallID = strings.TrimSpace(recallID)
	st.UpdatedAt = time.Now().UTC()

	_ = os.MkdirAll(cacheDir, 0o755)
	if encoded, err := json.Marshal(st); err == nil {
		if f, err := os.CreateTemp(cacheDir, "wrap-thrash-*.tmp"); err == nil {
			tmp := f.Name()
			_ = os.Chmod(tmp, 0o600)
			_, wErr := f.Write(encoded)
			cErr := f.Close()
			if wErr == nil && cErr == nil {
				if os.Rename(tmp, p) != nil {
					_ = os.Remove(tmp)
					_ = os.WriteFile(p, encoded, 0o600)
				}
			} else {
				_ = os.Remove(tmp)
			}
		}
	}
	return st.Count >= wrapThrashThreshold, st.Count
}

// ReadLastWrapThrash returns the most recent active wrap failure signature across all command classes
// on the current branch (used by Layer 8 `loup hook pre-compact` for compaction continuity).
func ReadLastWrapThrash(cacheDir, branch string) string {
	if cacheDir == "" {
		return ""
	}
	pref := wrapThrashBranchPrefix(branch)
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return ""
	}
	var bestSig string
	var bestTime time.Time
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), pref) || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(cacheDir, e.Name()))
		if err != nil {
			continue
		}
		var st WrapThrashState
		if json.Unmarshal(raw, &st) != nil || st.Signature == "" || time.Since(st.UpdatedAt) > 2*time.Hour {
			continue
		}
		if bestSig == "" || st.UpdatedAt.After(bestTime) {
			bestSig = st.Signature
			var extras []string
			if st.ReproCmd != "" {
				extras = append(extras, "repro: "+st.ReproCmd)
			}
			if st.RecallID != "" {
				extras = append(extras, "recall: loup wrap recall "+st.RecallID)
			}
			if len(extras) > 0 {
				bestSig += " (" + strings.Join(extras, " | ") + ")"
			}
			bestTime = st.UpdatedAt
		}
	}
	return bestSig
}
