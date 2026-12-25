package main

import (
	"strings"

	"github.com/seaG7/Loup/internal/digest"
)

const wrapShortLogLineThreshold = 30

// cleanRawWrapOutput strips ANSI escapes and normalizes line endings, returning a clean
// trailing-newline string and its exact line count (0 when empty).
func cleanRawWrapOutput(raw []byte) (string, int) {
	if len(raw) == 0 {
		return "", 0
	}
	clean := strings.ReplaceAll(digest.StripANSI(string(raw)), "\r\n", "\n")
	trimmed := strings.TrimRight(clean, "\n")
	if trimmed == "" {
		return "", 0
	}
	lines := strings.Count(trimmed, "\n") + 1
	return trimmed + "\n", lines
}

// applyZeroInflationPass enforces the North Star Zero-Inflation Contract on exit-0 output:
//   - If cleanRaw == "" (silent exit-0 command like `go build` / `go vet`), returns minimal "PASS\n" (5 bytes).
//   - Whenever rendered >= cleanRaw bytes, returns cleanRaw with 0 bytes of added framing.
func applyZeroInflationPass(cleanRaw string, _ int, rendered string, _ bool) (string, bool) {
	if cleanRaw == "" {
		if len(rendered) > 5 {
			return "PASS\n", true
		}
		return rendered, false
	}
	if len(rendered) >= len(cleanRaw) {
		return cleanRaw, true
	}
	return rendered, false
}

// applyZeroInflationFailure enforces the North Star Zero-Inflation Contract on non-zero exit:
//   - If cleanLines <= 30, skips Repair Brief framing completely and returns cleanRaw
//     (appending only the Strike-3 pivot diagnostic if loopBroken).
//   - If cleanLines > 30, falls back to cleanRaw whenever rendered >= cleanRaw bytes.
func applyZeroInflationFailure(cleanRaw string, cleanLines int, rendered string, loopBroken bool) (string, bool) {
	return applyZeroInflationFailureWithPivot(cleanRaw, cleanLines, rendered, loopBroken, "")
}

func applyZeroInflationFailureWithPivot(cleanRaw string, cleanLines int, rendered string, loopBroken bool, pivotSuffix string) (string, bool) {
	if cleanRaw == "" {
		return rendered, false
	}
	if cleanLines <= wrapShortLogLineThreshold || len(rendered) >= len(cleanRaw) {
		out := cleanRaw
		if loopBroken {
			out += "\n" + digest.WrapThrashDiagnostic + "\n"
			if pivotSuffix != "" {
				out += pivotSuffix
			}
		}
		return out, true
	}
	return rendered, false
}
