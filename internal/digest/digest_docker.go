package digest

import (
	"fmt"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

var (
	dockerBuildKitStepRe = model.NewLazyRegexp(`^#(\d+)\s+\[([^\]]+)\]\s+(.+)$`)
	dockerBuildKitErrRe  = model.NewLazyRegexp(`^#(\d+)\s+ERROR:\s*(.+)$`)
	dockerBuildKitLineRe = model.NewLazyRegexp(`^#(\d+)\s+(?:[\d.]+\s+)?(.*)$`)
	dockerClassicStepRe  = model.NewLazyRegexp(`^Step\s+(\d+/\d+)\s*:\s*(.+)$`)
)

// ParseDockerBuildLog detects Docker BuildKit (`#1 [internal] ...` / `#12 ERROR: ...`) or classic
// `Step N/M : RUN ...` failure logs, collapsing cached/successful layers and preserving ONLY the failing
// step header + error lines so agents get an actionable brief instead of 500 lines of layer hashes.
func ParseDockerBuildLog(raw []byte) *Brief {
	if len(raw) == 0 {
		return nil
	}
	clean := StripANSI(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	lines := strings.Split(clean, "\n")

	// Fast signature check: must contain Docker BuildKit `#N [...]` OR classic `Step N/M :`
	isBuildKit := false
	isClassic := false
	for _, ln := range lines[:min(len(lines), 80)] {
		tr := strings.TrimSpace(ln)
		if dockerBuildKitStepRe.MatchString(tr) {
			isBuildKit = true
			break
		}
		if dockerClassicStepRe.MatchString(tr) {
			isClassic = true
			break
		}
	}
	if !isBuildKit && !isClassic {
		return nil
	}

	brief := &Brief{
		RawLines:       len(lines),
		FailureClasses: make(map[model.FailureClass]int),
	}

	if isBuildKit {
		stepHeader := make(map[string]string)
		stepLines := make(map[string][]string)
		stepStartLine := make(map[string]int)
		var errorStepID string
		var errorMsg string
		errorEndLine := 0
		for i, ln := range lines {
			tr := strings.TrimSpace(ln)
			if tr == "" {
				continue
			}
			if m := dockerBuildKitStepRe.FindStringSubmatch(tr); len(m) == 4 {
				id := m[1]
				stepHeader[id] = fmt.Sprintf("[%s] %s", m[2], m[3])
				if stepStartLine[id] == 0 {
					stepStartLine[id] = i + 1
				}
				continue
			}
			if m := dockerBuildKitErrRe.FindStringSubmatch(tr); len(m) == 3 {
				errorStepID = m[1]
				errorMsg = m[2]
				errorEndLine = i + 1
				continue
			}
			if m := dockerBuildKitLineRe.FindStringSubmatch(tr); len(m) == 3 {
				id := m[1]
				body := strings.TrimSpace(m[2])
				if body == "" || body == "CACHED" || strings.HasPrefix(body, "DONE ") || strings.HasPrefix(body, "sha256:") || strings.HasPrefix(body, "transferring ") {
					continue
				}
				if stepStartLine[id] == 0 {
					stepStartLine[id] = i + 1
				}
				stepLines[id] = append(stepLines[id], body)
			}
		}
		if errorStepID == "" {
			// Check for trailing `ERROR: failed to solve:` summary line
			for i := len(lines) - 1; i >= 0; i-- {
				tr := strings.TrimSpace(lines[i])
				if strings.HasPrefix(tr, "ERROR:") {
					errorMsg = strings.TrimSpace(strings.TrimPrefix(tr, "ERROR:"))
					errorEndLine = i + 1
					break
				}
			}
		}
		if errorStepID == "" && errorMsg == "" {
			return nil
		}
		title := "docker build failed"
		if hdr := stepHeader[errorStepID]; hdr != "" {
			title = "docker build " + hdr
		}
		var detailLines []string
		if hdr := stepHeader[errorStepID]; hdr != "" {
			detailLines = append(detailLines, "Step #"+errorStepID+": "+hdr)
		}
		if sl := stepLines[errorStepID]; len(sl) > 0 {
			if len(sl) > 40 {
				sl = sl[len(sl)-40:]
			}
			detailLines = append(detailLines, sl...)
		}
		if errorMsg != "" {
			detailLines = append(detailLines, "ERROR: "+errorMsg)
		}
		details := strings.Join(detailLines, "\n")
		fc := classifyText(details)
		if fc == "" {
			fc = model.FailCompileType
		}
		brief.FailureClasses[fc]++
		brief.Failures = append(brief.Failures, FailureItem{
			Source:       "docker-build",
			FailureClass: fc,
			Title:        title,
			Details:      details,
			RawStartLine: stepStartLine[errorStepID],
			RawEndLine:   errorEndLine,
		})
		brief.OutLines = len(detailLines)
		return brief
	}

	// Classic `docker build` (`Step N/M : ...`) — strictly require an explicit build error indicator
	// and never fabricate a failure on passing logs (`Successfully built ...`)!
	curStep := ""
	curStart := 0
	var curLines []string
	for i, ln := range lines {
		tr := strings.TrimSpace(ln)
		low := strings.ToLower(tr)
		if strings.HasPrefix(low, "successfully built ") || strings.HasPrefix(low, "successfully tagged ") {
			return nil
		}
		if m := dockerClassicStepRe.FindStringSubmatch(tr); len(m) == 3 {
			curStep = fmt.Sprintf("Step %s: %s", m[1], m[2])
			curStart = i + 1
			curLines = curLines[:0]
			continue
		}
		if curStep != "" && tr != "" && !strings.HasPrefix(tr, "---> ") {
			curLines = append(curLines, tr)
		}
	}
	if curStep == "" || len(curLines) == 0 {
		return nil
	}
	hasErrSignal := false
	for _, cl := range curLines {
		low := strings.ToLower(cl)
		if strings.Contains(low, "returned a non-zero code") || strings.Contains(low, "error") ||
			strings.Contains(low, "failed") || strings.Contains(low, "not found") ||
			strings.Contains(low, "denied") || strings.Contains(low, "cannot ") {
			hasErrSignal = true
			break
		}
	}
	if !hasErrSignal {
		return nil
	}
	if len(curLines) > 40 {
		curLines = curLines[len(curLines)-40:]
	}
	details := curStep + "\n" + strings.Join(curLines, "\n")
	fc := classifyText(details)
	if fc == "" {
		fc = model.FailCompileType
	}
	brief.FailureClasses[fc]++
	brief.Failures = append(brief.Failures, FailureItem{
		Source:       "docker-build",
		FailureClass: fc,
		Title:        "docker build " + curStep,
		Details:      details,
		RawStartLine: curStart,
		RawEndLine:   len(lines),
	})
	brief.OutLines = len(curLines) + 1
	return brief
}
