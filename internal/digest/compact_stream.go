package digest

import (
	"bytes"
	"cmp"
	"fmt"
	"path/filepath"

	"github.com/seaG7/Loup/internal/model"
	"slices"
	"strings"
)

var cleanSubcmdRe = model.NewLazyRegexp(`^[a-z][a-z0-9_-]{0,20}$`)

// ClassifyCommand partitions wrapped commands into dual modes:
//   - "compact": exit-0 informational commands (`git status/diff/log/show`, `gh pr/issue/run`, `ls/tree/find`, `rg/grep`, `docker ps/logs`, `kubectl get/logs`)
//   - "gate": test/build/lint/typecheck commands (exit-0 -> 1-line PASS, non-zero -> structured Repair Brief)
//
// Also returns a normalized `cmdClass` string for `loup stats --gain` and `loup wrap discover`.
func ClassifyCommand(args []string) (mode string, cmdClass string) {
	if len(args) == 0 {
		return "gate", "unknown"
	}
	base0 := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(args[0], `"'`))), ".exe")
	sub1 := ""
	sub2 := ""
	for i := 1; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if strings.HasPrefix(tok, "-") {
			// Skip value for flags that take an argument before subcommand (`git -C/-c`, `pnpm -F/--filter`, `npm --prefix/-w/--workspace`, `uv run --package/--extra/--group/--python/-p`)
			if (base0 == "git" && (tok == "-C" || tok == "-c")) ||
				(base0 == "pnpm" && (tok == "-F" || strings.EqualFold(tok, "--filter"))) ||
				(base0 == "npm" && (strings.EqualFold(tok, "--prefix") || strings.EqualFold(tok, "-w") || strings.EqualFold(tok, "--workspace"))) ||
				(base0 == "uv" && sub1 == "run" && (tok == "-p" || strings.EqualFold(tok, "--package") || strings.EqualFold(tok, "--extra") || strings.EqualFold(tok, "--group") || strings.EqualFold(tok, "--python"))) {
				if i+1 < len(args) {
					i++
				}
			}
			continue
		}
		if sub1 == "" {
			sub1 = strings.ToLower(tok)
		} else if sub2 == "" {
			sub2 = strings.ToLower(tok)
			break
		}
	}

	cmdClass = base0
	if sub1 != "" && cleanSubcmdRe.MatchString(sub1) {
		cmdClass = base0 + " " + sub1
		// Unwrap launcher prefixes (`uv run pytest`, `poetry run ruff`, `pnpm exec vitest`, `bundle exec rspec`)
		// so telemetry distinguishes `uv run pytest` from `uv run ruff` instead of collapsing into coarse `uv run`!
		isLauncher := (base0 == "uv" && sub1 == "run") ||
			(base0 == "poetry" && sub1 == "run") ||
			(base0 == "pnpm" && sub1 == "exec") ||
			(base0 == "yarn" && sub1 == "exec") ||
			(base0 == "bundle" && sub1 == "exec")
		if isLauncher && sub2 != "" && cleanSubcmdRe.MatchString(sub2) {
			cmdClass = base0 + " " + sub1 + " " + sub2
			// Unwrap `uv run python -m pytest` -> `uv run pytest`
			if base0 == "uv" && (sub2 == "python" || sub2 == "python3") {
				for i := 1; i+1 < len(args); i++ {
					if strings.Trim(args[i], `"'`) == "-m" {
						mod := strings.ToLower(strings.Trim(args[i+1], `"'`))
						if cleanSubcmdRe.MatchString(mod) {
							cmdClass = "uv run " + mod
						}
						break
					}
				}
			}
		}
	}
	// Handle `python -m pytest` / `python3 -m unittest`
	if (base0 == "python" || base0 == "python3") && len(args) >= 3 && strings.Trim(args[1], `"'`) == "-m" {
		mod := strings.ToLower(strings.Trim(args[2], `"'`))
		if cleanSubcmdRe.MatchString(mod) {
			cmdClass = "python " + mod
		}
	}

	switch base0 {
	case "git":
		switch sub1 {
		case "status", "diff", "log", "show":
			return "compact", "git " + sub1
		}
	case "gh":
		switch sub1 {
		case "pr", "issue", "run":
			if sub1 == "run" && sub2 == "view" {
				// Never top-truncate `gh run view --log` / `--log-failed` (loses failure tail!).
				for _, a := range args[2:] {
					low := strings.ToLower(strings.Trim(a, `"'`))
					if low == "--log" || low == "--log-failed" {
						return "gate", "gh run view"
					}
				}
			}
			if sub2 != "" {
				return "compact", "gh " + sub1 + " " + sub2
			}
			return "compact", "gh " + sub1
		}
	case "ls", "dir", "tree", "find", "rg", "grep":
		return "compact", base0
	case "docker":
		switch sub1 {
		case "ps", "logs":
			return "compact", "docker " + sub1
		case "build":
			return "gate", "docker build"
		case "buildx":
			if sub2 == "build" {
				return "gate", "docker build"
			}
		}
	case "kubectl":
		switch sub1 {
		case "get", "logs":
			return "compact", "kubectl " + sub1
		}
	}
	return "gate", cmdClass
}

// IsSecretBearingCommand returns true for commands whose stdout is likely to contain credentials,
// tokens, or private env vars — these are hard-exempt from local zstd tee storage AND auto-wrap!
func IsSecretBearingCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	base0 := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.Trim(args[0], `"'`))), ".exe")
	switch base0 {
	case "env", "printenv", "export", "set", "vault", "op", "gpg", "gpg2", "ssh-keygen", "pass", "security":
		return true
	}
	joined := strings.ToLower(strings.Join(args, " "))
	for _, needle := range []string{
		"secretsmanager", "get-secret-value", "get-parameter", "ssm get",
		"get secret", "get secrets", "get sec", "get cm", "get configmap", "get configmaps",
		",secret", ",cm", "/secret", "--raw",
		"auth token", "print-access-token",
		"credentials", "id_rsa", "id_ed25519", ".pem", ".key",
	} {
		if strings.Contains(joined, needle) {
			return true
		}
	}
	for _, a := range args[1:] {
		la := strings.ToLower(filepath.Base(strings.Trim(a, `"'`)))
		if la == ".env" || strings.HasPrefix(la, ".env.") {
			return true
		}
	}
	return false
}

// CompactStream compacts exit-0 informational command output deterministically while preserving
// all actionable file paths, symbols, headers, and error hints within `budgetTokens`.
func CompactStream(args []string, raw []byte, budgetTokens int, filters []WrapFilter) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	// Never compact binary streams (e.g. git show HEAD:img.png, archive blobs).
	if bytes.IndexByte(raw[:min(len(raw), 8192)], 0) >= 0 {
		return "", false
	}
	mode, cmdClass := ClassifyCommand(args)
	maxChars := max(800, cmp.Or(budgetTokens, 2000)*4)

	text := ansiRe.ReplaceAllString(string(raw), "")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")

	// 1. Apply matching declarative WrapFilters first (if any).
	if matched, outLines := applyWrapFilters(cmdClass, strings.Join(args, " "), lines, filters); matched {
		res := capCompactOutput(outLines, maxChars)
		return res, true
	}

	if mode != "compact" {
		return "", false
	}

	var out []string
	switch {
	case cmdClass == "git status":
		out = compactGitStatus(lines)
	case cmdClass == "git diff" || cmdClass == "git show":
		out = compactGitDiff(lines)
	case cmdClass == "git log":
		out = compactGitLog(lines)
	case strings.HasPrefix(cmdClass, "gh "):
		out = compactGHOutput(lines)
	case cmdClass == "ls" || cmdClass == "dir" || cmdClass == "tree" || cmdClass == "find":
		out = compactFileListing(lines)
	case cmdClass == "rg" || cmdClass == "grep":
		out = compactGrepOutput(lines)
	case strings.HasPrefix(cmdClass, "docker ") || strings.HasPrefix(cmdClass, "kubectl "):
		out = compactDedupLogsStripTS(lines)
		if len(out) == 0 {
			return "", false
		}
		return capCompactOutputKeepTail(out, maxChars), true
	default:
		out = compactDedupLogs(lines)
	}

	if len(out) == 0 {
		return "", false
	}
	return capCompactOutput(out, maxChars), true
}

func compactGitStatus(lines []string) []string {
	var headers []string
	var unmerged, staged, unstaged, untracked []string
	section := ""
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "(use \"git ") || strings.HasPrefix(t, "no changes added") {
			continue
		}
		if strings.HasPrefix(t, "On branch ") || strings.HasPrefix(t, "HEAD detached") || strings.HasPrefix(t, "## ") ||
			strings.HasPrefix(t, "Your branch ") || strings.HasPrefix(t, "You are currently ") ||
			strings.HasPrefix(t, "interactive rebase in progress") || strings.HasPrefix(t, "rebase in progress") ||
			strings.HasPrefix(t, "You have unmerged paths") || strings.HasPrefix(t, "All conflicts fixed") ||
			strings.HasPrefix(t, "Last command") || strings.HasPrefix(t, "Next command") {
			headers = append(headers, t)
			continue
		}
		switch {
		case strings.HasPrefix(t, "Unmerged paths:"):
			section = "unmerged"
			continue
		case strings.HasPrefix(t, "Changes to be committed:"):
			section = "staged"
			continue
		case strings.HasPrefix(t, "Changes not staged for commit:"):
			section = "unstaged"
			continue
		case strings.HasPrefix(t, "Untracked files:"):
			section = "untracked"
			continue
		}
		// Short porcelain lines (` M foo.go`, `?? bar.go`, `UU conflict.go`)
		if len(ln) >= 3 && ln[2] == ' ' && section == "" {
			code := ln[:2]
			p := strings.TrimSpace(ln[3:])
			switch code {
			case "UU", "AA", "DD", "AU", "UA", "DU", "UD":
				unmerged = append(unmerged, code+" "+p)
			case "??":
				untracked = append(untracked, p)
			default:
				if code[0] != ' ' {
					staged = append(staged, strings.TrimSpace(code)+" "+p)
				} else {
					unstaged = append(unstaged, strings.TrimSpace(code)+" "+p)
				}
			}
			continue
		}
		switch section {
		case "unmerged":
			unmerged = append(unmerged, t)
		case "staged":
			staged = append(staged, t)
		case "unstaged":
			unstaged = append(unstaged, t)
		case "untracked":
			untracked = append(untracked, t)
		}
	}
	var out []string
	out = append(out, headers...)
	if len(unmerged)+len(staged)+len(unstaged)+len(untracked) == 0 {
		return lines
	}
	if len(unmerged) > 0 {
		out = append(out, fmt.Sprintf("summary: unmerged=%d staged=%d unstaged=%d untracked=%d", len(unmerged), len(staged), len(unstaged), len(untracked)))
	} else {
		out = append(out, fmt.Sprintf("summary: staged=%d unstaged=%d untracked=%d", len(staged), len(unstaged), len(untracked)))
	}
	emitGroup := func(hdr string, items []string) {
		if len(items) == 0 {
			return
		}
		out = append(out, hdr+":")
		limit := min(len(items), 30)
		for _, it := range items[:limit] {
			out = append(out, "  "+it)
		}
		if len(items) > limit {
			out = append(out, fmt.Sprintf("  ... (+%d more)", len(items)-limit))
		}
	}
	emitGroup("unmerged", unmerged)
	emitGroup("staged", staged)
	emitGroup("unstaged", unstaged)
	emitGroup("untracked", untracked)
	return out
}

func collapsedDiffKind(diffHeader string) string {
	fields := strings.Fields(diffHeader)
	if len(fields) < 4 {
		return ""
	}
	target := strings.TrimPrefix(strings.Trim(fields[len(fields)-1], `"`), "b/")
	base := strings.ToLower(filepath.Base(target))
	switch base {
	case "go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb",
		"cargo.lock", "poetry.lock", "uv.lock", "pipfile.lock", "composer.lock", "gemfile.lock",
		"packages.lock.json", "packages-lock.json", "package.resolved", "pubspec.lock", "mix.lock", "flake.lock":
		return "lockfile"
	}
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") {
		return "minified asset"
	}
	return ""
}

func compactGitDiff(lines []string) []string {
	var out []string
	inCommitHeader := false
	commitMsgLines := 0
	collapsedKind := ""
	lockAdd, lockDel := 0, 0
	inHunk := false
	contextAfterChange := 0
	lastSkippedCtx := ""

	flushLockfile := func() {
		if collapsedKind != "" {
			if lockAdd > 0 || lockDel > 0 {
				out = append(out, fmt.Sprintf("  [%s diff collapsed: +%d/-%d lines]", collapsedKind, lockAdd, lockDel))
			}
			collapsedKind = ""
			lockAdd, lockDel = 0, 0
		}
	}

	for _, ln := range lines {
		if strings.HasPrefix(ln, "commit ") {
			flushLockfile()
			inCommitHeader = true
			commitMsgLines = 0
			inHunk = false
			lastSkippedCtx = ""
			out = append(out, ln)
			continue
		}
		if strings.HasPrefix(ln, "diff --git ") {
			flushLockfile()
			inCommitHeader = false
			inHunk = false
			contextAfterChange = 0
			lastSkippedCtx = ""
			out = append(out, ln)
			collapsedKind = collapsedDiffKind(ln)
			continue
		}
		if collapsedKind != "" {
			if strings.HasPrefix(ln, "Binary files ") || strings.HasPrefix(ln, "new file mode ") ||
				strings.HasPrefix(ln, "deleted file mode ") || strings.HasPrefix(ln, "rename from ") ||
				strings.HasPrefix(ln, "rename to ") {
				out = append(out, ln)
				continue
			}
			if strings.HasPrefix(ln, "+") && !strings.HasPrefix(ln, "+++ ") {
				lockAdd++
			} else if strings.HasPrefix(ln, "-") && !strings.HasPrefix(ln, "--- ") {
				lockDel++
			}
			continue
		}
		if inCommitHeader {
			if strings.HasPrefix(ln, "Author:") || strings.HasPrefix(ln, "Date:") || strings.HasPrefix(ln, "Merge:") {
				out = append(out, ln)
			} else if strings.TrimSpace(ln) != "" && commitMsgLines < 20 {
				out = append(out, ln)
				commitMsgLines++
			}
			continue
		}
		switch {
		case strings.HasPrefix(ln, "index "):
			continue
		case strings.HasPrefix(ln, "--- ") || strings.HasPrefix(ln, "+++ ") ||
			strings.HasPrefix(ln, "rename from ") || strings.HasPrefix(ln, "rename to ") ||
			strings.HasPrefix(ln, "new file mode ") || strings.HasPrefix(ln, "deleted file mode ") ||
			strings.HasPrefix(ln, "Binary files "):
			out = append(out, ln)
		case strings.HasPrefix(ln, "@@ "):
			inHunk = true
			contextAfterChange = 0
			lastSkippedCtx = ""
			out = append(out, ln)
		case strings.HasPrefix(ln, "+") || strings.HasPrefix(ln, "-"):
			if lastSkippedCtx != "" {
				out = append(out, lastSkippedCtx)
				lastSkippedCtx = ""
			}
			contextAfterChange = 1
			out = append(out, ln)
		default:
			if !inHunk {
				if strings.TrimSpace(ln) != "" {
					out = append(out, ln)
				}
				continue
			}
			// Keep strictly 1 line immediately after a change (`contextAfterChange == 1`) AND remember
			// the last skipped context line so the next `+`/`-` change also gets 1 line before it!
			if contextAfterChange == 1 {
				out = append(out, ln)
				contextAfterChange = 0
				lastSkippedCtx = ""
			} else {
				lastSkippedCtx = ln
			}
		}
	}
	flushLockfile()
	return out
}

func compactGitLog(lines []string) []string {
	var out []string
	var sha, author, date, subj string
	flush := func() {
		if sha == "" {
			return
		}
		short := sha
		if len(short) > 8 {
			short = short[:8]
		}
		out = append(out, fmt.Sprintf("%s %s (%s, %s)", short, strings.TrimSpace(subj), strings.TrimSpace(author), strings.TrimSpace(date)))
		sha, author, date, subj = "", "", "", ""
	}
	for _, ln := range lines {
		if strings.HasPrefix(ln, "commit ") {
			flush()
			sha = strings.TrimSpace(strings.TrimPrefix(ln, "commit "))
			continue
		}
		if sha != "" {
			if strings.HasPrefix(ln, "Author:") {
				author = strings.TrimSpace(strings.TrimPrefix(ln, "Author:"))
				if idx := strings.IndexByte(author, '<'); idx > 0 {
					author = strings.TrimSpace(author[:idx])
				}
			} else if strings.HasPrefix(ln, "Date:") {
				date = strings.TrimSpace(strings.TrimPrefix(ln, "Date:"))
			} else if subj == "" && strings.TrimSpace(ln) != "" {
				subj = strings.TrimSpace(ln)
			}
		} else if strings.TrimSpace(ln) != "" {
			// Already `--oneline` format
			out = append(out, strings.TrimSpace(ln))
		}
	}
	flush()
	if len(out) > 40 {
		rem := len(out) - 40
		out = append(out[:40], fmt.Sprintf("... (+%d older commits)", rem))
	}
	return out
}

func compactGHOutput(lines []string) []string {
	var out []string
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "Showing ") || strings.HasPrefix(t, "View this ") {
			continue
		}
		out = append(out, ln)
	}
	return compactDedupLogs(out)
}

func compactFileListing(lines []string) []string {
	if len(lines) <= 45 {
		return lines
	}
	byDir := make(map[string][]string)
	var dirs []string
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		norm := strings.ReplaceAll(t, `\`, "/")
		d := filepath.ToSlash(filepath.Dir(norm))
		if _, ok := byDir[d]; !ok {
			dirs = append(dirs, d)
		}
		byDir[d] = append(byDir[d], filepath.Base(norm))
	}
	slices.Sort(dirs)
	out := []string{fmt.Sprintf("listing summary: %d entries across %d director(y/ies)", len(lines), len(dirs))}
	for _, d := range dirs[:min(len(dirs), 35)] {
		files := byDir[d]
		sample := files[:min(len(files), 5)]
		suffix := ""
		if len(files) > 5 {
			suffix = fmt.Sprintf(" (+%d more)", len(files)-5)
		}
		out = append(out, fmt.Sprintf("  %s/ (%d): %s%s", d, len(files), strings.Join(sample, ", "), suffix))
	}
	if len(dirs) > 35 {
		out = append(out, fmt.Sprintf("  ... (+%d more directories)", len(dirs)-35))
	}
	return out
}

var grepLineRe = model.NewLazyRegexp(`^([^:\s][^:]*):(\d+):(.*)$`)

func compactGrepOutput(lines []string) []string {
	if len(lines) <= 40 {
		return lines
	}
	type match struct {
		line string
		text string
	}
	byFile := make(map[string][]match)
	var order []string
	var other []string
	for _, ln := range lines {
		if m := grepLineRe.FindStringSubmatch(ln); len(m) == 4 {
			fp := m[1]
			if _, ok := byFile[fp]; !ok {
				order = append(order, fp)
			}
			byFile[fp] = append(byFile[fp], match{line: m[2], text: strings.TrimSpace(m[3])})
		} else if strings.TrimSpace(ln) != "" {
			other = append(other, ln)
		}
	}
	if len(order) == 0 {
		return compactDedupLogs(lines)
	}
	out := []string{fmt.Sprintf("matches: %d lines across %d file(s)", len(lines), len(order))}
	for _, fp := range order[:min(len(order), 30)] {
		ms := byFile[fp]
		out = append(out, fmt.Sprintf("%s (%d):", fp, len(ms)))
		for _, m := range ms[:min(len(ms), 5)] {
			txt := m.text
			if runes := []rune(txt); len(runes) > 120 {
				txt = string(runes[:119]) + "…"
			}
			out = append(out, fmt.Sprintf("  L%s: %s", m.line, txt))
		}
		if len(ms) > 5 {
			out = append(out, fmt.Sprintf("  ... (+%d more matches in file)", len(ms)-5))
		}
	}
	if len(order) > 30 {
		out = append(out, fmt.Sprintf("... (+%d more files)", len(order)-30))
	}
	if len(other) > 0 && len(other) <= 5 {
		out = append(out, other...)
	}
	return out
}

func compactDedupLogs(lines []string) []string {
	var out []string
	var prev string
	repeat := 0
	flush := func() {
		if prev == "" {
			return
		}
		if repeat > 1 {
			out = append(out, fmt.Sprintf("%s  (x%d)", prev, repeat))
		} else {
			out = append(out, prev)
		}
		prev = ""
		repeat = 0
	}
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		if ln == prev {
			repeat++
			continue
		}
		flush()
		prev = ln
		repeat = 1
	}
	flush()
	return out
}

var logLeadingTSRe = model.NewLazyRegexp(`^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+|\[\d{2}:\d{2}:\d{2}(?:\.\d+)?\]\s+)`)

// compactDedupLogsStripTS normalizes leading timestamps before collapsing consecutive duplicate
// container/pod log lines so repeated heartbeat/polling lines collapse cleanly!
func compactDedupLogsStripTS(lines []string) []string {
	var out []string
	var prevNorm, prevRaw string
	repeat := 0
	flush := func() {
		if prevRaw == "" {
			return
		}
		if repeat > 1 {
			out = append(out, fmt.Sprintf("%s  (x%d)", prevRaw, repeat))
		} else {
			out = append(out, prevRaw)
		}
		prevNorm, prevRaw, repeat = "", "", 0
	}
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		norm := logLeadingTSRe.ReplaceAllString(ln, "")
		if norm == prevNorm {
			repeat++
			prevRaw = ln // Keep latest timestamped occurrence
			continue
		}
		flush()
		prevNorm = norm
		prevRaw = ln
		repeat = 1
	}
	flush()
	return out
}

// capCompactOutputKeepTail preserves head (25%) + crash TAIL (75%) so `docker logs` / `kubectl logs`
// never truncate the final panic/stacktrace at the bottom of the stream!
func capCompactOutputKeepTail(lines []string, maxChars int) string {
	total := 0
	for _, ln := range lines {
		total += len(ln) + 1
	}
	if total <= maxChars {
		return capCompactOutput(lines, maxChars)
	}
	headBudget := maxChars / 4
	tailBudget := maxChars - headBudget - 96
	if tailBudget < 200 {
		return capCompactOutput(lines, maxChars)
	}
	var headLines []string
	headLen := 0
	headIdx := 0
	for headIdx < len(lines) {
		ln := lines[headIdx]
		if headLen+len(ln)+1 > headBudget {
			break
		}
		headLines = append(headLines, ln)
		headLen += len(ln) + 1
		headIdx++
	}
	var tailLines []string
	tailLen := 0
	tailIdx := len(lines) - 1
	for tailIdx >= headIdx {
		ln := lines[tailIdx]
		if tailLen+len(ln)+1 > tailBudget {
			if len(tailLines) > 0 {
				break
			}
			// Clip an oversized single final line UTF-8 safely so maxChars budget is always respected!
			clipMax := max(64, tailBudget-24)
			if len(ln) > clipMax {
				cut := clipMax
				for cut > 0 && (ln[cut]&0xC0) == 0x80 {
					cut--
				}
				ln = ln[:cut] + "...(truncated)"
			}
		}
		tailLines = append(tailLines, ln)
		tailLen += len(ln) + 1
		tailIdx--
	}
	slices.Reverse(tailLines)
	omitted := max(0, (tailIdx+1)-headIdx)
	var b strings.Builder
	for _, ln := range headLines {
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	if omitted > 0 {
		fmt.Fprintf(&b, "... (%d middle lines omitted to preserve log tail)\n", omitted)
	}
	for _, ln := range tailLines {
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}

func capCompactOutput(lines []string, maxChars int) string {
	var b strings.Builder
	written := 0
	for i, ln := range lines {
		if b.Len()+len(ln)+1 > maxChars {
			fmt.Fprintf(&b, "... (+%d lines omitted to stay within token budget)\n", len(lines)-i)
			break
		}
		b.WriteString(ln)
		b.WriteByte('\n')
		written++
	}
	_ = written
	return b.String()
}
