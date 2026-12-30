package hooks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/gitrepo"
)

// ResolveHookBinary returns (shellCmdPrefix, rawBinaryPath) for hook registration:
//   - For `repo` scope (team-committed files): always returns portable ("loup", "loup") — never leaks dev home paths!
//   - For `local` / `global` scope: prefers stable PATH/shim binaries (`exec.LookPath("loup")`, `~/.local/bin/loup`)
//     BEFORE `os.Executable()` (avoids freezing versioned Homebrew Cellar / Scoop paths or `go test` temp binaries!).
func ResolveHookBinary(scope string) (shellBin string, rawBin string) {
	if strings.EqualFold(strings.TrimSpace(scope), "repo") {
		return "loup", "loup"
	}
	if p, err := exec.LookPath("loup"); err == nil && p != "" && !isTempOrTestBinary(p) {
		return quoteHookBinary(p), p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		binName := "loup"
		if runtime.GOOS == "windows" {
			binName = "loup.exe"
		}
		cands := []string{
			filepath.Join(home, ".local", "bin", binName),
			filepath.Join(home, "go", "bin", binName),
		}
		if runtime.GOOS == "windows" {
			if localApp := os.Getenv("LOCALAPPDATA"); localApp != "" {
				cands = append([]string{filepath.Join(localApp, "loup", "bin", binName)}, cands...)
			}
		}
		for _, cand := range cands {
			if info, sErr := os.Stat(cand); sErr == nil && !info.IsDir() {
				return quoteHookBinary(cand), cand
			}
		}
	}
	if exe, err := os.Executable(); err == nil && exe != "" && !isTempOrTestBinary(exe) {
		return quoteHookBinary(exe), exe
	}
	return "loup", "loup"
}

func isTempOrTestBinary(p string) bool {
	base := strings.ToLower(filepath.Base(p))
	if strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe") {
		return true
	}
	clean := filepath.Clean(p)
	tmp := filepath.Clean(os.TempDir())
	if tmp != "" && strings.HasPrefix(strings.ToLower(clean), strings.ToLower(tmp)) {
		return true
	}
	return false
}

func quoteHookBinary(p string) string {
	// Normalize Windows backslashes to forward slashes (`C:/Users/.../loup.exe`) so hooks execute
	// cleanly in BOTH Git Bash (used by Claude Code on Windows) and PowerShell/cmd.exe!
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.ContainsAny(p, " \t") {
		return `"` + strings.ReplaceAll(p, `"`, `\"`) + `"`
	}
	return p
}

// splitHookCommandTokens splits a hook command line while respecting single/double quotes
// so `"C:\Program Files\Loup\loup.exe" hook pre --agent claude` parses cleanly into exact argv tokens!
func splitHookCommandTokens(cmd string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	s := strings.TrimSpace(cmd)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
				continue
			}
			if c == '\\' && inQuote == '"' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case ' ', '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func isLoupBinaryToken(tok string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(tok), `\`, "/")))
	return base == "loup" || base == "loup.exe"
}

// mergeAntigravityHooks installs native Google Antigravity (`agy` / IDE) hooks under top-level key `"loup"`
// in `.agents/hooks.json` (or `~/.gemini/config/hooks.json`), following strict protojson rules:
//   - `PreToolUse` / `PostToolUse`: grouped with `matcher` + inner `hooks` array
//   - `Stop`: FLAT array of handler objects (NO matcher / NO inner hooks wrapper!)
func mergeAntigravityHooks(filePath, binCmd, profile string, dryRun bool) error {
	doc, err := readJSONObject(filePath)
	if err != nil {
		return err
	}
	loupEntry := map[string]any{
		"PreToolUse": []any{
			map[string]any{
				"matcher": "run_command|write_file|edit_file|replace_file_content|multi_replace_file_content|write_to_file",
				"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook pre --agent antigravity", "timeout": 15}},
			},
		},
		"Stop": []any{
			map[string]any{"type": "command", "command": binCmd + " hook stop --agent antigravity", "timeout": 30},
		},
	}
	if profile == "full" {
		loupEntry["PostToolUse"] = []any{
			map[string]any{
				"matcher": "write_file|edit_file|replace_file_content|multi_replace_file_content|write_to_file",
				"hooks":   []any{map[string]any{"type": "command", "command": binCmd + " hook post --agent antigravity", "timeout": 15}},
			},
		}
	}
	doc["loup"] = loupEntry
	if dryRun {
		return nil
	}
	return writeJSONObject(filePath, doc)
}

func stripAntigravityHooksJSON(filePath string) (bool, error) {
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		return false, nil
	}
	doc, err := readJSONObject(filePath)
	if err != nil {
		return false, err
	}
	if _, ok := doc["loup"]; !ok {
		return false, nil
	}
	delete(doc, "loup")
	if len(doc) == 0 {
		_ = os.Remove(filePath)
		removeDirIfEmpty(filepath.Dir(filePath))
		return true, nil
	}
	return true, writeJSONObject(filePath, doc)
}

func removeDirIfEmpty(dir string) {
	if dir == "" || dir == "." || dir == "/" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) == 0 {
		_ = os.Remove(dir)
	}
}

func addLocalHookExcludes(commonGitDir string, relPaths []string) error {
	excludePath := filepath.Join(commonGitDir, "info", "exclude")
	if err := os.MkdirAll(filepath.Dir(excludePath), 0o755); err != nil {
		return err
	}
	raw, _ := os.ReadFile(excludePath)
	existing := parseLocalExcludeEntries(string(raw))
	base := stripLocalExcludeBlock(string(raw))

	seen := make(map[string]bool, len(existing)+len(relPaths))
	merged := make([]string, 0, len(existing)+len(relPaths))
	for _, p := range existing {
		np := filepath.ToSlash(strings.TrimSpace(p))
		if np != "" && !seen[np] {
			seen[np] = true
			merged = append(merged, np)
		}
	}
	for _, p := range relPaths {
		np := filepath.ToSlash(strings.TrimSpace(p))
		if np != "" && !seen[np] {
			seen[np] = true
			merged = append(merged, np)
		}
	}
	slices.Sort(merged)
	var block strings.Builder
	block.WriteString(localExcludeStart + "\n")
	for _, np := range merged {
		block.WriteString(np + "\n")
	}
	block.WriteString(localExcludeEnd + "\n")
	if base != "" && !strings.HasSuffix(base, "\n") {
		base += "\n"
	}
	return os.WriteFile(excludePath, []byte(base+block.String()), 0o644)
}

// AddLocalRepoExcludes merges relPaths into `<git-common-dir>/info/exclude` under Loup's managed block.
func AddLocalRepoExcludes(repoRoot string, relPaths []string) error {
	if len(relPaths) == 0 {
		return nil
	}
	r, _, err := gitrepo.OpenFast(context.Background(), repoRoot)
	if err != nil || r == nil || r.CommonDir == "" {
		return err
	}
	return addLocalHookExcludes(r.CommonDir, relPaths)
}

// HasSiblingWorktrees reports whether `<commonGitDir>/worktrees` contains at least one linked worktree.
func HasSiblingWorktrees(commonGitDir string) bool {
	if commonGitDir == "" {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(commonGitDir, "worktrees"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			return true
		}
	}
	return false
}

// RemoveLocalRepoExcludes strips Loup's managed block from `<git-common-dir>/info/exclude` on uninstall,
// EXCEPT when invoked inside a linked worktree or while sibling worktrees exist (preserving shared excludes!).
func RemoveLocalRepoExcludes(repoRoot string) error {
	r, _, err := gitrepo.OpenFast(context.Background(), repoRoot)
	if err != nil || r == nil || r.CommonDir == "" {
		return err
	}
	if r.GitDir != r.CommonDir || HasSiblingWorktrees(r.CommonDir) {
		return nil
	}
	return clearLocalHookExcludes(r.CommonDir)
}

// IsFileGitTracked reports whether relPath is tracked in git index for repoRoot.
func IsFileGitTracked(repoRoot, relPath string) bool {
	tracked := batchGitTracked(repoRoot, relPath)
	return tracked[filepath.ToSlash(strings.TrimSpace(relPath))]
}

// HasGlobalHookInstalled reports whether Loup is already configured in the user's global hook file for a Tier-1 agent.
func HasGlobalHookInstalled(agent string) bool {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return false
	}
	var target string
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "claude":
		target = filepath.Join(home, ".claude", "settings.json")
	case "codex":
		target = filepath.Join(home, ".codex", "hooks.json")
	case "cursor":
		target = filepath.Join(home, ".cursor", "hooks.json")
	case "antigravity", "agy":
		target = filepath.Join(home, ".gemini", "config", "hooks.json")
	default:
		return false
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return false
	}
	low := strings.ToLower(string(raw))
	return strings.Contains(low, "loup hook") || strings.Contains(low, `loup" hook`) ||
		strings.Contains(low, "loup.exe hook") || strings.Contains(low, `loup.exe" hook`)
}

func parseLocalExcludeEntries(src string) []string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	sIdx := strings.Index(norm, localExcludeStart)
	if sIdx < 0 {
		return nil
	}
	afterStart := sIdx + len(localExcludeStart)
	eIdx := strings.Index(norm[afterStart:], localExcludeEnd)
	if eIdx < 0 {
		return nil
	}
	body := norm[afterStart : afterStart+eIdx]
	var out []string
	for line := range strings.SplitSeq(body, "\n") {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, t)
		}
	}
	return out
}

func clearLocalHookExcludes(commonGitDir string) error {
	excludePath := filepath.Join(commonGitDir, "info", "exclude")
	raw, err := os.ReadFile(excludePath)
	if err != nil {
		return nil
	}
	orig := string(raw)
	next := stripLocalExcludeBlock(orig)
	if next == orig {
		return nil
	}
	return os.WriteFile(excludePath, []byte(next), 0o644)
}

func stripLocalExcludeBlock(src string) string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	sIdx := strings.Index(norm, localExcludeStart)
	if sIdx < 0 {
		return norm
	}
	eIdx := strings.Index(norm[sIdx:], localExcludeEnd)
	if eIdx < 0 {
		return norm
	}
	end := sIdx + eIdx + len(localExcludeEnd)
	if end < len(norm) && norm[end] == '\n' {
		end++
	}
	return norm[:sIdx] + norm[end:]
}
