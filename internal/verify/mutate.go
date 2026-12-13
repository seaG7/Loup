package verify

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

// Mutant represents one single-operator diff-scoped mutation candidate.
type Mutant struct {
	File        string
	Line        int
	Original    string
	Mutated     string
	MutatedSrc  []byte
	Description string
}

// MutateOptions configures optional `loup check --mutate` execution.
type MutateOptions struct {
	BaseRef    string
	HeadRef    string
	MaxMutants int           // Default 8
	Timeout    time.Duration // Default 15s per test execution
	TestCmd    []string      // Optional override command (e.g. ["pytest", "-q"])
}

type opSwap struct {
	from     string
	to       string
	wordOnly bool
}

// Order matters: strict JS/TS `===`/`!==` MUST precede `==`/`!=` so `===` never corrupts into `=!=`!
var mutationSwaps = []opSwap{
	{from: "===", to: "!=="},
	{from: "!==", to: "==="},
	{from: "<=", to: "<"},
	{from: ">=", to: ">"},
	{from: "==", to: "!="},
	{from: "!=", to: "=="},
	{from: "&&", to: "||"},
	{from: "||", to: "&&"},
	{from: "true", to: "false", wordOnly: true},
	{from: "false", to: "true", wordOnly: true},
}

// GenerateDiffMutants finds single-operator mutations strictly on newly added/modified production lines
// using LCS line diff (skipping comments, strings, multi-line raw strings, imports, constants, and test files).
func GenerateDiffMutants(relPath string, baseSrc, headSrc []byte, limit int) []Mutant {
	relPath = filepath.ToSlash(relPath)
	if limit <= 0 {
		limit = 8
	}
	if astcore.IsTestFile(relPath) || astcore.IsTestHelperFile(relPath) || isDocOrConfigPath(relPath) || len(headSrc) == 0 {
		return nil
	}
	headNorm := strings.ReplaceAll(string(headSrc), "\r\n", "\n")
	added := diffAddedLines(strings.ReplaceAll(string(baseSrc), "\r\n", "\n"), headNorm)
	if len(added) == 0 {
		return nil
	}
	lines := strings.Split(headNorm, "\n")

	// Track multi-line raw string lines (Go backticks, Python triple quotes) so we NEVER mutate inside them!
	inMultiLineStr := computeMultiLineStringLines(lines)

	lineNums := make([]int, 0, len(added))
	for ln := range added {
		lineNums = append(lineNums, ln)
	}
	slices.Sort(lineNums)

	var mutants []Mutant
	for _, ln := range lineNums {
		if len(mutants) >= limit {
			break
		}
		if ln < 1 || ln > len(lines) || inMultiLineStr[ln] {
			continue
		}
		origLine := lines[ln-1]
		trimmed := strings.TrimSpace(origLine)
		if isNonMutableLine(trimmed) {
			continue
		}
		if mutLine, desc, ok := mutateSingleOperator(origLine); ok {
			copyLines := slices.Clone(lines)
			copyLines[ln-1] = mutLine
			mutants = append(mutants, Mutant{
				File:        relPath,
				Line:        ln,
				Original:    strings.TrimSpace(origLine),
				Mutated:     strings.TrimSpace(mutLine),
				MutatedSrc:  []byte(strings.Join(copyLines, "\n")),
				Description: desc,
			})
		}
	}
	return mutants
}

func computeMultiLineStringLines(lines []string) map[int]bool {
	out := make(map[int]bool)
	inBacktick := false
	inTriple := ""
	for i, line := range lines {
		ln := i + 1
		if inBacktick {
			out[ln] = true
			if strings.Count(line, "`")%2 == 1 {
				inBacktick = false
			}
			continue
		}
		if inTriple != "" {
			out[ln] = true
			if strings.Count(line, inTriple)%2 == 1 {
				inTriple = ""
			}
			continue
		}
		if strings.Count(line, "`")%2 == 1 {
			out[ln] = true
			inBacktick = true
		} else if strings.Count(line, `"""`)%2 == 1 {
			out[ln] = true
			inTriple = `"""`
		} else if strings.Count(line, `'''`)%2 == 1 {
			out[ln] = true
			inTriple = `'''`
		}
	}
	return out
}

func isNonMutableLine(trimmed string) bool {
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "package ") || strings.HasPrefix(trimmed, "import ") ||
		strings.HasPrefix(trimmed, "from ") || strings.HasPrefix(trimmed, "use ") ||
		strings.HasPrefix(trimmed, "const ") || strings.HasPrefix(trimmed, "type ") {
		return true
	}
	return false
}

// mutateSingleOperator swaps the first matching operator outside string literals and trailing comments.
func mutateSingleOperator(line string) (mutated, desc string, ok bool) {
	code := stripSimpleTrailingComment(line)
	for _, sw := range mutationSwaps {
		if idx := findOutsideQuotes(code, sw.from, sw.wordOnly); idx >= 0 {
			mut := line[:idx] + sw.to + line[idx+len(sw.from):]
			return mut, sw.from + " -> " + sw.to, true
		}
	}
	return "", "", false
}

func findOutsideQuotes(s, needle string, wordOnly bool) int {
	inQuote := byte(0)
	for i := 0; i <= len(s)-len(needle); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(s) && inQuote != '`' {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '`' || (c == '\'' && !isRustLifetimeAt(s, i)) {
			inQuote = c
			continue
		}
		if !strings.HasPrefix(s[i:], needle) {
			continue
		}
		// Never match `==`/`!=` inside `===`/`!==` (check BOTH prev and next char!) or `<=`/`>=` inside `<<=`/`>>=`!
		prev := byte(0)
		if i > 0 {
			prev = s[i-1]
		}
		next := byte(0)
		if i+len(needle) < len(s) {
			next = s[i+len(needle)]
		}
		if (needle == "==" || needle == "!=") && (prev == '=' || prev == '!' || next == '=') {
			continue
		}
		if (needle == "<=" && prev == '<') || (needle == ">=" && prev == '>') {
			continue
		}
		if wordOnly {
			if i > 0 && isIdentByte(prev) {
				continue
			}
			if i+len(needle) < len(s) && isIdentByte(next) {
				continue
			}
		}
		return i
	}
	return -1
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// RunDiffMutations executes diff-scoped micro-mutation testing inside an isolated temporary git worktree
// (ZERO writes to the user's working tree — crash & Ctrl+C safe!).
func RunDiffMutations(ctx context.Context, repo *gitrepo.Repo, changes []gitrepo.FileChange, opts MutateOptions) ([]model.Finding, error) {
	if repo == nil || len(changes) == 0 {
		return nil, nil
	}
	maxMutants := cmp.Or(opts.MaxMutants, 8)
	timeout := cmp.Or(opts.Timeout, 15*time.Second)

	var allMutants []Mutant
	origByFile := make(map[string][]byte)
	for _, ch := range changes {
		if ch.Kind == gitrepo.ChangeDeleted || len(allMutants) >= maxMutants {
			continue
		}
		var baseBytes, headBytes []byte
		if ch.Kind != gitrepo.ChangeAdded && !ch.Untracked && opts.BaseRef != "" {
			baseBytes, _ = repo.ShowFile(ctx, opts.BaseRef, cmp.Or(ch.OldPath, ch.Path))
		}
		if opts.HeadRef == "" {
			headBytes, _ = repo.ReadWorkingFile(ch.Path)
		} else {
			headBytes, _ = repo.ShowFile(ctx, opts.HeadRef, ch.Path)
		}
		if len(headBytes) == 0 || isBinary(headBytes) {
			continue
		}
		normPath := filepath.ToSlash(ch.Path)
		origByFile[normPath] = headBytes
		rem := maxMutants - len(allMutants)
		allMutants = append(allMutants, GenerateDiffMutants(normPath, baseBytes, headBytes, rem)...)
	}
	if len(allMutants) == 0 {
		return nil, nil
	}

	tmpDir, err := os.MkdirTemp("", "loup-mutate-*")
	if err != nil {
		return nil, fmt.Errorf("mutate tempdir: %w", err)
	}
	ref := cmp.Or(opts.HeadRef, "HEAD")
	addCmd := exec.CommandContext(ctx, "git", "worktree", "add", "--detach", "--quiet", tmpDir, ref)
	addCmd.Dir = repo.TopLevel
	if out, err := addCmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("mutate git worktree add: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	defer func() {
		rmCmd := exec.Command("git", "worktree", "remove", "--force", tmpDir)
		rmCmd.Dir = repo.TopLevel
		_ = rmCmd.Run()
		_ = os.RemoveAll(tmpDir)
		pruneCmd := exec.Command("git", "worktree", "prune")
		pruneCmd.Dir = repo.TopLevel
		_ = pruneCmd.Run()
	}()

	// Overlay working-tree changes (including removing renamed OldPath so Go never fails with duplicate decls!)
	if opts.HeadRef == "" {
		for _, ch := range changes {
			if ch.Kind == gitrepo.ChangeRenamed && ch.OldPath != "" {
				_ = os.Remove(filepath.Join(tmpDir, filepath.FromSlash(ch.OldPath)))
			}
			dst := filepath.Join(tmpDir, filepath.FromSlash(ch.Path))
			if ch.Kind == gitrepo.ChangeDeleted {
				_ = os.Remove(dst)
				continue
			}
			if raw, err := repo.ReadWorkingFile(ch.Path); err == nil {
				_ = os.MkdirAll(filepath.Dir(dst), 0o755)
				_ = os.WriteFile(dst, raw, 0o644)
			}
		}
	}

	baselineOK := make(map[string]bool)
	baselineChecked := make(map[string]bool)
	var findings []model.Finding

	for _, m := range allMutants {
		testCmd := resolveMutateTestCmd(tmpDir, m.File, opts.TestCmd)
		if len(testCmd) == 0 {
			continue
		}
		cmdKey := strings.Join(testCmd, "\x00")
		if !baselineChecked[cmdKey] {
			baselineChecked[cmdKey] = true
			ok, out := runTimedTest(ctx, tmpDir, testCmd, timeout)
			// Skip packages with `[no test files]` — never emit false MUTATION_SURVIVED when 0 tests ran!
			baselineOK[cmdKey] = ok && !strings.Contains(out, "[no test files]")
		}
		if !baselineOK[cmdKey] {
			continue
		}

		dst := filepath.Join(tmpDir, filepath.FromSlash(m.File))
		if err := os.WriteFile(dst, m.MutatedSrc, 0o644); err != nil {
			continue
		}
		survived, _ := runTimedTest(ctx, tmpDir, testCmd, timeout)
		if orig, ok := origByFile[m.File]; ok {
			_ = os.WriteFile(dst, orig, 0o644)
		}

		if survived {
			findings = append(findings, model.Finding{
				RuleID:   "MUTATION_SURVIVED",
				Category: "test-integrity",
				Severity: model.SevAdvisory,
				File:     m.File,
				Line:     m.Line,
				Message:  fmt.Sprintf("Diff mutant survived tests (%s): `%s` -> `%s`", m.Description, m.Original, m.Mutated),
				FixHint:  "Add a targeted assertion that fails when this boundary/boolean condition is flipped.",
			})
		}
	}

	return findings, nil
}

func resolveMutateTestCmd(workDir, relFile string, override []string) []string {
	if len(override) > 0 {
		return override
	}
	ext := strings.ToLower(path.Ext(relFile))
	if ext == ".go" {
		// Find nearest go.mod walking upward (supports monorepo sub-modules!)
		dir := path.Dir(filepath.ToSlash(relFile))
		cur := dir
		for {
			modPath := filepath.Join(workDir, filepath.FromSlash(cur), "go.mod")
			if cur == "." || cur == "" {
				modPath = filepath.Join(workDir, "go.mod")
			}
			if _, err := os.Stat(modPath); err == nil {
				if cur == "." || cur == "" {
					if dir == "." || dir == "" {
						return []string{"go", "test", "-count=1", "."}
					}
					return []string{"go", "test", "-count=1", "./" + dir}
				}
				break
			}
			if cur == "." || cur == "" {
				break
			}
			cur = path.Dir(cur)
		}
	}
	return nil
}

func runTimedTest(ctx context.Context, dir string, args []string, timeout time.Duration) (bool, string) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, args[0], args[1:]...)
	cmd.Dir = dir
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	return err == nil, string(out)
}
