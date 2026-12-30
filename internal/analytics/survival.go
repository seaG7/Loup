package analytics

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
)

const (
	// DefaultMaxChangesetFiles excludes bulk auto-formatter / mass-rename commits while still
	// accommodating realistic squash-merged PRs (non-generated/non-vendor files only).
	DefaultMaxChangesetFiles = 80
	// DefaultMaxSurvivalCommits caps git log streaming on huge 5k+ commit repos to bound latency & memory.
	DefaultMaxSurvivalCommits = 1500
	// SurvivalWindowDays is the canonical 14-day code survival horizon (GitClear methodology).
	SurvivalWindowDays = 14
)

// ModuleRework holds honest 14-day code survival stats for one logical domain/module.
type ModuleRework struct {
	Domain          string  `json:"domain"`
	AddedLines      int     `json:"added_lines"`
	RewrittenIn14d  int     `json:"rewritten_in_14d"`
	ReworkRate      float64 `json:"rework_rate"` // 0.0 .. 1.0
	CommitsAnalyzed int     `json:"commits_analyzed"`
}

// FileRework holds 14-day code survival stats for one individual file.
type FileRework struct {
	Path           string  `json:"path"`
	AddedLines     int     `json:"added_lines"`
	RewrittenIn14d int     `json:"rewritten_in_14d"`
	ReworkRate     float64 `json:"rework_rate"`
}

// SurvivalReport summarizes single-pass 14-day code survival across the repository.
type SurvivalReport struct {
	WindowDays          int            `json:"window_days"`
	CommitsScanned      int            `json:"commits_scanned"`
	BulkCommitsSkipped  int            `json:"bulk_commits_skipped"`
	BotCommitsSkipped   int            `json:"bot_commits_skipped"`
	InsufficientHistory bool           `json:"insufficient_history,omitzero"`
	OverallReworkRate   float64        `json:"overall_rework_rate"`
	Modules             []ModuleRework `json:"modules"`
	TopReworkFiles      []FileRework   `json:"top_rework_files,omitzero"`
}

type hunkCommit struct {
	sha     string
	author  string
	email   string
	ts      time.Time
	files   map[string][]lineChange
	renames map[string]string // newPath -> oldPath
	fileCnt int
}

type lineChange struct {
	oldStart int
	oldCnt   int
	newStart int
	newCnt   int
}

// ComputeCodeSurvival streams a SINGLE pass of `git log --first-parent -p -U0 -w --ignore-all-space -M40%`
// via StdoutPipe + bufio.Reader (ZERO `git blame` calls, ZERO full-log RAM buffering / OOM, ZERO 4MB line cap!)
// to compute honest 14-day line survival / rework rates per module.
func ComputeCodeSurvival(ctx context.Context, repoRoot string, lookbackDays, minCommits int) (*SurvivalReport, error) {
	return ComputeCodeSurvivalWithGraph(ctx, repoRoot, lookbackDays, minCommits, nil)
}

// ComputeCodeSurvivalWithGraph uses `g.FileDomain` (preserving Unity `.asmdef` & monorepo domains) when `g != nil`.
func ComputeCodeSurvivalWithGraph(ctx context.Context, repoRoot string, lookbackDays, minCommits int, g *graph.Graph) (*SurvivalReport, error) {
	lookbackDays = cmp.Or(lookbackDays, 104)

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	cmd := gitrepo.NewCommand(runCtx, repoRoot,
		"--no-optional-locks",
		"-c", "core.quotepath=false",
		"log",
		fmt.Sprintf("--since=%d.days", lookbackDays),
		fmt.Sprintf("--max-count=%d", DefaultMaxSurvivalCommits),
		"--first-parent",
		"-m",
		"--reverse", // chronological order: track line births -> subsequent 14d rewrites in O(N)!
		"-p", "-U0", "-w", "--ignore-all-space", "-M40%",
		"--format=LOUP_COMMIT\x1f%H\x1f%aI\x1f%an\x1f%ae",
		"--", ".",
		":(glob,exclude)**/*.lock", ":(glob,exclude)**/package-lock.json", ":(glob,exclude)**/pnpm-lock.yaml",
		":(glob,exclude)**/go.sum", ":(glob,exclude)**/*.min.js", ":(glob,exclude)**/*.min.css",
		":(glob,exclude)**/vendor/**", ":(glob,exclude)**/node_modules/**", ":(glob,exclude)**/*.meta",
		":(glob,exclude)**/*.prefab", ":(glob,exclude)**/*.unity", ":(glob,exclude)**/*.pb.go",
	)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	var commits []hunkCommit
	var parseErr error
	doneParse := make(chan struct{})
	go func() {
		defer close(doneParse)
		commits, parseErr = parseSinglePassLogReader(pr)
		_, _ = io.Copy(io.Discard, pr)
	}()

	waitErr := gitrepo.RunCmdWithTreeKill(runCtx, cmd)
	_ = pw.Close()
	<-doneParse
	_ = pr.Close()

	if waitErr != nil {
		lowErr := strings.ToLower(stderr.String())
		if strings.Contains(lowErr, "does not have any commits yet") || strings.Contains(lowErr, "ambiguous argument") {
			return EvaluateSurvivalFromCommitsWithGraph(nil, minCommits, lookbackDays, g), nil
		}
		return nil, fmt.Errorf("git log survival pass: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	if parseErr != nil {
		return nil, fmt.Errorf("parse git log survival pass: %w", parseErr)
	}
	return EvaluateSurvivalFromCommitsWithGraph(commits, minCommits, lookbackDays, g), nil
}

// EvaluateSurvivalFromCommits computes 14-day rework deterministically from parsed chronological commits,
// tracking line coordinate shifts across insertions/deletions, file deletions, and renames.
func EvaluateSurvivalFromCommits(commits []hunkCommit, minCommits, lookbackDays int) *SurvivalReport {
	return EvaluateSurvivalFromCommitsWithGraph(commits, minCommits, lookbackDays, nil)
}

// EvaluateSurvivalFromCommitsWithGraph uses `g.FileDomain` when `g != nil`.
func EvaluateSurvivalFromCommitsWithGraph(commits []hunkCommit, minCommits, lookbackDays int, g *graph.Graph) *SurvivalReport {
	rep := &SurvivalReport{WindowDays: lookbackDays}

	type lineBirth struct {
		ts        time.Time
		domain    string
		lineStart int
		lineEnd   int
		count     int
		rewritten int
	}

	// file -> active line birth windows within the last 14 days
	birthsByFile := make(map[string][]*lineBirth)
	modAdded := make(map[string]int)
	modRewritten := make(map[string]int)
	modCommits := make(map[string]int)
	fileAdded := make(map[string]int)
	fileRewritten := make(map[string]int)

	for _, c := range commits {
		if isBotAuthor(c.author) || isBotAuthor(c.email) {
			rep.BotCommitsSkipped++
			continue
		}
		nonBulkFiles := 0
		for fp := range c.files {
			if !isGeneratedOrVendorSurvivalPath(fp) {
				nonBulkFiles++
			}
		}
		if nonBulkFiles == 0 {
			nonBulkFiles = c.fileCnt
		}
		if nonBulkFiles > DefaultMaxChangesetFiles {
			rep.BulkCommitsSkipped++
			continue
		}
		rep.CommitsScanned++
		seenDom := make(map[string]bool)

		// Apply file renames deterministically (snapshot before mutating so swapped/chained renames never race!).
		if len(c.renames) > 0 {
			newPaths := make([]string, 0, len(c.renames))
			for np := range c.renames {
				newPaths = append(newPaths, np)
			}
			slices.Sort(newPaths)
			moved := make(map[string][]*lineBirth, len(newPaths))
			for _, np := range newPaths {
				op := c.renames[np]
				if op == "" || op == np {
					continue
				}
				if prev, ok := birthsByFile[op]; ok {
					moved[np] = prev
					delete(birthsByFile, op)
				}
			}
			for _, np := range newPaths {
				if prev, ok := moved[np]; ok {
					birthsByFile[np] = append(birthsByFile[np], prev...)
				}
			}
		}

		for file, hunks := range c.files {
			if isGeneratedOrVendorSurvivalPath(file) {
				continue
			}
			dom := graph.InferDomain(file)
			if g != nil {
				dom = g.FileDomain(file)
			}
			if !seenDom[dom] {
				seenDom[dom] = true
				modCommits[dom]++
			}
			active := birthsByFile[file]

			// 1. Prune births older than 14 days before applying current commit's hunks.
			var prevBirths []*lineBirth
			for _, b := range active {
				if c.ts.Sub(b.ts) <= SurvivalWindowDays*24*time.Hour {
					prevBirths = append(prevBirths, b)
				}
			}

			// 2. Apply all commit hunks (in pre-commit old coordinates) against existing births,
			//    crediting deletions/rewrites and splitting surviving births cleanly around interior hunks
			//    so newly inserted middle lines are never misattributed to older births!
			var kept []*lineBirth
			for _, b := range prevBirths {
				// First compute credit & track surviving old-coordinate sub-intervals of [b.lineStart, b.lineEnd].
				type seg struct{ lo, hi int }
				surviving := []seg{{lo: b.lineStart, hi: b.lineEnd}}
				for _, h := range hunks {
					if h.oldCnt <= 0 {
						continue
					}
					delStart := h.oldStart
					delEnd := h.oldStart + h.oldCnt - 1
					if b.rewritten < b.count {
						if ov := overlapLen(delStart, delEnd, b.lineStart, b.lineEnd); ov > 0 {
							credit := min(ov, b.count-b.rewritten)
							b.rewritten += credit
							modRewritten[b.domain] += credit
							fileRewritten[file] += credit
						}
					}
					var nextSegs []seg
					for _, s := range surviving {
						if delEnd < s.lo || delStart > s.hi {
							nextSegs = append(nextSegs, s)
							continue
						}
						if delStart > s.lo {
							nextSegs = append(nextSegs, seg{lo: s.lo, hi: delStart - 1})
						}
						if delEnd < s.hi {
							nextSegs = append(nextSegs, seg{lo: delEnd + 1, hi: s.hi})
						}
					}
					surviving = nextSegs
				}
				if b.rewritten >= b.count || len(surviving) == 0 {
					continue
				}
				// Also split surviving intervals around pure interior insertions so new lines aren't enclosed!
				for _, h := range hunks {
					if h.oldCnt == 0 && h.newCnt > 0 {
						var nextSegs []seg
						for _, s := range surviving {
							if h.oldStart >= s.lo && h.oldStart < s.hi {
								nextSegs = append(nextSegs, seg{lo: s.lo, hi: h.oldStart})
								nextSegs = append(nextSegs, seg{lo: h.oldStart + 1, hi: s.hi})
							} else {
								nextSegs = append(nextSegs, s)
							}
						}
						surviving = nextSegs
					}
				}
				// Map each surviving old-coordinate line strictly into post-commit coordinates.
				shiftPoint := func(oldLine int) int {
					sh := 0
					for _, h := range hunks {
						if h.oldCnt > 0 {
							delEnd := h.oldStart + h.oldCnt - 1
							if delEnd < oldLine {
								sh += h.newCnt - h.oldCnt
							}
						} else if h.newCnt > 0 {
							if h.oldStart < oldLine {
								sh += h.newCnt
							}
						}
					}
					return max(1, oldLine+sh)
				}
				remaining := b.count - b.rewritten
				for _, s := range surviving {
					if remaining <= 0 {
						break
					}
					segLen := s.hi - s.lo + 1
					segCount := min(segLen, remaining)
					remaining -= segCount
					newLo := shiftPoint(s.lo)
					newHi := max(newLo, shiftPoint(s.hi))
					kept = append(kept, &lineBirth{
						ts:        b.ts,
						domain:    b.domain,
						lineStart: newLo,
						lineEnd:   newHi,
						count:     segCount,
					})
				}
			}

			// 3. Record newly added lines in post-commit coordinates.
			for _, h := range hunks {
				if h.newCnt > 0 {
					start := max(1, h.newStart)
					modAdded[dom] += h.newCnt
					fileAdded[file] += h.newCnt
					kept = append(kept, &lineBirth{
						ts:        c.ts,
						domain:    dom,
						lineStart: start,
						lineEnd:   start + h.newCnt - 1,
						count:     h.newCnt,
					})
				}
			}
			if len(kept) == 0 {
				delete(birthsByFile, file)
			} else {
				birthsByFile[file] = kept
			}
		}
	}

	if minCommits > 0 && rep.CommitsScanned < minCommits {
		rep.InsufficientHistory = true
	}

	totalAdded, totalRewritten := 0, 0
	for dom, added := range modAdded {
		if added == 0 {
			continue
		}
		rew := min(modRewritten[dom], added)
		totalAdded += added
		totalRewritten += rew
		rep.Modules = append(rep.Modules, ModuleRework{
			Domain:          dom,
			AddedLines:      added,
			RewrittenIn14d:  rew,
			ReworkRate:      float64(rew) / float64(added),
			CommitsAnalyzed: modCommits[dom],
		})
	}
	slices.SortFunc(rep.Modules, func(a, b ModuleRework) int {
		if c := cmp.Compare(b.ReworkRate, a.ReworkRate); c != 0 {
			return c
		}
		return cmp.Compare(a.Domain, b.Domain)
	})
	for fp, added := range fileAdded {
		if added < 10 {
			continue
		}
		rew := min(fileRewritten[fp], added)
		if rew == 0 {
			continue
		}
		rep.TopReworkFiles = append(rep.TopReworkFiles, FileRework{
			Path:           fp,
			AddedLines:     added,
			RewrittenIn14d: rew,
			ReworkRate:     float64(rew) / float64(added),
		})
	}
	slices.SortFunc(rep.TopReworkFiles, func(a, b FileRework) int {
		if c := cmp.Compare(b.ReworkRate, a.ReworkRate); c != 0 {
			return c
		}
		if c := cmp.Compare(b.RewrittenIn14d, a.RewrittenIn14d); c != 0 {
			return c
		}
		return cmp.Compare(a.Path, b.Path)
	})
	if len(rep.TopReworkFiles) > 12 {
		rep.TopReworkFiles = rep.TopReworkFiles[:12]
	}
	if totalAdded > 0 {
		rep.OverallReworkRate = float64(totalRewritten) / float64(totalAdded)
	}
	return rep
}

func parseSinglePassLog(raw []byte) ([]hunkCommit, error) {
	return parseSinglePassLogReader(bytes.NewReader(raw))
}

// parseSinglePassLogReader streams git diff output line-by-line via bufio.Reader
// (handles arbitrarily long minified lines without hitting bufio.Scanner token limits).
func parseSinglePassLogReader(r io.Reader) ([]hunkCommit, error) {
	var commits []hunkCommit
	var cur *hunkCommit
	var curFile, oldFile, renameFrom string
	inHeader := false

	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if len(line) == 0 && errors.Is(err, io.EOF) {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if rest, ok := strings.CutPrefix(line, "LOUP_COMMIT\x1f"); ok {
			if cur != nil {
				cur.fileCnt = len(cur.files)
				commits = append(commits, *cur)
			}
			parts := strings.Split(rest, "\x1f")
			if len(parts) < 3 {
				cur = nil
				if errors.Is(err, io.EOF) {
					break
				}
				continue
			}
			ts, _ := time.Parse(time.RFC3339, parts[1])
			email := ""
			if len(parts) >= 4 {
				email = parts[3]
			}
			cur = &hunkCommit{
				sha:     parts[0],
				ts:      ts,
				author:  parts[2],
				email:   email,
				files:   make(map[string][]lineChange),
				renames: make(map[string]string),
			}
			curFile, oldFile, renameFrom = "", "", ""
			inHeader = true
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		if cur != nil {
			if strings.HasPrefix(line, "diff --git ") {
				inHeader = true
				curFile, oldFile, renameFrom = "", "", ""
			} else if inHeader {
				if rest, ok := strings.CutPrefix(line, "rename from "); ok {
					renameFrom = filepath.ToSlash(strings.TrimSpace(rest))
				} else if rest, ok := strings.CutPrefix(line, "rename to "); ok {
					to := filepath.ToSlash(strings.TrimSpace(rest))
					cur.renames[to] = renameFrom
					curFile = to
					if _, exists := cur.files[curFile]; !exists {
						cur.files[curFile] = nil
					}
				} else if rest, ok := strings.CutPrefix(line, "--- a/"); ok {
					oldFile = filepath.ToSlash(strings.TrimSpace(rest))
				} else if line == "--- /dev/null" {
					oldFile = ""
				} else if rest, ok := strings.CutPrefix(line, "+++ b/"); ok {
					curFile = filepath.ToSlash(strings.TrimSpace(rest))
					if _, exists := cur.files[curFile]; !exists {
						cur.files[curFile] = nil
					}
				} else if line == "+++ /dev/null" {
					curFile = oldFile
					if curFile != "" {
						if _, exists := cur.files[curFile]; !exists {
							cur.files[curFile] = nil
						}
					}
				} else if curFile != "" && strings.HasPrefix(line, "@@ ") {
					inHeader = false
					if lc, ok := parseHunkHeader(line); ok {
						cur.files[curFile] = append(cur.files[curFile], lc)
					}
				}
			} else if curFile != "" && strings.HasPrefix(line, "@@ ") {
				if lc, ok := parseHunkHeader(line); ok {
					cur.files[curFile] = append(cur.files[curFile], lc)
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if cur != nil {
		cur.fileCnt = len(cur.files)
		commits = append(commits, *cur)
	}
	return commits, nil
}

// parseHunkHeader parses `@@ -oldStart,oldCount +newStart,newCount @@` into lineChange.
func parseHunkHeader(line string) (lineChange, bool) {
	rest, ok := strings.CutPrefix(line, "@@ ")
	if !ok {
		return lineChange{}, false
	}
	hdr, _, ok := strings.Cut(rest, " @@")
	if !ok {
		return lineChange{}, false
	}
	fields := strings.Fields(hdr)
	if len(fields) < 2 {
		return lineChange{}, false
	}
	oldStart, oldCnt := parseRangeToken(strings.TrimPrefix(fields[0], "-"))
	newStart, newCnt := parseRangeToken(strings.TrimPrefix(fields[1], "+"))
	return lineChange{
		oldStart: oldStart,
		oldCnt:   oldCnt,
		newStart: newStart,
		newCnt:   newCnt,
	}, true
}

func parseRangeToken(tok string) (start, count int) {
	s, c, hasComma := strings.Cut(tok, ",")
	start, _ = strconv.Atoi(s)
	if !hasComma {
		return start, 1
	}
	count, _ = strconv.Atoi(c)
	return start, count
}

func overlapLen(aStart, aEnd, bStart, bEnd int) int {
	lo := max(aStart, bStart)
	hi := min(aEnd, bEnd)
	if hi < lo {
		return 0
	}
	return hi - lo + 1
}

func isGeneratedOrVendorSurvivalPath(rel string) bool {
	l := strings.ToLower(filepath.ToSlash(rel))
	if strings.HasPrefix(l, "vendor/") || strings.Contains(l, "/vendor/") ||
		strings.HasPrefix(l, "node_modules/") || strings.Contains(l, "/node_modules/") ||
		strings.HasPrefix(l, "docs/loup/") || strings.HasPrefix(l, ".loup/context/") {
		return true
	}
	for _, suf := range []string{".lock", ".sum", ".pb.go", "_gen.go", ".generated.go", ".min.js", ".min.css", ".snap"} {
		if strings.HasSuffix(l, suf) {
			return true
		}
	}
	return false
}

func isBotAuthor(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "" {
		return false
	}
	return strings.Contains(l, "[bot]") || strings.Contains(l, "dependabot") ||
		strings.Contains(l, "renovate") || strings.Contains(l, "github-actions") ||
		strings.Contains(l, "snyk-bot") || strings.Contains(l, "mergify") ||
		strings.Contains(l, "pre-commit-ci") || strings.Contains(l, "release-please") ||
		strings.Contains(l, "codecov") || strings.HasSuffix(l, "-bot")
}
