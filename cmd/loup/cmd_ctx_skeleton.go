package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func wrapPromptContext(mode, body string) string {
	trimmed := strings.TrimRight(body, "\n")
	if trimmed == "" {
		return ""
	}
	return fmt.Sprintf("<loup_context mode=%q>\n%s\n</loup_context>\n", mode, trimmed)
}

type surgicalBatchItem struct {
	kind    string // sym | range | line
	relFile string
	sym     symbolTarget
	lr      lineRangeTarget
	fl      fileLineTarget
}

// tryRunUnifiedSurgicalBatch handles homogeneous OR mixed batches of `file#Sym`, `file#L10-L40`,
// and `file:line` targets in ONE local AST parse pass (<30ms, zero full-repo graph build!).
// Returns `(handled, exitCode)`.
func tryRunUnifiedSurgicalBatch(
	ctx context.Context,
	repo *gitrepo.Repo,
	cfg config.Config,
	posArgs []string,
	offsetFlag, maxLinesFlag, budget int,
	explainFlag, promptFlag bool,
	cmdStart time.Time,
	surgicalParserFor func([]string) astcore.Parser,
	appendSymbolExplain func(out, mode, detail string, rawBytes, rawLines, outLines int) string,
) (bool, int) {
	if len(posArgs) == 0 {
		return false, model.ExitOK
	}
	items := make([]surgicalBatchItem, 0, len(posArgs))
	relPaths := make([]string, 0, len(posArgs))
	seenRel := make(map[string]bool, len(posArgs))
	addRel := func(rel string) {
		if rel != "" && !seenRel[rel] {
			seenRel[rel] = true
			relPaths = append(relPaths, rel)
		}
	}
	kindsSeen := make(map[string]bool, 3)
	for _, a := range posArgs {
		if lr, ok := parseLineRangeTarget(repo.TopLevel, a); ok {
			items = append(items, surgicalBatchItem{kind: "range", relFile: lr.RelFile, lr: lr})
			addRel(lr.RelFile)
			kindsSeen["range"] = true
			continue
		}
		if st, ok := parseSymbolTarget(repo.TopLevel, a); ok && st.RelFile != "" {
			items = append(items, surgicalBatchItem{kind: "sym", relFile: st.RelFile, sym: st})
			addRel(st.RelFile)
			kindsSeen["sym"] = true
			continue
		}
		if fl, ok := parseFileLineTarget(repo.TopLevel, a); ok {
			items = append(items, surgicalBatchItem{kind: "line", relFile: fl.RelFile, fl: fl})
			addRel(fl.RelFile)
			kindsSeen["line"] = true
			continue
		}
		return false, model.ExitOK
	}
	if len(items) == 0 || len(relPaths) == 0 {
		return false, model.ExitOK
	}

	localFiles, preloaded := parseLocalFilesForSurgicalRead(repo.TopLevel, surgicalParserFor(relPaths), relPaths)
	var combined strings.Builder
	totalRawBytes, totalRawLines, totalOutLines := 0, 0, 0
	countedFile := make(map[string]bool, len(relPaths))
	for i, it := range items {
		var out string
		var rb, rl, ol int
		var err error
		switch it.kind {
		case "sym":
			out, rb, rl, ol, err = renderSymbolReadBatchWithCache(repo.TopLevel, localFiles, preloaded, []symbolTarget{it.sym}, offsetFlag, maxLinesFlag, true, false)
			// Only fall back to full-graph + SCIP for homogeneous symbol-only batches (never drop mixed range/line items!)
			if (err != nil || ol == 0) && len(kindsSeen) == 1 && graph.HasSCIPFiles(repo.TopLevel) {
				return false, model.ExitOK
			}
		case "range":
			out, rb, rl, ol, err = renderLineRangeReadWithCache(repo.TopLevel, localFiles, preloaded, it.lr, maxLinesFlag)
		case "line":
			out, rb, rl, ol, err = renderFileLineTargetWithCache(repo.TopLevel, localFiles, preloaded, it.fl, maxLinesFlag)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "loup ctx: %v\n", err)
			return true, model.ExitRuntimeError
		}
		if i > 0 {
			combined.WriteByte('\n')
		}
		combined.WriteString(out)
		if !countedFile[it.relFile] {
			countedFile[it.relFile] = true
			totalRawBytes += rb
			totalRawLines += rl
		}
		totalOutLines += ol
	}
	modeLabel := "surgical-batch"
	cmdCls := "ctx_symbol"
	offsetVal := offsetFlag
	if len(kindsSeen) == 1 {
		switch {
		case kindsSeen["sym"]:
			modeLabel = "symbol-read"
			cmdCls = "ctx_symbol"
		case kindsSeen["range"]:
			modeLabel = "line-range"
			cmdCls = "ctx_range"
			offsetVal = items[0].lr.StartLine
		case kindsSeen["line"]:
			modeLabel = "file-line-symbol"
			cmdCls = "ctx_line"
			offsetVal = items[0].fl.Line
		}
	}
	outStr := appendSymbolExplain(combined.String(), modeLabel, "zero full-repo graph build; local AST parse", totalRawBytes, totalRawLines, totalOutLines)
	if promptFlag {
		outStr = wrapPromptContext(modeLabel, outStr)
	}
	fmt.Print(outStr)
	if cfg.Analytics.Enabled {
		headSHA, _ := repo.HeadSHA(ctx)
		recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", cmdCls, totalRawBytes, totalRawLines, outStr, totalOutLines, offsetVal, cmdTelemetryMeta{
			DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
			BudgetTokens: budget,
		})
	}
	return true, model.ExitOK
}

// runCtxSkeleton implements `loup ctx --skeleton <dir|files...>`: parses ONLY the requested local files/dirs
// via os.OpenRoot + ParseFileLight (<40ms, zero full-repo graph build!), emitting dense symbol-boundary
// skeletons capped strictly within `--budget`.
func runCtxSkeleton(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, targets []string, budgetTokens int, promptMode bool, cmdStart time.Time) int {
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "loup ctx --skeleton: requires at least one file or directory target")
		return model.ExitRuntimeError
	}
	const maxSkeletonFiles = 120
	var relPaths []string
	seen := make(map[string]bool)
	addFile := func(rel string) {
		norm := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "./"))
		if norm == "" || seen[norm] || len(relPaths) >= maxSkeletonFiles {
			return
		}
		if config.IsVendoredPath(norm) || strings.HasPrefix(norm, ".git/") {
			return
		}
		seen[norm] = true
		relPaths = append(relPaths, norm)
	}
	for _, rawT := range targets {
		if len(relPaths) >= maxSkeletonFiles {
			break
		}
		rel := gitrepo.ToRepoRel(repo.TopLevel, rawT)
		if rel == "" {
			// SECURITY MF-1: Only allow explicit repo-root `"."` fallback; NEVER fall back to
			// raw `filepath.IsLocal` when `ToRepoRel` rejected an intermediate escaping symlink!
			if filepath.Clean(strings.ReplaceAll(strings.TrimSpace(rawT), `\`, "/")) == "." {
				rel = "."
			}
		}
		if rel == "" {
			continue
		}
		abs := repo.TopLevel
		if rel != "." {
			abs = filepath.Join(repo.TopLevel, filepath.FromSlash(rel))
		}
		info, err := os.Lstat(abs)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if !info.IsDir() {
			addFile(rel)
			continue
		}
		_ = filepath.WalkDir(abs, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				switch strings.ToLower(name) {
				case ".git", "node_modules", "vendor", "dist", "build", ".next", ".venv", "venv", "__pycache__", "target":
					return filepath.SkipDir
				}
				return nil
			}
			if len(relPaths) >= maxSkeletonFiles {
				return filepath.SkipAll
			}
			if subRel := gitrepo.ToRepoRel(repo.TopLevel, p); subRel != "" {
				if !astcore.IsTestFile(subRel) {
					addFile(subRel)
				}
			}
			return nil
		})
	}
	slices.Sort(relPaths)
	if len(relPaths) == 0 {
		fmt.Fprintln(os.Stderr, "loup ctx --skeleton: no supported repository-local files matched")
		return model.ExitRuntimeError
	}

	allBuiltin := true
	for _, rp := range relPaths {
		if !astcore.IsCoreBuiltinPath(rp) {
			allBuiltin = false
			break
		}
	}
	var parser astcore.Parser
	if allBuiltin {
		parser = astcore.NewParser()
	} else {
		parser = astcore.NewParserWithRepo(repo.TopLevel)
	}
	localFiles, preloaded := parseLocalFilesForSurgicalRead(repo.TopLevel, parser, relPaths)
	if len(localFiles) == 0 {
		msg := "loup ctx --skeleton: 0 parseable source files matched.\n"
		if graph.HasSCIPFiles(repo.TopLevel) {
			msg = "loup ctx --skeleton: no locally parsed AST files matched (SCIP index present; run `loup ctx <target>` for SCIP-backed lookup).\n"
		}
		if promptMode {
			msg = wrapPromptContext("skeleton", msg)
		}
		fmt.Print(msg)
		return model.ExitOK
	}

	charBudget := max(600, budgetTokens*4)
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP SKELETON (%d file(s)) ===\n", len(localFiles))
	emittedFiles := 0
	rawBytes, rawLines := 0, 0
	for _, ff := range localFiles {
		rem := charBudget - b.Len()
		if rem < 120 {
			fmt.Fprintf(&b, "...(+%d more file(s) omitted to stay within --budget %d tok)\n", len(localFiles)-emittedFiles, budgetTokens)
			break
		}
		block := docs.FormatDenseFileSkeleton(ff, min(rem, max(300, charBudget/max(1, min(len(localFiles), 8)))))
		if block == "" {
			continue
		}
		if b.Len()+len(block) > charBudget && emittedFiles > 0 {
			fmt.Fprintf(&b, "...(+%d more file(s) omitted to stay within --budget %d tok)\n", len(localFiles)-emittedFiles, budgetTokens)
			break
		}
		b.WriteString(block)
		emittedFiles++
		if raw := preloaded[ff.Path]; len(raw) > 0 {
			rawBytes += len(raw)
			rawLines += strings.Count(string(raw), "\n") + 1
		}
	}
	out := b.String()
	if promptMode {
		out = wrapPromptContext("skeleton", out)
	}
	fmt.Print(out)
	if cfg.Analytics.Enabled && rawBytes > 0 {
		headSHA, _ := repo.HeadSHA(ctx)
		recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_skeleton", rawBytes, rawLines, out, strings.Count(out, "\n"), 0, cmdTelemetryMeta{
			DurationMs:   max(1, int(time.Since(cmdStart).Milliseconds())),
			BudgetTokens: budgetTokens,
			Truncated:    strings.Contains(out, "omitted to stay within --budget"),
		})
	}
	return model.ExitOK
}
