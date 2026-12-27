package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

var (
	errFrameGenericRe = model.NewLazyRegexp(`([A-Za-z0-9_./\\-]+\.(?:go|ts|tsx|js|jsx|mts|mjs|cjs|py|rs|cs|java|kt|kts|c|cc|cpp|cxx|h|hpp|rb|php|swift|dart|vue|svelte)):(\d+)(?::\d+)?`)
	errFramePythonRe  = model.NewLazyRegexp(`File\s+"([^"]+\.py)",\s+line\s+(\d+)`)
	errFrameCSharpRe  = model.NewLazyRegexp(`\bin\s+([^\r\n:]+\.cs):line\s+(\d+)`)
	unityMetaGUIDRe   = model.NewLazyRegexp(`(?m)^guid:\s*([0-9a-fA-F]{32})\s*$`)
)

// runCtxFromError implements `loup ctx --from-error <path|->`: parses repo-local file:line frames
// from a compiler/test error or stacktrace (strictly read-only!) and prints bounded enclosing symbols + imports.
func runCtxFromError(ctx context.Context, repo *gitrepo.Repo, cfg config.Config, source string, budgetTokens, maxLines int) int {
	const maxErrInputBytes = 256 * 1024
	var raw []byte
	var err error
	if source == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, maxErrInputBytes))
	} else {
		relSrc := gitrepo.ToRepoRel(repo.TopLevel, source)
		if relSrc == "" {
			clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(strings.ReplaceAll(source, `\`, "/"))), "./")
			if clean != "" && !strings.HasPrefix(clean, "/") && filepath.IsLocal(filepath.FromSlash(clean)) {
				relSrc = clean
			}
		}
		if relSrc == "" || !filepath.IsLocal(filepath.FromSlash(relSrc)) {
			fmt.Fprintf(os.Stderr, "loup ctx --from-error: path %q must be inside repository root (or pass '-' for stdin)\n", source)
			return model.ExitRuntimeError
		}
		root, oErr := os.OpenRoot(repo.TopLevel)
		if oErr != nil {
			fmt.Fprintf(os.Stderr, "loup ctx --from-error: %v\n", oErr)
			return model.ExitRuntimeError
		}
		f, fErr := root.Open(filepath.FromSlash(relSrc))
		if fErr != nil {
			_ = root.Close()
			fmt.Fprintf(os.Stderr, "loup ctx --from-error: %v\n", fErr)
			return model.ExitRuntimeError
		}
		raw, err = io.ReadAll(io.LimitReader(f, maxErrInputBytes))
		_ = f.Close()
		_ = root.Close()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "loup ctx --from-error: %v\n", err)
		return model.ExitRuntimeError
	}
	frames := extractRepoLocalErrorFrames(repo.TopLevel, string(raw), 6)
	if len(frames) == 0 {
		fmt.Println("loup ctx --from-error: no repository-local file:line frames found in input.")
		return model.ExitOK
	}
	relPaths := make([]string, 0, len(frames))
	seenRel := make(map[string]bool, len(frames))
	for _, fr := range frames {
		if !seenRel[fr.RelFile] {
			seenRel[fr.RelFile] = true
			relPaths = append(relPaths, fr.RelFile)
		}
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
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP ERROR CONTEXT (%d frame(s)) ===\n", len(frames))
	totalRawBytes, totalRawLines, totalOutLines := 0, 0, 0
	counted := make(map[string]bool, len(relPaths))
	perFrameLines := min(max(maxLines, 40), 120)
	for i, fr := range frames {
		if i > 0 {
			b.WriteByte('\n')
		}
		out, rb, rl, ol, fErr := renderFileLineTargetWithCache(repo.TopLevel, localFiles, preloaded, fr, perFrameLines)
		if fErr != nil {
			continue
		}
		b.WriteString(out)
		if !counted[fr.RelFile] {
			counted[fr.RelFile] = true
			totalRawBytes += rb
			totalRawLines += rl
		}
		totalOutLines += ol
	}
	outStr := b.String()
	if budgetTokens > 0 && len(outStr) > budgetTokens*4 {
		cut := budgetTokens * 4
		for cut > 0 && !utf8.RuneStart(outStr[cut]) {
			cut--
		}
		if nl := strings.LastIndexByte(outStr[:cut], '\n'); nl > cut/2 {
			cut = nl
		}
		outStr = outStr[:cut] + fmt.Sprintf("\n... (truncated to --budget %d tok)\n", budgetTokens)
	}
	fmt.Print(outStr)
	if cfg.Analytics.Enabled && totalRawBytes > 0 {
		headSHA, _ := repo.HeadSHA(ctx)
		recordSymbolReadSavings(sharedRunsDir(repo), resolveTelemetryBranch(repo), headSHA, "ctx", "ctx_error", totalRawBytes, totalRawLines, outStr, totalOutLines, 0)
	}
	return model.ExitOK
}

func extractRepoLocalErrorFrames(repoRoot, text string, maxFrames int) []fileLineTarget {
	if repoRoot == "" || strings.TrimSpace(text) == "" {
		return nil
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil
	}
	defer root.Close()
	var out []fileLineTarget
	seen := make(map[string]bool)
	tryAdd := func(rawPath, lineStr string) {
		if len(out) >= maxFrames {
			return
		}
		ln, aErr := strconv.Atoi(strings.TrimSpace(lineStr))
		if aErr != nil || ln <= 0 {
			return
		}
		norm := strings.ReplaceAll(strings.TrimSpace(rawPath), `\`, "/")
		norm = strings.TrimPrefix(norm, "file://")
		rel := gitrepo.ToRepoRel(repoRoot, norm)
		if rel == "" {
			clean := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(norm)), "./")
			if clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || clean == ".." {
				return
			}
			rel = clean
		}
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			return
		}
		if info, sErr := root.Stat(filepath.FromSlash(rel)); sErr != nil || info.IsDir() {
			return
		}
		key := rel + ":" + strconv.Itoa(ln)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, fileLineTarget{RelFile: rel, Line: ln})
	}
	for _, m := range errFramePythonRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}
	for _, m := range errFrameCSharpRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}
	for _, m := range errFrameGenericRe.FindAllStringSubmatch(text, -1) {
		tryAdd(m[1], m[2])
	}
	return out
}

// recentCommitIntentForPaths returns up to `limit` compact `<shortSHA> (<YYYY-MM-DD>) <subject>` lines
// via *gitrepo.Repo (direct git binary, Job Object tree-kill, WaitDelay=50ms, neutral locale).
func recentCommitIntentForPaths(ctx context.Context, repo *gitrepo.Repo, rels []string, limit int) []string {
	if repo == nil {
		return nil
	}
	return repo.RecentCommitSubjectsForPaths(ctx, rels, limit)
}

// scanUnityMetaGUIDRefsForTargets performs a strictly bounded (<=400ms, max 2000 files, <=2 MiB/file,
// `%YAML` header required, skipping Library/Packages/Assets/Plugins) reverse-ref scan for Unity `.cs.meta`
// GUIDs inside `.unity`, `.prefab`, and `.asset` YAML files so `loup ctx --impact` warns agents when a
// script rename/refactor affects serialized Unity scenes/prefabs/ScriptableObjects.
func scanUnityMetaGUIDRefsForTargets(repoRoot string, rels []string) string {
	if repoRoot == "" || len(rels) == 0 {
		return ""
	}
	type scriptGUID struct {
		rel  string
		guid []byte
	}
	var targets []scriptGUID
	for _, rel := range rels {
		if !strings.HasSuffix(strings.ToLower(rel), ".cs") {
			continue
		}
		metaPath := filepath.Join(repoRoot, filepath.FromSlash(rel)+".meta")
		raw, err := os.ReadFile(metaPath)
		if err != nil || len(raw) == 0 {
			continue
		}
		if m := unityMetaGUIDRe.FindStringSubmatch(string(raw)); len(m) >= 2 {
			targets = append(targets, scriptGUID{
				rel:  rel,
				guid: []byte("guid: " + strings.ToLower(m[1])),
			})
		}
	}
	if len(targets) == 0 {
		return ""
	}
	var assetsDirs []string
	topo := config.DiscoverWorkspace(repoRoot)
	for _, u := range topo.Units {
		if u.Kind == config.ArchetypeUnity {
			cand := filepath.Join(repoRoot, filepath.FromSlash(u.Root), "Assets")
			if info, err := os.Stat(cand); err == nil && info.IsDir() {
				assetsDirs = append(assetsDirs, cand)
			}
		}
	}
	if len(assetsDirs) == 0 {
		cand := filepath.Join(repoRoot, "Assets")
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			assetsDirs = append(assetsDirs, cand)
		}
	}
	if len(assetsDirs) == 0 {
		return ""
	}

	const (
		maxScanFiles     = 2000
		maxAssetBytes    = 2 * 1024 * 1024
		scanTimeBudget   = 400 * time.Millisecond
		yamlHeaderPrefix = "%YAML"
	)
	deadline := time.Now().Add(scanTimeBudget)
	scanned := 0
	partial := false
	hitsByScript := make(map[string][]string, len(targets))

	for _, assetsDir := range assetsDirs {
		if partial {
			break
		}
		_ = filepath.WalkDir(assetsDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if config.IsEngineCacheDirName(name) || strings.EqualFold(name, "Plugins") {
					return filepath.SkipDir
				}
				return nil
			}
			if scanned >= maxScanFiles || time.Now().After(deadline) {
				partial = true
				return fs.SkipAll
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext != ".unity" && ext != ".prefab" && ext != ".asset" {
				return nil
			}
			scanned++
			info, sErr := d.Info()
			if sErr != nil || info.Size() == 0 || info.Size() > maxAssetBytes {
				return nil
			}
			raw, rErr := os.ReadFile(p)
			if rErr != nil || !bytes.HasPrefix(raw, []byte(yamlHeaderPrefix)) {
				return nil
			}
			low := bytes.ToLower(raw)
			relAsset, rErr := filepath.Rel(repoRoot, p)
			if rErr != nil {
				return nil
			}
			relAsset = filepath.ToSlash(relAsset)
			for _, t := range targets {
				if bytes.Contains(low, t.guid) {
					hitsByScript[t.rel] = append(hitsByScript[t.rel], relAsset)
				}
			}
			return nil
		})
	}

	var b strings.Builder
	for _, t := range targets {
		hits := hitsByScript[t.rel]
		if len(hits) == 0 {
			continue
		}
		shown := hits[:min(8, len(hits))]
		extra := ""
		if len(hits) > len(shown) {
			extra = fmt.Sprintf(" (+%d more)", len(hits)-len(shown))
		}
		partNote := ""
		if partial {
			partNote = " [partial scan]"
		}
		fmt.Fprintf(&b, "Unity Scene/Prefab Refs (%s, %d%s): %s%s\n", t.rel, len(hits), partNote, strings.Join(shown, ", "), extra)
	}
	return b.String()
}
