package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

func mcpToolSchemas() []map[string]any {
	ro := map[string]any{"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false}
	return []map[string]any{
		{
			"name":        "loup_context",
			"description": "Retrieve RRF+PPR architecture skeletons, active rules, invariants, memory, branch handoff, and paired tests.",
			"annotations": ro,
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"targets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"diff":    map[string]any{"type": "boolean"},
					"task":    map[string]any{"type": "string"},
					"budget":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "loup_symbol",
			"description": "Surgical symbol navigation without full-file reads: find symbols, read exact AST body, list callers/refs, or trace call chains.",
			"annotations": ro,
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"mode"},
				"properties": map[string]any{
					"mode":  map[string]any{"type": "string", "enum": []string{"find", "read", "refs", "trace"}},
					"query": map[string]any{"type": "string"},
					"file":  map[string]any{"type": "string"},
					"name":  map[string]any{"type": "string"},
					"depth": map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "loup_search",
			"description": "2-stage BM25F + trigram search across code bodies, KB notes, docs, and project memory.",
			"annotations": ro,
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"query"},
				"properties": map[string]any{
					"query": map[string]any{"type": "string"},
					"limit": map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "loup_impact",
			"description": "Compute symbol-level 1-hop callers, 2-hop blast radius, symbol-ranked paired tests, rules, and invariants for files or file#Symbol.",
			"annotations": ro,
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"paths"},
				"properties": map[string]any{
					"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			"name":        "loup_verify",
			"description": "Run Loup deterministic verification gate (anti-cheat, security, boundaries, broken callers) on current changes.",
			"annotations": ro,
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"stage": map[string]any{"type": "string", "enum": []string{"local", "pr"}},
					"base":  map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "loup_memory",
			"description": "Search institutional memory, record ephemeral session handoff notes, or (with --allow-memory-write) save a typed invariant.",
			"annotations": map[string]any{"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false},
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"action"},
				"properties": map[string]any{
					"action": map[string]any{"type": "string", "enum": []string{"search", "handoff", "save"}},
					"query":  map[string]any{"type": "string"},
					"scope":  map[string]any{"type": "string"},
					"kind":   map[string]any{"type": "string"},
					"text":   map[string]any{"type": "string"},
				},
			},
		},
	}
}

func handleMCPToolCall(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, cache *mcpSessionCache) mcpResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32602, Message: "invalid tool call params"}}
	}

	var text string
	var toolErr error
	switch params.Name {
	case "loup_context":
		text, toolErr = runMCPContext(ctx, params.Arguments, cache)
	case "loup_symbol":
		text, toolErr = runMCPSymbol(ctx, params.Arguments, cache)
	case "loup_search":
		text, toolErr = runMCPSearch(ctx, params.Arguments, cache)
	case "loup_impact":
		text, toolErr = runMCPImpact(ctx, params.Arguments, cache)
	case "loup_verify":
		text, toolErr = runMCPVerify(ctx, params.Arguments, cache)
	case "loup_memory":
		text, toolErr = runMCPMemory(ctx, params.Arguments, cache)
	default:
		return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)}}
	}

	if toolErr != nil {
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": "error: " + toolErr.Error()}},
				"isError": true,
			},
		}
	}
	if len(text) > mcpMaxOutputBytes {
		text = truncateUTF8Safe(text, mcpMaxOutputBytes-32) + "\n... (truncated to 32KiB cap)"
	}
	return mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
		},
	}
}

func runMCPContext(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Targets []string `json:"targets"`
		Diff    bool     `json:"diff"`
		Task    string   `json:"task"`
		Budget  int      `json:"budget"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return "", err
	}
	budget := args.Budget
	if budget <= 0 {
		if strings.TrimSpace(args.Task) != "" {
			budget = 800
		} else {
			budget = 1600
		}
	}
	budget = min(max(budget, 100), 8000)

	var cleanTargets []string
	for _, t := range args.Targets {
		if len(cleanTargets) >= 20 {
			break
		}
		trimmed := strings.TrimSpace(t)
		if trimmed == "" {
			continue
		}
		if strings.ContainsAny(trimmed, `/\`) || strings.Contains(trimmed, "..") {
			if rel := gitrepo.ToRepoRel(snap.repoRoot, trimmed); rel != "" {
				cleanTargets = append(cleanTargets, rel)
			}
			continue
		}
		cleanTargets = append(cleanTargets, trimmed)
	}
	var diffNote string
	var extraSeeds []string
	var handoff []string
	if args.Diff {
		parser := astcore.NewParserWithRepo(snap.repoRoot)
		diffTargets, dSeeds, dNote, dHandoff, hasChanges := buildDiffContextBundle(ctx, snap.repo, snap.cfg, parser, snap.files, snap.g, "")
		if hasChanges {
			diffNote = dNote
			extraSeeds = dSeeds
			handoff = dHandoff
			cleanTargets = append(diffTargets, cleanTargets...)
		}
	}
	cachedHotspots := analytics.LoadCachedHotspots(snap.repo.CacheDir(), snap.headSHA, snap.g, cleanTargets)
	return docs.ContextSliceMulti(snap.repoRoot, snap.g, snap.files, snap.workingFiles, docs.ContextOptions{
		BudgetTokens:  budget,
		Targets:       cleanTargets,
		Seeds:         extraSeeds,
		DiffNote:      diffNote,
		BranchHandoff: handoff,
		KBDirs:        snap.cfg.Docs.KBDirs,
		Notes:         snap.notes,
		Sections:      snap.sections,
		DocsPreloaded: true,
		ActiveRules:   snap.activeRules,
		MemoryRecords: snap.memRecords,
		SearchIndex:   snap.searchIdx,
		Hotspots:      cachedHotspots,
		TaskQuery:     args.Task,
	}), nil
}

func runMCPSymbol(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Mode  string `json:"mode"`
		Query string `json:"query"`
		File  string `json:"file"`
		Name  string `json:"name"`
		Depth int    `json:"depth"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return "", fmt.Errorf("invalid loup_symbol arguments")
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return "", err
	}
	relFile := ""
	if strings.TrimSpace(args.File) != "" {
		relFile = gitrepo.ToRepoRel(snap.repoRoot, args.File)
		if relFile == "" {
			return "", fmt.Errorf("file must stay inside repository root")
		}
	}

	var b strings.Builder
	switch strings.ToLower(strings.TrimSpace(args.Mode)) {
	case "find":
		q := strings.ToLower(strings.TrimSpace(cmp.Or(args.Query, args.Name)))
		if q == "" {
			return "", fmt.Errorf("query or name is required for mode=find")
		}
		type hit struct {
			file string
			sym  astcore.SymbolDecl
			rank int
		}
		var hits []hit
		for _, f := range snap.files {
			if f == nil || (relFile != "" && f.Path != relFile) {
				continue
			}
			for _, s := range f.Symbols {
				low := strings.ToLower(s.Name)
				r := 0
				switch {
				case low == q:
					r = 3
				case strings.HasPrefix(low, q) || strings.HasSuffix(low, "."+q):
					r = 2
				case strings.Contains(low, q):
					r = 1
				}
				if r > 0 {
					hits = append(hits, hit{file: f.Path, sym: s, rank: r})
				}
			}
		}
		slices.SortFunc(hits, func(a, b hit) int {
			if c := cmp.Compare(b.rank, a.rank); c != 0 {
				return c
			}
			if a.sym.Exported != b.sym.Exported {
				if a.sym.Exported {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(a.file, b.file); c != 0 {
				return c
			}
			return cmp.Compare(a.sym.StartLine, b.sym.StartLine)
		})
		if len(hits) == 0 {
			return fmt.Sprintf("No symbols matching %q.", q), nil
		}
		limit := min(20, len(hits))
		fmt.Fprintf(&b, "=== SYMBOLS MATCHING %q (%d shown of %d) ===\n", q, limit, len(hits))
		for _, h := range hits[:limit] {
			tokEst := max(8, h.sym.LineCount*8)
			fmt.Fprintf(&b, "- %s#L%d-L%d [%s, ~%d tok]: %s\n", h.file, h.sym.StartLine, h.sym.EndLine, h.sym.Kind, tokEst, cmp.Or(h.sym.Signature, h.sym.Name))
		}
		return b.String(), nil

	case "read":
		symName := strings.TrimSpace(cmp.Or(args.Name, args.Query))
		if symName == "" {
			return "", fmt.Errorf("name is required for mode=read")
		}
		var targetFile *astcore.FileFacts
		var targetSym *astcore.SymbolDecl
		for _, f := range snap.files {
			if f == nil || (relFile != "" && f.Path != relFile) {
				continue
			}
			for i := range f.Symbols {
				s := &f.Symbols[i]
				if s.Name == symName || strings.HasSuffix(s.Name, "."+symName) {
					targetFile = f
					targetSym = s
					break
				}
			}
			if targetSym != nil {
				break
			}
		}
		if targetFile == nil || targetSym == nil {
			return fmt.Sprintf("Symbol %q not found.", symName), nil
		}
		// SECURITY: strictly confined via os.OpenRoot (rejects symlink escapes!)
		root, rErr := os.OpenRoot(snap.repoRoot)
		if rErr != nil {
			return "", rErr
		}
		defer root.Close()
		raw, rErr := root.ReadFile(targetFile.Path)
		if rErr != nil {
			return "", rErr
		}
		lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		sl := max(1, targetSym.StartLine)
		el := min(len(lines), max(sl, targetSym.EndLine))
		if el-sl > 250 {
			el = sl + 250
		}
		fmt.Fprintf(&b, "=== %s#%s (L%d-L%d) ===\n", targetFile.Path, targetSym.Name, sl, el)
		for ln := sl; ln <= el; ln++ {
			fmt.Fprintf(&b, "%4d | %s\n", ln, lines[ln-1])
		}
		return b.String(), nil

	case "refs":
		symName := strings.TrimSpace(cmp.Or(args.Name, args.Query))
		if symName == "" {
			return "", fmt.Errorf("name is required for mode=refs")
		}
		type refTarget struct {
			file string
			sym  string
		}
		var targets []refTarget
		if relFile != "" {
			matchedCanonical := false
			if ff, ok := snap.filesByPath[relFile]; ok && ff != nil {
				for _, s := range ff.Symbols {
					if s.Exported && (s.Name == symName || strings.HasSuffix(s.Name, "."+symName)) {
						targets = append(targets, refTarget{file: relFile, sym: s.Name})
						matchedCanonical = true
					}
				}
			}
			if !matchedCanonical {
				targets = append(targets, refTarget{file: relFile, sym: symName})
			}
		} else {
			for _, f := range snap.files {
				if f == nil {
					continue
				}
				for _, s := range f.Symbols {
					if s.Exported && (s.Name == symName || strings.HasSuffix(s.Name, "."+symName)) {
						targets = append(targets, refTarget{file: f.Path, sym: s.Name})
					}
				}
			}
		}
		if len(targets) == 0 {
			return fmt.Sprintf("No exported symbol %q found.", symName), nil
		}
		total := 0
		for _, mt := range targets[:min(5, len(targets))] {
			callers := snap.g.CallersOfSymbol(mt.file, mt.sym)
			fmt.Fprintf(&b, "=== REFS TO %s#%s (%d caller(s)) ===\n", mt.file, mt.sym, len(callers))
			for _, c := range callers[:min(25, len(callers))] {
				enc := ""
				if c.CallerSym != "" {
					enc = " in " + c.CallerSym
				}
				fmt.Fprintf(&b, "- %s:%d%s [%s, conf=%s]\n", c.CallerFile, c.Line, enc, c.Kind, c.Confidence.Label())
				total++
			}
		}
		if total == 0 {
			b.WriteString("(0 resolved callers)\n")
		}
		return b.String(), nil

	case "trace":
		if relFile == "" && strings.TrimSpace(args.Name) == "" {
			return "", fmt.Errorf("file or name is required for mode=trace")
		}
		startFile := relFile
		startSym := strings.TrimSpace(args.Name)
		if startFile == "" {
			for _, f := range snap.files {
				if f == nil {
					continue
				}
				for _, s := range f.Symbols {
					if s.Name == startSym {
						startFile = f.Path
						break
					}
				}
				if startFile != "" {
					break
				}
			}
		}
		depth := min(max(cmp.Or(args.Depth, 4), 1), 6)
		edges := snap.g.TraceSymbolFlow(startFile, startSym, depth)
		if len(edges) == 0 {
			return fmt.Sprintf("No outgoing call chain resolved from %s#%s.", startFile, startSym), nil
		}
		fmt.Fprintf(&b, "=== CALL TRACE: %s#%s (depth <= %d) ===\n", startFile, startSym, depth)
		for _, e := range edges {
			fmt.Fprintf(&b, "  [d=%d] %s#%s -> %s#%s (%s)\n", e.Depth, e.FromFile, e.FromSym, e.ToFile, e.ToSym, e.Confidence.Label())
		}
		return b.String(), nil

	default:
		return "", fmt.Errorf("unknown mode %q (expected find | read | refs | trace)", args.Mode)
	}
}

func runMCPSearch(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Query string `json:"query"`
		Limit int    `json:"limit"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Query) == "" {
		return "", fmt.Errorf("query is required")
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return "", err
	}
	limit := min(max(cmp.Or(args.Limit, 10), 1), 25)
	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP SEARCH: %s ===\n", args.Query)

	if snap.searchIdx != nil {
		codeHits := snap.searchIdx.Search(args.Query, limit)
		if len(codeHits) > 0 {
			b.WriteString("[Code Files]\n")
			for _, h := range codeHits {
				loc := 0
				if ff := snap.filesByPath[h.Path]; ff != nil {
					loc = ff.LineCount
				}
				fmt.Fprintf(&b, "- %s (%d LOC, score=%.4f) -> use loup_context or loup_symbol(read)\n", h.Path, loc, h.Score)
			}
		}
		memHits := snap.searchIdx.SearchMemories(args.Query, 5)
		if len(memHits) > 0 {
			b.WriteString("[Project Memory]\n")
			for _, m := range memHits {
				fmt.Fprintf(&b, "- [%s:%s] (%s) %s\n", m.Kind, m.Scope, m.ID, m.Text)
			}
		}
	}
	if len(snap.notes) > 0 || len(snap.sections) > 0 {
		docHits := docindex.SearchBM25(args.Query, snap.notes, snap.sections, 6)
		if len(docHits) > 0 {
			b.WriteString("[KB & Docs]\n")
			for _, dh := range docHits {
				if dh.IsNote {
					fmt.Fprintf(&b, "- [KB] %s (%s, ~%d tok)\n", dh.Note.Title, dh.Note.File, dh.Note.TokenCount)
				} else {
					fmt.Fprintf(&b, "- [Doc] %s#L%d-L%d (%s, ~%d tok)\n", dh.Section.SourceFile, dh.Section.StartLine, dh.Section.EndLine, dh.Section.Heading, dh.Section.TokenCount)
				}
			}
		}
	}
	return b.String(), nil
}

func runMCPImpact(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Paths []string `json:"paths"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || len(args.Paths) == 0 {
		return "", fmt.Errorf("paths array is required")
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return "", err
	}
	var rels []string
	var symTargets [][2]string
	for _, p := range args.Paths {
		if len(rels) >= 50 {
			break
		}
		filePart, symPart, hasSym := strings.Cut(p, "#")
		if rel := gitrepo.ToRepoRel(snap.repoRoot, filePart); rel != "" {
			rels = append(rels, rel)
			if hasSym && strings.TrimSpace(symPart) != "" {
				symTargets = append(symTargets, [2]string{rel, strings.TrimSpace(symPart)})
			}
		}
	}
	if len(rels) == 0 {
		return "", fmt.Errorf("no valid repository-local paths provided")
	}
	blast1 := snap.g.RankedBlastRadius(rels, 1)
	blast2 := snap.g.RankedBlastRadius(rels, 2)
	paired := graph.FindPairedTests(snap.g, snap.files, snap.workingFiles, rels)
	cmds := graph.InferTestCommands(snap.repoRoot, paired)

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP IMPACT (%d target(s)) ===\n", len(rels))
	fmt.Fprintf(&b, "Targets: %s\n", strings.Join(rels, ", "))
	for _, st := range symTargets {
		callers := snap.g.CallersOfSymbol(st[0], st[1])
		fmt.Fprintf(&b, "Symbol Callers (%s#%s, %d):", st[0], st[1], len(callers))
		for i, c := range callers[:min(8, len(callers))] {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, " %s:%d", c.CallerFile, c.Line)
		}
		b.WriteByte('\n')
	}
	if len(blast1) > 0 {
		fmt.Fprintf(&b, "Direct Callers (1-hop, %d): %s\n", len(blast1), strings.Join(blast1[:min(12, len(blast1))], ", "))
	}
	if len(blast2) > len(blast1) {
		fmt.Fprintf(&b, "2-Hop Blast Radius: %d file(s)\n", len(blast2))
	}
	if len(paired) > 0 {
		fmt.Fprintf(&b, "Paired Tests: %s\n", strings.Join(paired[:min(8, len(paired))], ", "))
	}
	if len(cmds) > 0 {
		fmt.Fprintf(&b, "Run Commands: %s\n", strings.Join(cmds, " ; "))
	}
	for _, r := range snap.activeRules {
		for _, sc := range r.Scope {
			matched := false
			for _, rp := range rels {
				if graph.MatchGlobPath(sc, rp) {
					matched = true
					break
				}
			}
			if matched {
				fmt.Fprintf(&b, "Rule [%s]: %s\n", r.ID, cmp.Or(r.Message, r.Description))
				break
			}
		}
	}
	relSet := make(map[string]bool, len(rels))
	for _, rp := range rels {
		relSet[rp] = true
	}
	for _, f := range snap.files {
		if f != nil && relSet[f.Path] {
			for _, inv := range f.Invariants {
				fmt.Fprintf(&b, "Invariant (%s:%d): %s\n", f.Path, inv.Line, inv.Text)
			}
		}
	}
	for _, m := range docindex.SortMemoriesBySpecificity(snap.memRecords) {
		for _, rp := range rels {
			if docindex.MemoryScopeMatchesPath(rp, m.Scope) {
				fmt.Fprintf(&b, "Memory [%s:%s]: %s\n", m.Kind, m.Scope, m.Text)
				break
			}
		}
	}
	return b.String(), nil
}

func runMCPVerify(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Stage string `json:"stage"`
		Base  string `json:"base"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	if args.Base != "" {
		if strings.HasPrefix(args.Base, "-") || strings.Contains(args.Base, "..") || !mcpSafeGitRefRe.MatchString(args.Base) {
			return "", fmt.Errorf("invalid base git ref %q", args.Base)
		}
	}
	stage := strings.ToLower(strings.TrimSpace(args.Stage))
	if stage != "" && stage != "local" && stage != "pr" {
		return "", fmt.Errorf("invalid stage %q (expected local | pr)", args.Stage)
	}

	// SECURITY: load trusted config, parser, and rules STRICTLY from diffBase (NEVER untrusted working tree)!
	repo, cfg := openRepoTrustedFromHead(ctx)
	if repo == nil {
		return "", fmt.Errorf("not inside a git repository")
	}
	// Never trust HEAD:loup.toml's git.default_branch to pick diffBase (prevents feature-branch self-diff bypass)!
	if args.Base == "" {
		cfg.Git.DefaultBranch = ""
	}
	changes, diffBase, headRef, headSHA, code := resolveDiffChanges(ctx, repo, cfg, args.Base, false)
	if code != -1 {
		return "loup_verify: no diff available", nil
	}
	if len(changes) == 0 {
		return "loup_verify: PASS (0 files changed)", nil
	}
	trustedRef := cmp.Or(diffBase, "HEAD")
	cfg = verify.LoadTrustedPolicyConfig(ctx, repo, trustedRef, cfg)
	parser := verify.LoadTrustedParser(ctx, repo, trustedRef, astcore.NewParser())

	// Reuse warm snapshot files/graph ONLY when ParserSpecHash matches trustedBaseParser!
	var files []*astcore.FileFacts
	var g *graph.Graph
	var workingFiles []string
	if snap, sErr := cache.getSnapshot(ctx); sErr == nil && snap != nil && snap.parserSpecHash == astcore.ParserSpecHash(parser) {
		files, g, workingFiles = snap.files, snap.g, snap.workingFiles
	} else {
		files, g, workingFiles = indexRepo(ctx, repo, parser)
	}

	kbCfg := cfg
	kbCfg.Docs.KBDirs = trustedKBDirsFromRef(ctx, repo, trustedRef, cfg.Docs.KBDirs)
	kbNotes, _ := indexDocs(ctx, repo, kbCfg, workingFiles)

	rep, err := verify.Run(ctx, repo, parser, changes, verify.Options{
		BaseRef:             diffBase,
		HeadRef:             headRef,
		Stage:               cmp.Or(stage, string(verify.StageLocal)),
		CurrentSHA:          headSHA,
		Config:              cfg,
		CustomRules:         nil, // Strictly loaded from BaseRef inside verify.Run!
		Graph:               g,
		RepoFiles:           files,
		WorkingFiles:        workingFiles,
		KBNotes:             kbNotes,
		Mutate:              false,
		TrustedPolicyLoaded: true,
		TrustedParserLoaded: true,
	})
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "loup_verify: %d blocker(s), %d advisory (%d files | stage=%s risk=%s(%d/100))\n",
		rep.BlockerCount, rep.AdvisoryCount, rep.FilesChecked, rep.Stage, strings.ToUpper(rep.Risk.Tier), rep.Risk.Score)
	shown := 0
	activeTotal := rep.BlockerCount + rep.AdvisoryCount
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			continue
		}
		if shown >= 20 {
			fmt.Fprintf(&b, "... (+%d more active findings)\n", activeTotal-shown)
			break
		}
		shown++
		fmt.Fprintf(&b, "- [%s] %s %s:%d — %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, f.File, f.Line, f.Message)
		if f.FixHint != "" {
			fmt.Fprintf(&b, "  fix: %s\n", f.FixHint)
		}
	}
	return b.String(), nil
}

func runMCPMemory(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Action string `json:"action"`
		Query  string `json:"query"`
		Scope  string `json:"scope"`
		Kind   string `json:"kind"`
		Text   string `json:"text"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return "", fmt.Errorf("invalid loup_memory arguments")
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(args.Action)) {
	case "search":
		q := strings.TrimSpace(args.Query)
		var hits []model.MemoryRecord
		if q != "" && snap.searchIdx != nil {
			hits = snap.searchIdx.SearchMemories(q, 10)
		} else {
			hits = docindex.SortMemoriesBySpecificity(snap.memRecords)
		}
		if len(hits) == 0 {
			return "(no matching memory records)", nil
		}
		var b strings.Builder
		for _, m := range hits[:min(12, len(hits))] {
			fmt.Fprintf(&b, "- [%s:%s] (%s) %s\n", m.Kind, m.Scope, m.ID, m.Text)
		}
		return b.String(), nil

	case "handoff":
		note := docindex.SanitizeMemoryText(args.Text)
		if note == "" || docindex.HasUnsafePromptRunes([]byte(args.Text)) {
			return "", fmt.Errorf("safe non-empty text is required for handoff")
		}
		if runes := []rune(note); len(runes) > 240 {
			note = string(runes[:237]) + "..."
		}
		if err := appendBoundedSessionHandoff(snap.repo.CacheDir(), note); err != nil {
			return "", err
		}
		return "Saved ephemeral session handoff note.", nil

	case "save":
		// SECURITY: repo writes via MCP are strictly opt-in (--allow-memory-write)!
		if !cache.allowMemoryWrite {
			return "", fmt.Errorf("loup_memory(action:\"save\") is disabled in default read-only MCP mode; restart with `loup mcp --allow-memory-write` or run `loup remember`")
		}
		saved, dup, aErr := docindex.AppendMemoryRecord(snap.repoRoot, model.MemoryRecord{
			Kind:  args.Kind,
			Scope: args.Scope,
			Text:  args.Text,
		})
		if aErr != nil {
			return "", aErr
		}
		if dup {
			return fmt.Sprintf("Memory already recorded (%s for `%s`).", saved.ID, saved.Scope), nil
		}
		return fmt.Sprintf("Saved %s %s for `%s` in %s.", saved.Kind, saved.ID, saved.Scope, docindex.MemoryJSONLRelPath), nil

	default:
		return "", fmt.Errorf("unknown action %q (expected search | handoff | save)", args.Action)
	}
}
