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
	"github.com/seaG7/Loup/internal/verify"
)

func mcpToolSchemas(allowMemoryWrite, allowAutofix bool) []map[string]any {
	ro := map[string]any{"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false}
	verifyAnn := ro
	verifyProps := map[string]any{
		"stage": map[string]any{"type": "string", "enum": []string{"local", "pr"}},
		"base":  map[string]any{"type": "string"},
	}
	if allowAutofix {
		verifyAnn = map[string]any{"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false}
		verifyProps["auto_fix"] = map[string]any{"type": "boolean"}
	}
	memActions := []string{"search", "handoff"}
	memDesc := "Search institutional memory or record ephemeral session handoff notes."
	if allowMemoryWrite {
		memActions = append(memActions, "save", "reverify")
		memDesc = "Search institutional memory, record ephemeral session handoff notes, save an AST-anchored invariant, or reverify stale anchors."
	}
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
			"description": "Posting-list BM25F + trigram + structural CST (--ast) search across code, KB notes, docs, and project memory.",
			"annotations": ro,
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":         map[string]any{"type": "string"},
					"ast_pattern":   map[string]any{"type": "string"},
					"lang":          map[string]any{"type": "string"},
					"include_tests": map[string]any{"type": "boolean"},
					"limit":         map[string]any{"type": "integer"},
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
			"description": "Run Loup deterministic verification gate (anti-cheat, security, boundaries, broken callers) returning compact AgentFixPacket JSON.",
			"annotations": verifyAnn,
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": verifyProps,
			},
		},
		{
			"name":        "loup_memory",
			"description": memDesc,
			"annotations": map[string]any{"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false},
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"action"},
				"properties": map[string]any{
					"action":     map[string]any{"type": "string", "enum": memActions},
					"query":      map[string]any{"type": "string"},
					"id":         map[string]any{"type": "string"},
					"scope":      map[string]any{"type": "string"},
					"kind":       map[string]any{"type": "string"},
					"text":       map[string]any{"type": "string"},
					"supersedes": map[string]any{"type": "string"},
					"anchors":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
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
	designCapsule := maybeBuildDesignCapsuleForContext(ctx, snap.repo, snap.cfg, snap.workingFiles, cleanTargets, args.Task)
	return docs.ContextSliceMulti(snap.repoRoot, snap.g, snap.files, snap.workingFiles, docs.ContextOptions{
		BudgetTokens:  budget,
		Targets:       cleanTargets,
		Seeds:         extraSeeds,
		DiffNote:      diffNote,
		BranchHandoff: handoff,
		DesignCapsule: designCapsule,
		KBDirs:        snap.cfg.Docs.KBDirs,
		Notes:         snap.notes,
		Sections:      snap.sections,
		DocsPreloaded: true,
		ActiveRules:   snap.activeRules,
		MemoryRecords:  snap.memRecords,
		SearchIndex:    snap.searchIdx,
		DocSearchIndex: snap.docSearchIdx,
		Hotspots:       cachedHotspots,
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
		rawQ := strings.TrimSpace(cmp.Or(args.Query, args.Name))
		q := strings.ToLower(rawQ)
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
				qual := s.Name
				if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
					qual = s.ParentSym + "." + s.Name
				}
				low := strings.ToLower(qual)
				r := 0
				switch {
				case low == q || strings.ToLower(s.Name) == q:
					r = 4
				case strings.HasPrefix(low, q) || strings.HasSuffix(low, "."+q):
					r = 3
				case strings.Contains(low, q):
					r = 2
				case matchesCamelSubsequence(s.Name, rawQ) || matchesCamelSubsequence(qual, rawQ):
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
		type symMatch struct {
			file *astcore.FileFacts
			sym  *astcore.SymbolDecl
		}
		var matches []symMatch
		for _, f := range snap.files {
			if f == nil || (relFile != "" && f.Path != relFile) {
				continue
			}
			for i := range f.Symbols {
				s := &f.Symbols[i]
				qual := s.Name
				if s.ParentSym != "" && !strings.Contains(s.Name, ".") {
					qual = s.ParentSym + "." + s.Name
				}
				if s.Name == symName || qual == symName || strings.HasSuffix(qual, "."+symName) {
					matches = append(matches, symMatch{file: f, sym: s})
				}
			}
		}
		if len(matches) == 0 {
			return fmt.Sprintf("Symbol %q not found.", symName), nil
		}
		// Disambiguate when file is omitted and >1 symbol matches instead of silently picking an arbitrary file!
		if relFile == "" && len(matches) > 1 {
			fmt.Fprintf(&b, "Multiple symbols match %q (%d matches); re-call with `file`:\n", symName, len(matches))
			for _, m := range matches[:min(15, len(matches))] {
				fmt.Fprintf(&b, "- %s#L%d-L%d [%s]: %s\n", m.file.Path, m.sym.StartLine, m.sym.EndLine, m.sym.Kind, cmp.Or(m.sym.Signature, m.sym.Name))
			}
			return b.String(), nil
		}
		targetFile := matches[0].file
		targetSym := matches[0].sym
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
					if s.Name == symName || strings.HasSuffix(s.Name, "."+symName) {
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
					if s.Name == symName || strings.HasSuffix(s.Name, "."+symName) {
						targets = append(targets, refTarget{file: f.Path, sym: s.Name})
					}
				}
			}
		}
		if len(targets) == 0 {
			return fmt.Sprintf("No symbol %q found.", symName), nil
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
		Stage   string `json:"stage"`
		Base    string `json:"base"`
		AutoFix bool   `json:"auto_fix"`
	}
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	if args.AutoFix && !cache.allowAutofix {
		return "", fmt.Errorf("auto_fix is disabled in read-only MCP mode; start server with `loup mcp --allow-autofix`")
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
	repo, cfg, _ := openRepoTrustedFromHead(ctx)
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
		return `{"schema_version":1,"verdict":"pass","blocker_count":0,"advisory_count":0,"items":[]}`, nil
	}
	if args.AutoFix && headRef != "" {
		return "", fmt.Errorf("auto_fix is only allowed on the local working tree")
	}
	trustedRef := cmp.Or(diffBase, "HEAD")
	cfg = verify.LoadTrustedPolicyConfig(ctx, repo, trustedRef, cfg)
	parser := verify.LoadTrustedParser(ctx, repo, trustedRef, astcore.NewParser())

	runPass := func(curChanges []gitrepo.FileChange, useCache bool) (*verify.Report, error) {
		var files []*astcore.FileFacts
		var g *graph.Graph
		var workingFiles []string
		if useCache {
			if snap, sErr := cache.getSnapshot(ctx); sErr == nil && snap != nil && snap.parserSpecHash == astcore.ParserSpecHash(parser) {
				files, g, workingFiles = snap.files, snap.g, snap.workingFiles
			}
		}
		if g == nil {
			files, g, workingFiles = indexRepo(ctx, repo, parser)
		}
		kbCfg := cfg
		kbCfg.Docs.KBDirs = trustedKBDirsFromRef(ctx, repo, trustedRef, cfg.Docs.KBDirs)
		kbNotes, _ := indexDocs(ctx, repo, kbCfg, workingFiles)
		return verify.Run(ctx, repo, parser, curChanges, verify.Options{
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
	}

	rep, err := runPass(changes, true)
	if err != nil {
		return "", err
	}
	appliedEdits := 0
	if args.AutoFix && cache.allowAutofix && headRef == "" {
		allowed := make(map[string]bool, len(changes))
		for _, ch := range changes {
			allowed[ch.Path] = true
		}
		fixRes, fErr := verify.ApplyFixes(rep.Findings, verify.AutoFixOptions{
			RepoRoot:     repo.TopLevel,
			FixTests:     false, // Hard-locked false for MCP autofix
			FixExternal:  false, // Hard-locked false for MCP autofix
			Parser:       parser,
			AllowedFiles: allowed,
		})
		if fErr != nil {
			return "", fErr
		}
		if fixRes != nil && fixRes.AppliedEdits > 0 {
			appliedEdits = fixRes.AppliedEdits
			cache.invalidate()
			if newChanges, _, _, _, c2 := resolveDiffChanges(ctx, repo, cfg, args.Base, false); c2 == -1 {
				if rep2, r2Err := runPass(newChanges, false); r2Err == nil {
					rep = rep2
				}
			}
		}
	}

	pkt := verify.BuildAgentFixPacket(rep, "loup check --format agent")
	if len(pkt.Items) > 20 {
		pkt.Truncated += len(pkt.Items) - 20
		pkt.Items = pkt.Items[:20]
	}
	// Strip raw byte-offset Fix structs to keep MCP payload compact while retaining `has_autofix: bool`!
	for i := range pkt.Items {
		pkt.Items[i].Fix = nil
	}
	if appliedEdits > 0 {
		out := map[string]any{
			"applied_edits": appliedEdits,
			"packet":        pkt,
		}
		raw, _ := json.Marshal(out)
		return string(raw), nil
	}
	raw, _ := json.Marshal(pkt)
	return string(raw), nil
}

// matchesCamelSubsequence matches CamelCase/snake_case initialisms like "SBR" -> "SymbolBlastRadius".
func matchesCamelSubsequence(sym, query string) bool {
	if len(query) < 2 || len(query) > len(sym) {
		return false
	}
	var initials []byte
	for i := 0; i < len(sym); i++ {
		c := sym[i]
		isWordStart := i == 0 || sym[i-1] == '_' || sym[i-1] == '.' ||
			(c >= 'A' && c <= 'Z' && (sym[i-1] >= 'a' && sym[i-1] <= 'z'))
		if isWordStart && ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			initials = append(initials, c)
		}
	}
	ql := strings.ToLower(query)
	qi := 0
	for _, ch := range initials {
		if ch == ql[qi] {
			qi++
			if qi == len(ql) {
				return true
			}
		}
	}
	return false
}
