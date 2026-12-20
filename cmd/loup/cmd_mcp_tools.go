package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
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
	memProps := map[string]any{
		"action": map[string]any{"type": "string", "enum": memActions},
		"query":  map[string]any{"type": "string"},
		"text":   map[string]any{"type": "string"},
	}
	if allowMemoryWrite {
		memActions = append(memActions, "save", "reverify")
		memDesc = "Search institutional memory, record ephemeral session handoff notes, save an AST-anchored invariant, or reverify stale anchors."
		memProps["action"] = map[string]any{"type": "string", "enum": memActions}
		memProps["id"] = map[string]any{"type": "string"}
		memProps["scope"] = map[string]any{"type": "string"}
		memProps["kind"] = map[string]any{"type": "string", "enum": []string{"invariant", "pitfall", "term", "decision", "convention"}}
		memProps["supersedes"] = map[string]any{"type": "string"}
		memProps["anchors"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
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
					"mode":        map[string]any{"type": "string", "enum": []string{"find", "read", "refs", "trace"}},
					"query":       map[string]any{"type": "string"},
					"file":        map[string]any{"type": "string"},
					"name":        map[string]any{"type": "string"},
					"targets":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"depth":       map[string]any{"type": "integer"},
					"offset_line": map[string]any{"type": "integer"},
					"max_lines":   map[string]any{"type": "integer"},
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
				"type":       "object",
				"required":   []string{"action"},
				"properties": memProps,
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
	out, ctxStats := docs.ContextSliceMultiWithStats(snap.repoRoot, snap.g, snap.files, snap.workingFiles, docs.ContextOptions{
		BudgetTokens:   budget,
		Targets:        cleanTargets,
		Seeds:          extraSeeds,
		DiffNote:       diffNote,
		BranchHandoff:  handoff,
		DesignCapsule:  designCapsule,
		KBDirs:         snap.cfg.Docs.KBDirs,
		Notes:          snap.notes,
		Sections:       snap.sections,
		DocsPreloaded:  true,
		ActiveRules:    snap.activeRules,
		MemoryRecords:  snap.memRecords,
		SearchIndex:    snap.searchIdx,
		DocSearchIndex: snap.docSearchIdx,
		Hotspots:       cachedHotspots,
		TaskQuery:      args.Task,
	})
	if wtWarns := formatOverlappingWorktreeLeases(snap.repo, cleanTargets); len(wtWarns) > 0 {
		out += "\n=== WORKTREE COLLISION WARNING ===\n" + strings.Join(wtWarns, "\n") + "\n"
	}
	if snap.cfg.Analytics.Enabled {
		mcpClass := "mcp_context"
		if args.Diff {
			mcpClass = "mcp_context_diff"
		} else if strings.TrimSpace(args.Task) != "" {
			mcpClass = "mcp_context_task"
		}
		recordContextStatsSavings(sharedRunsDir(snap.repo), resolveTelemetryBranch(snap.repo), snap.headSHA, "mcp", mcpClass, ctxStats, out)
	}
	return out, nil
}

func runMCPSymbol(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Mode       string   `json:"mode"`
		Query      string   `json:"query"`
		File       string   `json:"file"`
		Name       string   `json:"name"`
		Targets    []string `json:"targets"`
		Depth      int      `json:"depth"`
		OffsetLine int      `json:"offset_line"`
		MaxLines   int      `json:"max_lines"`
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
		var targets []symbolTarget
		for _, rawT := range args.Targets {
			if st, ok := parseSymbolTarget(snap.repoRoot, rawT); ok {
				targets = append(targets, st)
			}
		}
		if len(targets) == 0 {
			symName := strings.TrimSpace(cmp.Or(args.Name, args.Query))
			if symName == "" {
				return "", fmt.Errorf("name or targets is required for mode=read")
			}
			targets = append(targets, symbolTarget{RelFile: relFile, SymName: symName})
		}
		out, rawBytes, rawLines, outLines, rErr := renderSymbolReadBatch(snap.repoRoot, snap.files, targets, args.OffsetLine, args.MaxLines, true, true)
		if rErr != nil {
			return "", rErr
		}
		if snap.cfg.Analytics.Enabled {
			recordSymbolReadSavings(sharedRunsDir(snap.repo), resolveTelemetryBranch(snap.repo), snap.headSHA, "mcp", "mcp_symbol_read", rawBytes, rawLines, out, outLines, args.OffsetLine)
		}
		return out, nil

	case "refs":
		symName := strings.TrimSpace(cmp.Or(args.Name, args.Query))
		if symName == "" {
			return "", fmt.Errorf("name is required for mode=refs")
		}
		return renderSymbolRefs(snap.g, snap.files, snap.filesByPath, relFile, symName), nil

	case "trace":
		if relFile == "" && strings.TrimSpace(args.Name) == "" {
			return "", fmt.Errorf("file or name is required for mode=trace")
		}
		return renderSymbolTrace(snap.g, snap.files, relFile, args.Name, args.Depth), nil

	default:
		return "", fmt.Errorf("unknown mode %q (expected find | read | refs | trace)", args.Mode)
	}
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
