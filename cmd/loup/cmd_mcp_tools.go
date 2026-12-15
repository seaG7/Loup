package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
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
					"mode":        map[string]any{"type": "string", "enum": []string{"find", "read", "refs", "trace"}},
					"query":       map[string]any{"type": "string"},
					"file":        map[string]any{"type": "string"},
					"name":        map[string]any{"type": "string"},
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
	out := docs.ContextSliceMulti(snap.repoRoot, snap.g, snap.files, snap.workingFiles, docs.ContextOptions{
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
		recordContextSavings(snap.repo.CacheDir(), snap.headSHA, "mcp", "mcp_context", cleanTargets, snap.files, out)
	}
	return out, nil
}

func runMCPSymbol(ctx context.Context, rawArgs json.RawMessage, cache *mcpSessionCache) (string, error) {
	var args struct {
		Mode       string `json:"mode"`
		Query      string `json:"query"`
		File       string `json:"file"`
		Name       string `json:"name"`
		Depth      int    `json:"depth"`
		OffsetLine int    `json:"offset_line"`
		MaxLines   int    `json:"max_lines"`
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
		symStart := max(1, targetSym.StartLine)
		symEnd := min(len(lines), max(symStart, targetSym.EndLine))
		sl := symStart
		if args.OffsetLine > sl {
			sl = min(args.OffsetLine, symEnd)
		}
		maxLines := args.MaxLines
		if maxLines <= 0 {
			maxLines = 250
		}
		maxLines = min(maxLines, 250)
		el := min(symEnd, sl+maxLines-1)
		fmt.Fprintf(&b, "=== %s#%s (L%d-L%d of L%d-L%d) ===\n", targetFile.Path, targetSym.Name, sl, el, symStart, symEnd)
		for ln := sl; ln <= el; ln++ {
			fmt.Fprintf(&b, "%4d | %s\n", ln, lines[ln-1])
		}
		if el < symEnd {
			fmt.Fprintf(&b, "... (%d more lines; call loup_symbol(mode=\"read\", file=%q, name=%q, offset_line=%d) to continue)\n",
				symEnd-el, targetFile.Path, targetSym.Name, el+1)
		}
		out := b.String()
		if snap.cfg.Analytics.Enabled && len(raw) > len(out) {
			saved := (len(raw) - len(out)) / 4
			if saved > 0 {
				_ = analytics.AppendRunEvent(snap.repo.CacheDir(), model.CommitRunEvent{
					Timestamp:      time.Now().UTC(),
					CommitSHA:      snap.headSHA,
					Source:         "mcp",
					CmdClass:       "mcp_symbol_read",
					Passed:         true,
					DigestRawLines: len(lines),
					DigestOutLines: el - sl + 1,
					TokensSavedEst: saved,
				})
			}
		}
		return out, nil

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
