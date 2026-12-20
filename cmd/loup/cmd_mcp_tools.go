package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/seaG7/Loup/internal/analytics"
	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
)

func mcpToolSchemas(allowAutofix bool) []map[string]any {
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
	return []map[string]any{
		{
			"name":        "loup_impact",
			"description": "Compute symbol-level 1-hop callers, 2-hop blast radius, paired tests, rules, and invariants for files or file#Symbol.",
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
			"name":        "loup_context",
			"description": "Retrieve branch diff handoff (diff: true) or compact architecture skeletons, active rules, and invariants.",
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
			"name":        "loup_verify",
			"description": "Run Loup commit integrity gate returning compact AgentFixPacket JSON.",
			"annotations": verifyAnn,
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": verifyProps,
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
	case "loup_impact":
		text, toolErr = runMCPImpact(ctx, params.Arguments, cache)
	case "loup_verify":
		text, toolErr = runMCPVerify(ctx, params.Arguments, cache)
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
