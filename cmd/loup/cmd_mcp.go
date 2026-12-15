package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

const (
	mcpProtocolVersionLatest = "2025-06-18"
	mcpProtocolVersionLegacy = "2024-11-05"
	mcpMaxLineBytes          = 1 * 1024 * 1024 // 1 MiB incoming frame DoS cap
	mcpMaxOutputBytes        = 32 * 1024       // 32 KiB per tool response cap
	mcpMaxConcurrentCalls    = 4
)

var mcpSafeGitRefRe = regexp.MustCompile(`^[A-Za-z0-9._/~^@+-]{1,128}$`)

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpFileStat struct {
	Size    int64
	ModNano int64
	Missing bool
}

// mcpSnapshot is an immutable copy-on-write repo index snapshot (zero data races across concurrent MCP tool calls!).
type mcpSnapshot struct {
	repo           *gitrepo.Repo
	cfg            config.Config
	repoRoot       string
	headSHA        string
	dirtySig       string
	parserSpecHash string
	statByPath     map[string]mcpFileStat
	filesByPath    map[string]*astcore.FileFacts
	files          []*astcore.FileFacts
	g              *graph.Graph
	workingFiles   []string
	notes          []model.KBNote
	sections       []model.DocSection
	activeRules    []model.RuleSpec
	memRecords     []model.MemoryRecord
	searchIdx      *docindex.CodeSearchIndex
	docSearchIdx   *docindex.DocSearchIndex
}

// mcpSessionCache holds a warm copy-on-write repo snapshot with incremental re-parse on <=15 dirty edits (<10ms).
type mcpSessionCache struct {
	mu               sync.Mutex
	buildMu          sync.Mutex // singleflight gate: prevents thundering-herd index rebuilds under concurrent tool calls
	snap             *mcpSnapshot
	gen              uint64 // monotonic invalidation generation preventing stale in-flight builds from overwriting post-autofix state
	allowMemoryWrite bool
	allowAutofix     bool
	astRebuildCount  int // tracks full code AST/graph rebuilds (0 on pure .md/.mdc/memory edits!)
}

func (c *mcpSessionCache) invalidate() {
	c.mu.Lock()
	c.gen++
	c.snap = nil
	c.mu.Unlock()
}

// cmdMCP runs Loup's zero-daemon, 6-tool stdio Micro-MCP server (<=850 tokens total schema).
// Default mode is strictly read-only (+ ephemeral session handoff); pass `--allow-memory-write` or `--allow-autofix` to enable opt-in writes.
func cmdMCP(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	allowMemWrite := fs.Bool("allow-memory-write", false, "Allow loup_memory(action:\"save\") to append records to .loup/memory.jsonl")
	allowAutofix := fs.Bool("allow-autofix", false, "Allow loup_verify(auto_fix:true) to apply safe deterministic fixes on local working tree")
	if err := fs.Parse(args); err != nil {
		return model.ExitRuntimeError
	}

	protoOut := os.Stdout
	os.Stdout = os.Stderr
	defer func() { os.Stdout = protoOut }()

	if err := runMCPServerWithFlags(ctx, os.Stdin, protoOut, *allowMemWrite, *allowAutofix); err != nil {
		fmt.Fprintf(os.Stderr, "loup mcp: %v\n", err)
		return model.ExitRuntimeError
	}
	return model.ExitOK
}

func runMCPServer(ctx context.Context, in io.Reader, out io.Writer) error {
	return runMCPServerWithFlags(ctx, in, out, false, false)
}

func runMCPServerWithOpts(ctx context.Context, in io.Reader, out io.Writer, allowMemoryWrite bool) error {
	return runMCPServerWithFlags(ctx, in, out, allowMemoryWrite, false)
}

func runMCPServerWithFlags(ctx context.Context, in io.Reader, out io.Writer, allowMemoryWrite, allowAutofix bool) error {
	var writeMu sync.Mutex
	sessCache := &mcpSessionCache{allowMemoryWrite: allowMemoryWrite, allowAutofix: allowAutofix}
	writeFrame := func(resp mcpResponse) error {
		raw, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = out.Write(append(raw, '\n'))
		return err
	}

	type mcpCancelEntry struct {
		cancel context.CancelFunc
	}
	var (
		cancelMu      sync.Mutex
		activeCancels = make(map[string]*mcpCancelEntry)
		sem           = make(chan struct{}, mcpMaxConcurrentCalls)
		wg            sync.WaitGroup
	)
	defer wg.Wait()

	reader := bufio.NewReaderSize(in, 64*1024)
	for {
		if ctx.Err() != nil {
			return nil
		}
		line, err := readBoundedLine(reader, mcpMaxLineBytes)
		if err != nil {
			if err == io.EOF {
				wg.Wait()
				return nil
			}
			_ = writeFrame(mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{Code: -32700, Message: err.Error()}})
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var req mcpRequest
		if uErr := json.Unmarshal([]byte(line), &req); uErr != nil {
			_ = writeFrame(mcpResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &mcpError{Code: -32700, Message: "invalid JSON"}})
			continue
		}

		// Handle JSON-RPC notifications (no response emitted!) including `notifications/cancelled`.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			if req.Method == "notifications/cancelled" && len(req.Params) > 0 {
				var cp struct {
					RequestID json.RawMessage `json:"requestId"`
				}
				if json.Unmarshal(req.Params, &cp) == nil && len(cp.RequestID) > 0 {
					cancelMu.Lock()
					if entry, ok := activeCancels[string(cp.RequestID)]; ok {
						entry.cancel()
					}
					cancelMu.Unlock()
				}
			}
			continue
		}

		// Dispatch `tools/call` concurrently (up to mcpMaxConcurrentCalls) WITHOUT blocking the stdin reader,
		// so `notifications/cancelled` and `ping` are ALWAYS processed immediately even under load!
		if req.Method == "tools/call" {
			idKey := string(req.ID)
			callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			entry := &mcpCancelEntry{cancel: cancel}
			cancelMu.Lock()
			activeCancels[idKey] = entry
			cancelMu.Unlock()

			wg.Add(1)
			go func(r mcpRequest, cCtx context.Context, e *mcpCancelEntry, k string) {
				defer wg.Done()
				defer func() {
					e.cancel()
					cancelMu.Lock()
					if activeCancels[k] == e {
						delete(activeCancels, k)
					}
					cancelMu.Unlock()
				}()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-cCtx.Done():
					return
				}
				resp := handleMCPToolCall(cCtx, r.ID, r.Params, sessCache)
				if cCtx.Err() == context.Canceled {
					return
				}
				_ = writeFrame(resp)
			}(req, callCtx, entry, idKey)
			continue
		}

		resp := handleMCPRequest(ctx, req, sessCache)
		if wErr := writeFrame(resp); wErr != nil {
			return wErr
		}
	}
}

func (c *mcpSessionCache) getSnapshot(ctx context.Context) (*mcpSnapshot, error) {
	repo, cfg, err := openRepoAndConfig(ctx)
	if err != nil {
		return nil, err
	}
	headSHA, _ := repo.HeadSHA(ctx)
	dirtyMap, dirtyErr := repo.DirtyAndUntrackedPaths(ctx)
	dirtySig, curStats := buildDirtyStatSigWithMap(repo.TopLevel, dirtyMap)

	c.mu.Lock()
	prev := c.snap
	c.mu.Unlock()

	if dirtyErr == nil && prev != nil && prev.repoRoot == repo.TopLevel && prev.headSHA == headSHA && prev.dirtySig == dirtySig && prev.g != nil {
		return prev, nil
	}

	// Singleflight serialize snapshot refresh so concurrent MCP calls share 1 build instead of N!
	c.buildMu.Lock()
	defer c.buildMu.Unlock()

	c.mu.Lock()
	prev = c.snap
	startGen := c.gen
	c.mu.Unlock()
	if dirtyErr == nil && prev != nil && prev.repoRoot == repo.TopLevel && prev.headSHA == headSHA && prev.dirtySig == dirtySig && prev.g != nil {
		return prev, nil
	}

	parser := astcore.NewParserWithRepo(repo.TopLevel)
	specHash := astcore.ParserSpecHash(parser)

	// Incremental Copy-on-Write fast paths:
	// 1. Docs/Memory-only edits (.md, .mdc, .loup/memory.jsonl/.md): refresh ONLY docs + memories (0 AST/graph rebuild!).
	// 2. <=15 code file edits: re-parse ONLY changed code files and rebuild lightweight in-memory CSR graph (<10ms).
	if dirtyErr == nil && prev != nil && prev.repoRoot == repo.TopLevel && prev.headSHA == headSHA && prev.parserSpecHash == specHash && prev.g != nil {
		changed := diffStatMaps(prev.statByPath, curStats)
		if len(changed) > 0 && allDocOrMemoryChanges(changed) {
			workingSet := make(map[string]bool, len(prev.workingFiles)+len(changed))
			for _, wf := range prev.workingFiles {
				workingSet[wf] = true
			}
			for _, rel := range changed {
				if st, ok := curStats[rel]; ok && st.Missing {
					delete(workingSet, rel)
				} else {
					workingSet[rel] = true
				}
			}
			nextWorking := make([]string, 0, len(workingSet))
			for wf := range workingSet {
				nextWorking = append(nextWorking, wf)
			}
			slices.Sort(nextWorking)
			notes, sections := indexDocs(ctx, repo, cfg, nextWorking)
			memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
			var nextSearch *docindex.CodeSearchIndex
			if prev.searchIdx != nil {
				copied := *prev.searchIdx
				copied.Memories = memRecs
				nextSearch = &copied
			}
			nextSnap := &mcpSnapshot{
				repo:           repo,
				cfg:            cfg,
				repoRoot:       repo.TopLevel,
				headSHA:        headSHA,
				dirtySig:       dirtySig,
				parserSpecHash: specHash,
				statByPath:     curStats,
				filesByPath:    prev.filesByPath,
				files:          prev.files,
				g:              prev.g,
				workingFiles:   nextWorking,
				notes:          notes,
				sections:       sections,
				activeRules:    prev.activeRules,
				memRecords:     memRecs,
				searchIdx:      nextSearch,
				docSearchIdx:   docindex.BuildDocSearchIndex(notes, sections),
			}
			c.mu.Lock()
			if c.gen == startGen {
				c.snap = nextSnap
			}
			c.mu.Unlock()
			return nextSnap, nil
		}
		if len(changed) > 0 && len(changed) <= 15 {
			canPatch := true
			for _, p := range changed {
				if p == "loup.toml" || strings.HasPrefix(p, ".loup/languages/") || isDocOrMemoryPath(p) {
					canPatch = false
					break
				}
			}
			if canPatch {
				root, rOpenErr := os.OpenRoot(repo.TopLevel)
				if rOpenErr == nil {
					defer root.Close()
				}
				if root != nil {
					nextByPath := make(map[string]*astcore.FileFacts, len(prev.filesByPath)+len(changed))
					for k, v := range prev.filesByPath {
						nextByPath[k] = v
					}
					workingSet := make(map[string]bool, len(prev.workingFiles)+len(changed))
					for _, wf := range prev.workingFiles {
						workingSet[wf] = true
					}
					var updatedFacts []*astcore.FileFacts
					var deletedPaths []string
					for _, rel := range changed {
						st, hasCur := curStats[rel]
						// Deleted tracked OR deleted untracked file: verify via os.OpenRoot and remove cleanly!
						info, statErr := root.Stat(rel)
						if (hasCur && st.Missing) || os.IsNotExist(statErr) {
							delete(nextByPath, rel)
							delete(workingSet, rel)
							deletedPaths = append(deletedPaths, rel)
							continue
						}
						if statErr != nil || info.IsDir() || info.Size() > 4*1024*1024 {
							continue
						}
						workingSet[rel] = true
						if _, supported := parser.Supports(rel); !supported {
							continue
						}
						if raw, rErr := root.ReadFile(rel); rErr == nil {
							if ff, pErr := parser.ParseFile(rel, gitrepo.NormalizeLF(raw)); pErr == nil && ff != nil {
								nextByPath[rel] = ff
								updatedFacts = append(updatedFacts, ff)
							}
						}
					}
					nextFiles := make([]*astcore.FileFacts, 0, len(nextByPath))
					for _, f := range nextByPath {
						nextFiles = append(nextFiles, f)
					}
					slices.SortFunc(nextFiles, func(a, b *astcore.FileFacts) int { return cmp.Compare(a.Path, b.Path) })
					nextWorking := make([]string, 0, len(workingSet))
					for wf := range workingSet {
						nextWorking = append(nextWorking, wf)
					}
					slices.Sort(nextWorking)
					nextGraph := graph.Build(repo.TopLevel, nextFiles)
					nextGraph.AttachDocs(prev.sections, prev.notes)
					activeRules, _ := rules.LoadDir(repo.TopLevel)
					memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
					searchIdx := docindex.PatchCodeSearchIndex(prev.searchIdx, repo.TopLevel, updatedFacts, deletedPaths, memRecs)

					nextSnap := &mcpSnapshot{
						repo:           repo,
						cfg:            cfg,
						repoRoot:       repo.TopLevel,
						headSHA:        headSHA,
						dirtySig:       dirtySig,
						parserSpecHash: specHash,
						statByPath:     curStats,
						filesByPath:    nextByPath,
						files:          nextFiles,
						g:              nextGraph,
						workingFiles:   nextWorking,
						notes:          prev.notes,
						sections:       prev.sections,
						activeRules:    activeRules,
						memRecords:     memRecs,
						searchIdx:      searchIdx,
						docSearchIdx:   prev.docSearchIdx,
					}
					c.mu.Lock()
					c.snap = nextSnap
					c.mu.Unlock()
					return nextSnap, nil
				}
			}
		}
	}

	// Full cold/refresh load (immutable snapshot swap under lock)
	c.astRebuildCount++
	files, g, workingFiles := indexRepo(ctx, repo, parser)
	notes, sections := indexDocs(ctx, repo, cfg, workingFiles)
	if g != nil {
		g.AttachDocs(sections, notes)
	}
	activeRules, _ := rules.LoadDir(repo.TopLevel)
	memRecs := docindex.LoadMemoryRecords(repo.TopLevel)
	searchIdx := loadRepoSearchIndex(repo, files, memRecs)

	byPath := make(map[string]*astcore.FileFacts, len(files))
	for _, f := range files {
		if f != nil {
			byPath[f.Path] = f
		}
	}
	nextSnap := &mcpSnapshot{
		repo:           repo,
		cfg:            cfg,
		repoRoot:       repo.TopLevel,
		headSHA:        headSHA,
		dirtySig:       dirtySig,
		parserSpecHash: specHash,
		statByPath:     curStats,
		filesByPath:    byPath,
		files:          files,
		g:              g,
		workingFiles:   workingFiles,
		notes:          notes,
		sections:       sections,
		activeRules:    activeRules,
		memRecords:     memRecs,
		searchIdx:      searchIdx,
		docSearchIdx:   docindex.BuildDocSearchIndex(notes, sections),
	}
	if dirtyErr == nil {
		c.mu.Lock()
		if c.gen == startGen {
			c.snap = nextSnap
		}
		c.mu.Unlock()
	}
	return nextSnap, nil
}

func isDocOrMemoryPath(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	return strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".mdc") ||
		l == docindex.MemoryJSONLRelPath || l == docindex.MemoryMDRelPath
}

func allDocOrMemoryChanges(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		if !isDocOrMemoryPath(p) {
			return false
		}
	}
	return true
}

func buildDirtyStatSigWithMap(repoRoot string, dirty map[string]bool) (string, map[string]mcpFileStat) {
	pathSet := make(map[string]bool, len(dirty)+6)
	for p := range dirty {
		pathSet[p] = true
	}
	pathSet["loup.toml"] = true
	pathSet[docindex.MemoryJSONLRelPath] = true
	pathSet[docindex.MemoryMDRelPath] = true
	pathSet[".loup/index.scip"] = true
	pathSet["index.scip"] = true
	if entries, err := os.ReadDir(filepath.Join(repoRoot, ".loup", "rules")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".toml") {
				pathSet[".loup/rules/"+e.Name()] = true
			}
		}
	}
	paths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	stats := make(map[string]mcpFileStat, len(paths))
	var b strings.Builder
	for _, p := range paths {
		if info, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(p))); err == nil {
			st := mcpFileStat{Size: info.Size(), ModNano: info.ModTime().UnixNano()}
			stats[p] = st
			fmt.Fprintf(&b, "%s:%d:%d;", p, st.Size, st.ModNano)
		} else {
			stats[p] = mcpFileStat{Missing: true}
			fmt.Fprintf(&b, "%s:del;", p)
		}
	}
	return b.String(), stats
}

func diffStatMaps(prev, cur map[string]mcpFileStat) []string {
	var changed []string
	seen := make(map[string]bool)
	for p, st := range cur {
		if pst, ok := prev[p]; !ok || pst != st {
			changed = append(changed, p)
			seen[p] = true
		}
	}
	for p := range prev {
		if !seen[p] {
			if _, ok := cur[p]; !ok {
				changed = append(changed, p)
			}
		}
	}
	slices.Sort(changed)
	return changed
}

func readBoundedLine(r *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			if len(buf) > 0 && err == io.EOF {
				return string(buf), nil
			}
			return "", err
		}
		if len(buf)+len(chunk) > limit {
			for isPrefix {
				_, isPrefix, err = r.ReadLine()
				if err != nil {
					break
				}
			}
			return "", fmt.Errorf("request exceeds %d byte limit", limit)
		}
		buf = append(buf, chunk...)
		if !isPrefix {
			return string(buf), nil
		}
	}
}

func handleMCPRequest(ctx context.Context, req mcpRequest, cache *mcpSessionCache) mcpResponse {
	switch req.Method {
	case "initialize":
		protoVer := mcpProtocolVersionLatest
		var initP struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &initP) == nil && initP.ProtocolVersion == mcpProtocolVersionLegacy {
			protoVer = mcpProtocolVersionLegacy
		}
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities":    map[string]any{"tools": map[string]any{}, "resources": map[string]any{}},
				"serverInfo":      map[string]any{"name": "loup", "version": version},
			},
		}
	case "ping":
		return mcpResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": mcpToolSchemas(cache.allowMemoryWrite, cache.allowAutofix)},
		}
	case "resources/list":
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"resources": []map[string]any{
					{"uri": "loup://repo-map", "name": "Loup Repo Map", "mimeType": "text/markdown", "description": "Compact architecture & core abstractions overview"},
					{"uri": "loup://handoff", "name": "Branch & Session Handoff", "mimeType": "text/markdown", "description": "Current branch diff, signature deltas, and session state"},
				},
			},
		}
	case "resources/read":
		return handleMCPResourceRead(ctx, req.ID, req.Params, cache)
	case "tools/call":
		callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return handleMCPToolCall(callCtx, req.ID, req.Params, cache)
	default:
		return mcpResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &mcpError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func handleMCPResourceRead(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, cache *mcpSessionCache) mcpResponse {
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32602, Message: "invalid resource params"}}
	}
	snap, err := cache.getSnapshot(ctx)
	if err != nil {
		return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32000, Message: err.Error()}}
	}
	var text string
	switch p.URI {
	case "loup://repo-map":
		text, _ = docs.GenerateAIContextWithEnrichment(snap.g, snap.files, snap.cfg.Docs.StartupTokenBudget, docs.DocsEnrichment{
			Commands: discoverRepoCommands(snap.repoRoot),
			KBNotes:  snap.notes,
		})
	case "loup://handoff":
		parser := astcore.NewParserWithRepo(snap.repoRoot)
		_, _, note, handoff, ok := buildDiffContextBundle(ctx, snap.repo, snap.cfg, parser, snap.files, snap.g, "")
		curBranch := snap.repo.CurrentBranch(ctx)
		savedNotes := readBoundedSessionHandoff(snap.repo.CacheDir(), curBranch, 5)
		if !ok && len(savedNotes) == 0 {
			text = "No active branch diff or uncommitted changes."
		} else {
			var parts []string
			if ok {
				parts = append(parts, "[Scope] "+note)
				parts = append(parts, handoff...)
			}
			if len(savedNotes) > 0 {
				parts = append(parts, "[Saved Session Handoff Notes]")
				for _, sn := range savedNotes {
					parts = append(parts, "- "+sn)
				}
			}
			text = strings.Join(parts, "\n")
		}
	default:
		return mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: -32602, Message: "unknown resource URI: " + p.URI}}
	}
	return mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"contents": []map[string]any{{"uri": p.URI, "mimeType": "text/markdown", "text": text}},
		},
	}
}

func truncateUTF8Safe(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

var mcpHandoffMu sync.Mutex

// appendBoundedSessionHandoff serializes ephemeral handoff writes and bounds session-state.jsonl to the last 50 entries.
func appendBoundedSessionHandoff(cacheDir, branch, note string) error {
	mcpHandoffMu.Lock()
	defer mcpHandoffMu.Unlock()

	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	statePath := filepath.Join(cacheDir, "session-state.jsonl")
	var lines []string
	if raw, err := os.ReadFile(statePath); err == nil {
		for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			if t := strings.TrimSpace(line); t != "" {
				lines = append(lines, t)
			}
		}
	}
	entry, err := json.Marshal(map[string]string{
		"ts":     time.Now().UTC().Format(time.RFC3339),
		"branch": branch,
		"kind":   "handoff",
		"text":   note,
	})
	if err != nil {
		return err
	}
	lines = append(lines, string(entry))
	const maxHandoffEntries = 50
	if len(lines) > maxHandoffEntries {
		lines = lines[len(lines)-maxHandoffEntries:]
	}
	payload := strings.Join(lines, "\n") + "\n"
	tmpPath := fmt.Sprintf("%s.tmp.%d", statePath, time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, []byte(payload), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, statePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// readBoundedSessionHandoff reads the latest `limit` ephemeral handoff notes from `<cacheDir>/session-state.jsonl`
// matching `branch` (or entries without a branch stamp for backwards compatibility).
func readBoundedSessionHandoff(cacheDir, branch string, limit int) []string {
	if cacheDir == "" || limit <= 0 {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(cacheDir, "session-state.jsonl"))
	if err != nil || len(raw) == 0 {
		return nil
	}
	var all []string
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		var rec struct {
			Branch string `json:"branch"`
			Text   string `json:"text"`
		}
		if json.Unmarshal([]byte(t), &rec) != nil || strings.TrimSpace(rec.Text) == "" {
			continue
		}
		if branch != "" && rec.Branch != "" && rec.Branch != branch {
			continue
		}
		all = append(all, rec.Text)
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all
}
