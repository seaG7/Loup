package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
	"github.com/seaG7/Loup/internal/worktree"
)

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
	return renderImpactReport(snap.repo, snap.repoRoot, snap.g, snap.files, snap.workingFiles, snap.activeRules, snap.memRecords, args.Paths)
}

func renderImpactReport(
	repo *gitrepo.Repo,
	repoRoot string,
	g *graph.Graph,
	files []*astcore.FileFacts,
	workingFiles []string,
	activeRules []model.RuleSpec,
	memRecords []model.MemoryRecord,
	paths []string,
) (string, error) {
	var rels []string
	var symTargets [][2]string
	for _, p := range paths {
		if len(rels) >= 50 {
			break
		}
		filePart, symPart, hasSym := strings.Cut(p, "#")
		if rel := gitrepo.ToRepoRel(repoRoot, filePart); rel != "" {
			rels = append(rels, rel)
			if hasSym && strings.TrimSpace(symPart) != "" {
				symTargets = append(symTargets, [2]string{rel, strings.TrimSpace(symPart)})
			}
		}
	}
	if len(rels) == 0 {
		return "", fmt.Errorf("no valid repository-local paths provided")
	}
	blast1 := g.RankedBlastRadius(rels, 1)
	blast2 := g.RankedBlastRadius(rels, 2)
	paired := graph.FindPairedTests(g, files, workingFiles, rels)
	cmds := graph.InferTestCommands(repoRoot, paired)

	var b strings.Builder
	fmt.Fprintf(&b, "=== LOUP IMPACT (%d target(s)) ===\n", len(rels))
	fmt.Fprintf(&b, "Targets: %s\n", strings.Join(rels, ", "))
	// Spec 14C §3.4: Surface overlapping sibling worktree leases BEFORE agent plans edits!
	if leaseWarns := formatOverlappingWorktreeLeases(repo, rels); len(leaseWarns) > 0 {
		for _, lw := range leaseWarns {
			fmt.Fprintf(&b, "Worktree Lease Overlap: %s\n", lw)
		}
	}
	for _, st := range symTargets {
		callers := g.CallersOfSymbol(st[0], st[1])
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
	for _, r := range activeRules {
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
	for _, f := range files {
		if f != nil && relSet[f.Path] {
			for _, inv := range f.Invariants {
				fmt.Fprintf(&b, "Invariant (%s:%d): %s\n", f.Path, inv.Line, inv.Text)
			}
		}
	}
	for _, m := range docindex.SortMemoriesBySpecificity(memRecords) {
		for _, rp := range rels {
			if docindex.MemoryScopeMatchesPath(rp, m.Scope) {
				fmt.Fprintf(&b, "Memory [%s:%s]: %s\n", m.Kind, m.Scope, m.Text)
				break
			}
		}
	}
	return b.String(), nil
}

// formatOverlappingWorktreeLeases checks active sibling worktree leases in `<git-common-dir>/loup/leases.json`
// and returns concise warnings for any target path overlapping another worktree's soft claim.
func formatOverlappingWorktreeLeases(repo *gitrepo.Repo, relPaths []string) []string {
	if repo == nil || len(relPaths) == 0 {
		return nil
	}
	leases := worktree.ListLeases(repo)
	if len(leases) == 0 {
		return nil
	}
	curTop := filepath.Clean(repo.TopLevel)
	var warns []string
	seen := make(map[string]bool)
	for _, l := range leases {
		if filepath.Clean(l.Worktree) == curTop {
			continue
		}
		for _, rp := range relPaths {
			for _, g := range l.Globs {
				if graph.MatchGlobPath(g, rp) {
					msg := fmt.Sprintf("%s claimed by branch %q (%s, glob %q)", rp, cmp.Or(l.Branch, filepath.Base(l.Worktree)), filepath.Base(l.Worktree), g)
					if !seen[msg] {
						seen[msg] = true
						warns = append(warns, msg)
					}
					break
				}
			}
		}
		if len(warns) >= 5 {
			break
		}
	}
	return warns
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
		return `{"schema_version":1,"verdict":"pass","blocker_count":0,"advisory_count":0,"items":[]}`, nil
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

	var lastGraph *graph.Graph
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
		lastGraph = g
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
	var preFixRep *verify.Report
	appliedEdits := 0
	if args.AutoFix && cache.allowAutofix && headRef == "" {
		preFixRep = rep
		allowed := make(map[string]bool, len(changes)+2)
		for _, ch := range changes {
			allowed[filepath.ToSlash(ch.Path)] = true
		}
		expectedHashes := buildAutofixExpectedHashes(repo.TopLevel, rep, allowed)
		fixRes, fErr := verify.ApplyFixes(rep.Findings, verify.AutoFixOptions{
			RepoRoot:       repo.TopLevel,
			FixTests:       false, // Hard-locked false for MCP autofix
			FixExternal:    false, // Hard-locked false for MCP autofix
			Parser:         parser,
			ExpectedHashes: expectedHashes,
			AllowedFiles:   allowed,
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

	recordVerifyTelemetry(repo, cfg, "mcp_verify", headSHA, preFixRep, rep, changes, lastGraph, appliedEdits, 0, false)
	return marshalBoundedMCPVerifyPacket(rep, appliedEdits), nil
}

// buildAutofixExpectedHashes computes TOCTOU SHA-256 hashes from rep.HeadRawByPath and safely allows/hashes
// auxiliary env-template files targeted by built-in ENV_VAR_UNDOCUMENTED fixes via os.OpenRoot!
func buildAutofixExpectedHashes(repoRoot string, rep *verify.Report, allowed map[string]bool) map[string]string {
	expected := make(map[string]string, len(rep.HeadRawByPath)+2)
	for rel, raw := range rep.HeadRawByPath {
		if len(raw) > 0 {
			sum := sha256.Sum256(gitrepo.NormalizeLF(raw))
			expected[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		}
	}
	if root, err := os.OpenRoot(repoRoot); err == nil {
		defer root.Close()
		for _, f := range rep.Findings {
			if f.Fix == nil || f.External || f.RuleID != "ENV_VAR_UNDOCUMENTED" {
				continue
			}
			rel := gitrepo.ToRepoRel(repoRoot, f.Fix.File)
			if rel == "" {
				continue
			}
			base := strings.ToLower(filepath.Base(rel))
			if base != ".env.example" && base != ".env.template" && base != ".env.sample" {
				continue
			}
			allowed[rel] = true
			if _, ok := expected[rel]; !ok {
				if raw, rErr := root.ReadFile(filepath.FromSlash(rel)); rErr == nil && len(raw) > 0 {
					sum := sha256.Sum256(gitrepo.NormalizeLF(raw))
					expected[rel] = hex.EncodeToString(sum[:])
				}
			}
		}
	}
	return expected
}

// marshalBoundedMCPVerifyPacket strips raw byte-offset Fix structs and guarantees valid JSON <= 30 KiB
// so handleMCPToolCall's 32 KiB cap can NEVER produce truncated invalid JSON!
func marshalBoundedMCPVerifyPacket(rep *verify.Report, appliedEdits int) string {
	pkt := verify.BuildAgentFixPacket(rep, "loup check --format agent")
	if len(pkt.Items) > 20 {
		pkt.Truncated += len(pkt.Items) - 20
		pkt.Items = pkt.Items[:20]
	}
	for i := range pkt.Items {
		pkt.Items[i].Fix = nil
	}
	const maxSafeJSONBytes = 30 * 1024
	encode := func(p model.AgentFixPacket) []byte {
		if appliedEdits > 0 {
			raw, _ := json.Marshal(map[string]any{
				"applied_edits": appliedEdits,
				"packet":        p,
			})
			return raw
		}
		raw, _ := json.Marshal(p)
		return raw
	}
	raw := encode(pkt)
	for len(raw) > maxSafeJSONBytes && len(pkt.Items) > 1 {
		drop := max(1, len(pkt.Items)/3)
		pkt.Truncated += drop
		pkt.Items = pkt.Items[:len(pkt.Items)-drop]
		raw = encode(pkt)
	}
	return string(raw)
}
