package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/verify"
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
	return renderImpactReport(snap.repoRoot, snap.g, snap.files, snap.workingFiles, snap.activeRules, snap.memRecords, args.Paths)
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
	if args.AutoFix {
		return "", fmt.Errorf("auto_fix is disabled: loup mcp is strictly read-only (use `loup check --fix` CLI)")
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
	if code != -1 || len(changes) == 0 {
		return `{"schema_version":1,"verdict":"pass","blocker_count":0,"advisory_count":0,"items":[]}`, nil
	}
	trustedRef := cmp.Or(diffBase, "HEAD")
	cfg = verify.LoadTrustedPolicyConfig(ctx, repo, trustedRef, cfg)
	parser := verify.LoadTrustedParser(ctx, repo, trustedRef, astcore.NewParser())

	var files []*astcore.FileFacts
	var g *graph.Graph
	var workingFiles []string
	if snap, sErr := cache.getSnapshot(ctx); sErr == nil && snap != nil && snap.parserSpecHash == astcore.ParserSpecHash(parser) {
		files, g, workingFiles = snap.files, snap.g, snap.workingFiles
	}
	if g == nil {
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
	recordVerifyTelemetry(repo, cfg, "mcp_verify", headSHA, nil, rep, changes, g, 0, 0, false)
	return marshalBoundedMCPVerifyPacket(rep), nil
}

// marshalBoundedMCPVerifyPacket strips raw byte-offset Fix structs and guarantees valid JSON <= 30 KiB
// so handleMCPToolCall's 32 KiB cap can NEVER produce truncated invalid JSON!
func marshalBoundedMCPVerifyPacket(rep *verify.Report) string {
	pkt := verify.BuildAgentFixPacket(rep, "loup check --format agent")
	if len(pkt.Items) > 20 {
		pkt.Truncated += len(pkt.Items) - 20
		pkt.Items = pkt.Items[:20]
	}
	for i := range pkt.Items {
		pkt.Items[i].Fix = nil
	}
	const maxSafeJSONBytes = 30 * 1024
	raw, _ := json.Marshal(pkt)
	for len(raw) > maxSafeJSONBytes && len(pkt.Items) > 1 {
		drop := max(1, len(pkt.Items)/3)
		pkt.Truncated += drop
		pkt.Items = pkt.Items[:len(pkt.Items)-drop]
		raw, _ = json.Marshal(pkt)
	}
	return string(raw)
}
