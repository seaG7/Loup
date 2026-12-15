package verify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/rules"
)

// ComputePolicyTreeSHA256 computes a deterministic SHA-256 digest over all BaseRef-trusted
// Loup policy files: loup.toml, .loup/rules/*.toml, .loup/sg-rules/*.{yml,yaml},
// .loup/languages/*.{toml,scm}, baseline file, and DESIGN.md (when present at BaseRef).
func ComputePolicyTreeSHA256(ctx context.Context, repo *gitrepo.Repo, baseRef string, cfg config.Config) string {
	if repo == nil || baseRef == "" {
		h := sha256.Sum256([]byte("loup:empty-policy-tree\n"))
		return hex.EncodeToString(h[:])
	}

	candSet := make(map[string]bool)
	addCand := func(p string) {
		p = strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(strings.TrimSpace(p)), `\`, "/"), "./")
		if p != "" {
			candSet[p] = true
		}
	}
	addCand(config.DefaultFileName)
	addCand(cmp.Or(cfg.Verify.BaselinePath, ".loup/baseline.json"))
	addCand("DESIGN.md")
	addCand("docs/DESIGN.md")
	if cfg.Verify.DesignSystemPath != "" {
		addCand(cfg.Verify.DesignSystemPath)
	}

	for _, dirSpec := range []struct {
		dir  string
		exts []string
	}{
		{rules.RulesDir, []string{".toml"}},
		{rules.AstGrepDir, []string{".yml", ".yaml"}},
		{astcore.CustomLangsDir, []string{".toml", ".scm"}},
	} {
		if treeFiles, err := repo.ListTreeFiles(ctx, baseRef, dirSpec.dir); err == nil {
			for _, rel := range treeFiles {
				low := strings.ToLower(rel)
				for _, ext := range dirSpec.exts {
					if strings.HasSuffix(low, ext) {
						addCand(rel)
						break
					}
				}
			}
		}
	}

	paths := make([]string, 0, len(candSet))
	for p := range candSet {
		paths = append(paths, p)
	}
	slices.Sort(paths)

	specs := make([]string, 0, len(paths))
	for _, p := range paths {
		specs = append(specs, baseRef+":"+p)
	}
	blobs, bErr := repo.BatchShowFiles(ctx, specs)

	h := sha256.New()
	for _, p := range paths {
		var raw []byte
		if bErr == nil && blobs != nil {
			raw = blobs[baseRef+":"+p]
		} else {
			raw, _ = repo.ShowFile(ctx, baseRef, p)
		}
		if len(raw) == 0 {
			continue
		}
		fh := sha256.Sum256(raw)
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(hex.EncodeToString(fh[:])))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BuildAgentFixPacket converts a Report into a compact, machine-actionable AgentFixPacket
// capped at 50 items (active blockers first, then advisories) for 1-shot AI agent repair.
func BuildAgentFixPacket(rep *Report, reproCmd string) model.AgentFixPacket {
	pkt := model.AgentFixPacket{
		SchemaVersion: 1,
		ReproCmd:      cmp.Or(reproCmd, "loup check --format agent"),
		Verdict:       "pass",
		Items:         []model.AgentFixItem{},
	}
	if rep == nil {
		return pkt
	}
	pkt.BaseRef = rep.BaseRef
	pkt.HeadRef = rep.HeadRef
	pkt.Stage = string(rep.Stage)
	pkt.BlockerCount = rep.BlockerCount
	pkt.AdvisoryCount = rep.AdvisoryCount
	pkt.RiskScore = rep.Risk.Score
	pkt.RiskTier = rep.Risk.Tier
	if rep.ExitCode != model.ExitOK || rep.BlockerCount > 0 {
		pkt.Verdict = "block"
	}

	const maxItems = 50
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			continue
		}
		if len(pkt.Items) >= maxItems {
			pkt.Truncated++
			continue
		}
		pkt.Items = append(pkt.Items, model.AgentFixItem{
			RuleID:     f.RuleID,
			Category:   f.Category,
			Severity:   f.Severity,
			File:       f.File,
			Line:       f.Line,
			EndLine:    f.EndLine,
			Message:    f.Message,
			FixHint:    f.FixHint,
			HasAutoFix: f.Fix != nil,
			Fix:        f.Fix,
			NoWaiver:   f.HardBlocker || f.NoInlineWaiver,
		})
	}
	return pkt
}

// BuildVerificationReceipt assembles a canonical VerificationReceipt for Merge Queues & SLSA attestation.
func BuildVerificationReceipt(rep *Report, loupVersion, baseSHA, headSHA, policySHA string, adaptersRun []string) model.VerificationReceipt {
	rec := model.VerificationReceipt{
		SchemaVersion:    1,
		LoupVersion:      cmp.Or(loupVersion, "dev"),
		TimestampUTC:     time.Now().UTC().Format(time.RFC3339),
		BaseSHA:          baseSHA,
		HeadSHA:          headSHA,
		PolicyTreeSHA256: policySHA,
		Verdict:          "pass",
		AdaptersRun:      adaptersRun,
	}
	if rep == nil {
		return rec
	}
	rec.Stage = string(rep.Stage)
	rec.Profile = string(rep.Profile)
	rec.RiskScore = rep.Risk.Score
	rec.RiskTier = rep.Risk.Tier
	rec.FilesChecked = rep.FilesChecked
	rec.BlockerCount = rep.BlockerCount
	rec.AdvisoryCount = rep.AdvisoryCount
	rec.BaselineMatched = rep.BaselineMatched
	rec.PacksActive = slices.Clone(rep.ActivePacks)
	if rep.ExitCode != model.ExitOK || rep.BlockerCount > 0 {
		rec.Verdict = "block"
	}
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" && f.OverriddenBy != "baseline" {
			rec.WaiverCount++
		}
	}
	return rec
}
