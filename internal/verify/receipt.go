package verify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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

// BuildAgentFixPacket converts a Report into a compact, machine-actionable AgentFixPacket v2.
// By default includes ONLY active blockers (`items: []` and `verdict: "pass"` when BlockerCount == 0,
// compressing advisories into `advisory_count` to eliminate agent context waste).
func BuildAgentFixPacket(rep *Report, reproCmd string) model.AgentFixPacket {
	pkt := model.AgentFixPacket{
		SchemaVersion: 2,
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
	needsFixTests := false
	needsFixExternal := false
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" || f.Severity != model.SevBlocker {
			continue
		}
		if f.Fix != nil {
			pkt.AutofixableCount++
			if astcore.IsTestFile(f.File) || astcore.IsTestHelperFile(f.File) {
				needsFixTests = true
			}
			if f.External {
				needsFixExternal = true
			}
		}
		if len(pkt.Items) >= maxItems {
			pkt.Truncated++
			continue
		}
		noWaiver := f.HardBlocker || f.NoInlineWaiver
		recipe := FormatBlockerAction(f.RuleID, "", noWaiver)
		snippet := extractBoundedCodeSnippet(rep.HeadRawByPath[filepath.ToSlash(f.File)], f.Line, 240)
		pkt.Items = append(pkt.Items, model.AgentFixItem{
			RuleID:        f.RuleID,
			Category:      f.Category,
			Severity:      f.Severity,
			File:          f.File,
			Line:          f.Line,
			EndLine:       f.EndLine,
			Message:       f.Message,
			FixHint:       f.FixHint,
			RecipeStep:    recipe,
			CodeSnippet:   snippet,
			HasAutoFix:    f.Fix != nil,
			Fix:           f.Fix,
			NoWaiver:      noWaiver,
			BypassBlocked: noWaiver,
		})
	}
	if pkt.AutofixableCount > 0 {
		cmd := "loup check --fix"
		if needsFixTests {
			cmd += " --fix-tests"
		}
		if needsFixExternal {
			cmd += " --fix-external"
		}
		pkt.AutoFixCmd = cmd
	}
	return pkt
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 3 {
		cut := maxBytes
		for cut > 0 && (s[cut]&0xC0) == 0x80 {
			cut--
		}
		return s[:cut]
	}
	cut := maxBytes - 3
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}

func extractBoundedCodeSnippet(raw []byte, lineNum, maxBytes int) string {
	if len(raw) == 0 || lineNum <= 0 || maxBytes <= 0 {
		return ""
	}
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if lineNum > len(lines) {
		return ""
	}
	// Bound surrounding context lines individually so a long lineNum-1 NEVER truncates away lineNum itself!
	ctxMax := min(65, max(20, maxBytes/4))
	targetMax := max(40, maxBytes-ctxMax*2-4)
	lo := max(0, lineNum-2)
	hi := min(len(lines), lineNum+1)
	var b strings.Builder
	for i := lo; i < hi; i++ {
		if i > lo {
			b.WriteByte('\n')
		}
		lim := ctxMax
		if i+1 == lineNum {
			lim = targetMax
		}
		entry := fmt.Sprintf("%d: %s", i+1, strings.TrimRight(lines[i], " \t"))
		b.WriteString(truncateUTF8Bytes(entry, lim))
	}
	return truncateUTF8Bytes(b.String(), maxBytes)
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
