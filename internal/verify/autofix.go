package verify

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

// AutoFixOptions controls safe local `loup check --fix` execution.
type AutoFixOptions struct {
	RepoRoot       string
	Config         config.Config // trusted BaseRef config for unified IsPolicyFileWithConfig / ProtectedConfigs guard
	FixTests       bool          // default false: test files are hard-denied from autofix
	FixExternal    bool          // default false: external SARIF fixes[] require explicit --fix-external opt-in
	DryRun         bool
	Parser         astcore.Parser
	ExpectedHashes map[string]string // optional relPath -> sha256(bytes at parse time) for TOCTOU defense
	AllowedFiles   map[string]bool   // optional diff-scoped allowlist enforced strictly on external SARIF fixes
}

// AutoFixResult summarizes applied or previewed edits.
type AutoFixResult struct {
	AppliedFiles  []string
	AppliedEdits  int
	SkippedEdits  int
	SkippedReason []string
	Previews      []string
}

// ApplyFixes safely applies deterministic byte-span TextEdits from trusted BaseRef rules to the local working tree:
//   - Confined via gitrepo.ToRepoRel + os.OpenRoot (rejects path traversal and symlinks).
//   - Hard-denies policy files (IsPolicyFile), AI instruction files, generated files, `.git/**`, and test files (unless FixTests).
//   - Sorts edits descending by StartByte and rejects any overlapping byte spans.
//   - Verifies SHA-256 unchanged since parse (TOCTOU defense).
//   - Re-parses patched bytes with astcore.Parser and ABORTS write if any new syntax ErrorSpans appear!
func ApplyFixes(findings []model.Finding, opts AutoFixOptions) (*AutoFixResult, error) {
	res := &AutoFixResult{}
	if opts.RepoRoot == "" {
		return res, fmt.Errorf("repo root is required for autofix")
	}

	byFile := make(map[string][]model.TextEdit)
	for _, f := range findings {
		if f.Fix == nil || f.OverriddenBy != "" {
			continue
		}
		if f.External && !opts.FixExternal {
			res.SkippedEdits++
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: external SARIF fix denied (pass --fix-external to opt in)", f.Fix.File))
			continue
		}
		rel := gitrepo.ToRepoRel(opts.RepoRoot, f.Fix.File)
		if rel == "" || strings.HasPrefix(rel, "..") || !filepath.IsLocal(filepath.FromSlash(rel)) {
			res.SkippedEdits++
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: outside repo root", f.Fix.File))
			continue
		}
		if len(opts.AllowedFiles) > 0 && !opts.AllowedFiles[rel] {
			// Built-in ENV_VAR_UNDOCUMENTED autofixes intentionally append undocumented keys to the
			// repo's sibling `.env.example`/`.env.sample`/`.env.template` even when that template was not
			// itself in the code diff. All other rules (including external SARIF fixes) remain strictly scoped!
			allowEnvTemplateOutOfDiff := !f.External && f.RuleID == "ENV_VAR_UNDOCUMENTED" && isEnvTemplateBaseName(filepath.Base(rel))
			if !allowEnvTemplateOutOfDiff {
				res.SkippedEdits++
				res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: fix targets file outside allowed scope", rel))
				continue
			}
		}
		lowRel := strings.ToLower(rel)
		allowPureSnapshotFlagStrip := !f.External &&
			f.RuleID == "SNAPSHOT_AUTO_UPDATE_FLAG" &&
			f.Fix.Replacement == "" &&
			!strings.HasPrefix(lowRel, ".git/") &&
			isSnapshotCIFile(rel) &&
			!IsPolicyFileWithConfig(rel, opts.Config) &&
			!isAIInstructionFile(lowRel)
		allowGHAPermissionsLeastPriv := !f.External &&
			f.RuleID == "GHA_PERMISSIONS_WRITE_ALL" &&
			!strings.HasPrefix(lowRel, ".git/") &&
			isGitHubWorkflowPath(rel) &&
			!IsPolicyFileWithConfig(rel, opts.Config) &&
			!isAIInstructionFile(lowRel)
		if !allowPureSnapshotFlagStrip && !allowGHAPermissionsLeastPriv {
			if reason := autofixDenyReason(rel, opts.FixTests, opts.Config); reason != "" {
				res.SkippedEdits++
				res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: %s", rel, reason))
				continue
			}
		}
		ed := *f.Fix
		ed.File = rel
		ed.RuleID = cmp.Or(ed.RuleID, f.RuleID)
		byFile[rel] = append(byFile[rel], ed)
	}
	if len(byFile) == 0 {
		return res, nil
	}

	root, err := os.OpenRoot(opts.RepoRoot)
	if err != nil {
		return res, fmt.Errorf("open repo root: %w", err)
	}
	defer root.Close()

	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	slices.Sort(files)

	parser := opts.Parser
	if parser == nil {
		parser = astcore.NewParser()
	}

	for _, rel := range files {
		// Reject symlinks on target path AND any intermediate directory via confined root.Lstat!
		if info, lErr := root.Lstat(rel); lErr != nil {
			res.SkippedEdits += len(byFile[rel])
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: lstat failed (%v)", rel, lErr))
			continue
		} else if info.Mode()&os.ModeSymlink != 0 {
			res.SkippedEdits += len(byFile[rel])
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: refused symlink", rel))
			continue
		}

		origRaw, rErr := root.ReadFile(rel)
		if rErr != nil {
			res.SkippedEdits += len(byFile[rel])
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: read failed (%v)", rel, rErr))
			continue
		}
		if isGeneratedRaw(origRaw) {
			res.SkippedEdits += len(byFile[rel])
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: generated file denied", rel))
			continue
		}

		// TOCTOU check: hash LF-normalized disk bytes (matching repo.ReadWorkingFile / HeadRawByPath on Windows CRLF!)
		normOrig := gitrepo.NormalizeLF(origRaw)
		if len(opts.ExpectedHashes) > 0 {
			if wantHash, ok := opts.ExpectedHashes[rel]; ok && wantHash != "" {
				sum := sha256.Sum256(normOrig)
				if hex.EncodeToString(sum[:]) != wantHash {
					res.SkippedEdits += len(byFile[rel])
					res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: file changed since parse (TOCTOU abort)", rel))
					continue
				}
			}
		}

		// Remap LF-normalized byte offsets to raw disk offsets on Windows CRLF files so edits never shift or corrupt bytes!
		isCRLF := bytes.Contains(origRaw, []byte("\r\n"))
		lfToRaw := buildLFToRawOffsetMap(origRaw)

		// Sort descending by StartByte and reject out-of-bounds or overlapping spans
		edits := slices.Clone(byFile[rel])
		slices.SortFunc(edits, func(a, b model.TextEdit) int {
			if c := cmp.Compare(b.StartByte, a.StartByte); c != 0 {
				return c
			}
			return cmp.Compare(b.EndByte, a.EndByte)
		})

		overlap := false
		for i, ed := range edits {
			// Support BOTH replacements (StartByte < EndByte) AND pure insertions (StartByte == EndByte && Replacement != "")!
			if ed.StartByte < 0 || ed.EndByte > len(normOrig) || ed.StartByte > ed.EndByte || (ed.StartByte == ed.EndByte && ed.Replacement == "") {
				overlap = true
				break
			}
			if i > 0 && (ed.EndByte > edits[i-1].StartByte || (ed.StartByte == edits[i-1].StartByte && ed.EndByte == edits[i-1].EndByte)) {
				overlap = true
				break
			}
		}
		if overlap {
			res.SkippedEdits += len(edits)
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: overlapping or out-of-bounds fix spans", rel))
			continue
		}
		// Security validation for SNAPSHOT_AUTO_UPDATE_FLAG & GHA_PERMISSIONS_WRITE_ALL:
		// replaced bytes MUST strictly match the expected unsafe token!
		unsafeSnapshotEdit := false
		for _, ed := range edits {
			if ed.RuleID == "SNAPSHOT_AUTO_UPDATE_FLAG" {
				if ed.Replacement != "" || !pureSnapshotFlagSliceRe.MatchString(string(normOrig[ed.StartByte:ed.EndByte])) {
					unsafeSnapshotEdit = true
					break
				}
			}
			if ed.RuleID == "GHA_PERMISSIONS_WRITE_ALL" {
				if !ghaPermWriteAllRe.MatchString(string(normOrig[ed.StartByte:ed.EndByte])) || !strings.Contains(ed.Replacement, "contents: read") {
					unsafeSnapshotEdit = true
					break
				}
			}
		}
		if unsafeSnapshotEdit {
			res.SkippedEdits += len(edits)
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: snapshot autofix span failed token validation", rel))
			continue
		}

		// Apply edits in descending byte order using remapped raw disk offsets and matching line endings!
		patched := slices.Clone(origRaw)
		for _, ed := range edits {
			rawStart := lfToRaw[ed.StartByte]
			rawEnd := lfToRaw[ed.EndByte]
			if rawStart < 0 || rawEnd > len(patched) || rawStart > rawEnd {
				overlap = true
				break
			}
			repText := ed.Replacement
			if isCRLF && strings.Contains(repText, "\n") && !strings.Contains(repText, "\r\n") {
				repText = strings.ReplaceAll(repText, "\n", "\r\n")
			}
			next := make([]byte, 0, len(patched)-(rawEnd-rawStart)+len(repText))
			next = append(next, patched[:rawStart]...)
			next = append(next, []byte(repText)...)
			next = append(next, patched[rawEnd:]...)
			patched = next
		}
		if overlap {
			res.SkippedEdits += len(edits)
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: remapped fix span invalid", rel))
			continue
		}

		// Post-fix parse verification: abort write if any NEW syntax ErrorSpans appear!
		origErrs := 0
		if origFF, pErr := parser.ParseFile(rel, gitrepo.NormalizeLF(origRaw)); pErr == nil && origFF != nil {
			origErrs = len(origFF.ErrorSpans)
		}
		if patchedFF, pErr := parser.ParseFile(rel, gitrepo.NormalizeLF(patched)); pErr == nil && patchedFF != nil {
			if len(patchedFF.ErrorSpans) > origErrs {
				res.SkippedEdits += len(edits)
				res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: autofix introduced syntax errors (aborted)", rel))
				continue
			}
		}

		if strings.HasSuffix(strings.ToLower(rel), ".json") && !json.Valid(patched) {
			res.SkippedEdits += len(edits)
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: autofix produced invalid JSON (aborted)", rel))
			continue
		}
		if opts.DryRun {
			res.AppliedFiles = append(res.AppliedFiles, rel)
			res.AppliedEdits += len(edits)
			res.Previews = append(res.Previews, fmt.Sprintf("--- %s (%d edit(s))", rel, len(edits)))
			continue
		}

		// Atomic confined write via os.OpenRoot with unique PID+timestamp temp name (safe under concurrent runs!)
		tmpRel := filepath.ToSlash(filepath.Join(filepath.Dir(rel), fmt.Sprintf(".loup-fix-%s-%d-%d.tmp", filepath.Base(rel), os.Getpid(), time.Now().UnixNano())))
		if strings.HasPrefix(tmpRel, "./") {
			tmpRel = strings.TrimPrefix(tmpRel, "./")
		}
		tf, oErr := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if oErr != nil {
			res.SkippedEdits += len(edits)
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: temp open failed (%v)", rel, oErr))
			continue
		}
		_, wErr := tf.Write(patched)
		cErr := tf.Close()
		if wErr != nil || cErr != nil {
			_ = root.Remove(tmpRel)
			res.SkippedEdits += len(edits)
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: write failed", rel))
			continue
		}
		if rErr := root.Rename(tmpRel, rel); rErr != nil {
			_ = root.Remove(tmpRel)
			res.SkippedEdits += len(edits)
			res.SkippedReason = append(res.SkippedReason, fmt.Sprintf("%s: rename failed (%v)", rel, rErr))
			continue
		}
		res.AppliedFiles = append(res.AppliedFiles, rel)
		res.AppliedEdits += len(edits)
	}
	return res, nil
}

func autofixDenyReason(rel string, fixTests bool, cfg config.Config) string {
	low := strings.ToLower(filepath.ToSlash(rel))
	if strings.HasPrefix(low, ".git/") || low == ".git" {
		return "git internals denied"
	}
	if IsPolicyFileWithConfig(rel, cfg) {
		return "policy file denied from autofix"
	}
	if isAIInstructionFile(rel) {
		return "AI instruction file denied from autofix"
	}
	if IsToolchainConfigFile(rel, cfg.Verify.ProtectedConfigs) {
		return "CI/linter/build config file denied from autofix"
	}
	if !fixTests && (astcore.IsTestFile(rel) || astcore.IsTestHelperFile(rel)) {
		return "test file denied (pass --fix-tests to opt in)"
	}
	return ""
}

func isEnvTemplateBaseName(base string) bool {
	switch strings.ToLower(strings.TrimSpace(base)) {
	case ".env.example", ".env.sample", ".env.template", ".env.dist":
		return true
	}
	return false
}

func isGeneratedRaw(raw []byte) bool {
	head := string(raw[:min(len(raw), 512)])
	low := strings.ToLower(head)
	return strings.Contains(low, "code generated") && strings.Contains(low, "do not edit")
}

// buildLFToRawOffsetMap maps every byte offset in LF-normalized text (including end sentinel)
// to its exact byte offset in the raw (possibly CRLF) buffer (mapping LF '\n' to the start of "\r\n"
// so edits ending right before a newline NEVER consume the '\r'!).
func buildLFToRawOffsetMap(raw []byte) []int {
	m := make([]int, 0, len(raw)+1)
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\r' && i+1 < len(raw) && raw[i+1] == '\n' {
			m = append(m, i)
			i++ // skip the '\n' partner so the LF '\n' maps to '\r'
			continue
		}
		m = append(m, i)
	}
	m = append(m, len(raw))
	return m
}
