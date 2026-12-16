package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

const DefaultBaselineFile = ".loup/baseline.json"

// BaselineFile stores line-number-independent finding fingerprints for legacy ratchet adoption.
// Swap-immune: fixing an old violation while introducing a new one produces a brand-new unmatched fingerprint!
type BaselineFile struct {
	SchemaVersion int            `json:"schema_version"`
	Fingerprints  map[string]int `json:"fingerprints"`
}

// StructuralFingerprint computes an AST-anchored dual key `(rule_id, file, enclosing_symbol, normalized_token_hash, occurrence_idx)`
// so reformatting, indentation changes, or moving lines within the same function never churn baseline.json!
func StructuralFingerprint(f model.Finding, enclosingSym, lineText string, occurrenceIdx int) string {
	normTok := normalizeStructuralTokens(lineText)
	if normTok == "" {
		normTok = normalizeStructuralTokens(f.Message)
	}
	ruleUpper := strings.ToUpper(f.RuleID)
	rel := filepath.ToSlash(f.File)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d", ruleUpper, rel, enclosingSym, normTok, occurrenceIdx)))
	return "ast:" + ruleUpper + ":" + rel + ":" + hex.EncodeToString(sum[:8])
}

func normalizeStructuralTokens(s string) string {
	var b strings.Builder
	prevSpace := true
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// FindingFingerprint computes a stable `<RULE_ID>:<rel_path>:<hex16>` fingerprint over
// (rule_id, file, normalized source line or message). Preserves rule & file metadata for `loup baseline tighten`.
func FindingFingerprint(f model.Finding, lineText string) string {
	normLine := strings.Join(strings.Fields(strings.TrimSpace(lineText)), " ")
	if normLine == "" {
		normLine = strings.Join(strings.Fields(strings.TrimSpace(f.Message)), " ")
	}
	ruleUpper := strings.ToUpper(f.RuleID)
	rel := filepath.ToSlash(f.File)
	sum := sha256.Sum256([]byte(ruleUpper + "\x00" + rel + "\x00" + normLine))
	return ruleUpper + ":" + rel + ":" + hex.EncodeToString(sum[:8])
}

func legacyBareFingerprint(f model.Finding, lineText string) string {
	normLine := strings.Join(strings.Fields(strings.TrimSpace(lineText)), " ")
	if normLine == "" {
		normLine = strings.Join(strings.Fields(strings.TrimSpace(f.Message)), " ")
	}
	sum := sha256.Sum256([]byte(strings.ToUpper(f.RuleID) + "\x00" + filepath.ToSlash(f.File) + "\x00" + normLine))
	return hex.EncodeToString(sum[:8])
}

// LoadBaselineFromRef loads `.loup/baseline.json` strictly from BaseRef (fail-safe: missing -> empty baseline).
func LoadBaselineFromRef(ctx context.Context, repo *gitrepo.Repo, baseRef, relPath string) (*BaselineFile, error) {
	if repo == nil || baseRef == "" {
		return nil, nil
	}
	if strings.TrimSpace(relPath) == "" {
		relPath = DefaultBaselineFile
	}
	raw, err := repo.ShowFile(ctx, baseRef, filepath.ToSlash(relPath))
	if err != nil || len(raw) == 0 {
		return nil, nil
	}
	return parseBaselineJSON(raw)
}

// LoadBaselineFromDisk loads `.loup/baseline.json` from the repository root (for CLI capture/tighten).
func LoadBaselineFromDisk(repoRoot, relPath string) (*BaselineFile, error) {
	if strings.TrimSpace(relPath) == "" {
		relPath = DefaultBaselineFile
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(relPath)))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &BaselineFile{SchemaVersion: 1, Fingerprints: make(map[string]int)}, nil
		}
		return nil, err
	}
	return parseBaselineJSON(raw)
}

func parseBaselineJSON(raw []byte) (*BaselineFile, error) {
	var bf BaselineFile
	if err := json.Unmarshal(raw, &bf); err != nil {
		return nil, fmt.Errorf("parse baseline json: %w", err)
	}
	if bf.Fingerprints == nil {
		bf.Fingerprints = make(map[string]int)
	}
	bf.SchemaVersion = 1
	return &bf, nil
}

// ApplyBaseline marks non-HardBlocker findings matching trusted BaseRef fingerprints as `OverriddenBy: "baseline"`.
// Returns the updated findings slice and how many baseline entries were consumed.
func ApplyBaseline(findings []model.Finding, headRawByPath map[string][]byte, baseline *BaselineFile) ([]model.Finding, int) {
	return ApplyBaselineWithLoader(findings, headRawByPath, baseline, nil)
}

// ApplyBaselineWithLoader supports lazily loading untouched files (e.g. KB notes or broken-caller targets).
func ApplyBaselineWithLoader(findings []model.Finding, headRawByPath map[string][]byte, baseline *BaselineFile, loadFile func(rel string) []byte) ([]model.Finding, int) {
	return ApplyBaselineWithFacts(findings, headRawByPath, nil, baseline, loadFile)
}

// ApplyBaselineWithFacts matches AST structural fingerprints `(rule_id, file, enclosing_symbol, norm_tok, occ)`
// FIRST, then falls back cleanly to legacy line & bare fingerprints for 100% backwards compatibility!
func ApplyBaselineWithFacts(findings []model.Finding, headRawByPath map[string][]byte, factsByPath map[string]*astcore.FileFacts, baseline *BaselineFile, loadFile func(rel string) []byte) ([]model.Finding, int) {
	if baseline == nil || len(baseline.Fingerprints) == 0 {
		return findings, 0
	}
	remaining := make(map[string]int, len(baseline.Fingerprints))
	for k, v := range baseline.Fingerprints {
		if v > 0 {
			remaining[k] = v
		}
	}
	linesCache := make(map[string][]string)
	lineAt := func(rel string, ln int) string {
		if ln <= 0 {
			return ""
		}
		rel = filepath.ToSlash(rel)
		lines, ok := linesCache[rel]
		if !ok {
			raw := headRawByPath[rel]
			if len(raw) == 0 && loadFile != nil {
				raw = loadFile(rel)
			}
			if len(raw) > 0 {
				lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			}
			linesCache[rel] = lines
		}
		if ln <= len(lines) {
			return lines[ln-1]
		}
		return ""
	}

	out := slices.Clone(findings)
	matchedCount := 0
	occCount := make(map[string]int)
	for i := range out {
		f := &out[i]
		// Tier A HardBlockers are NEVER suppressed by baseline.json!
		if f.HardBlocker || f.OverriddenBy != "" || (f.Severity != model.SevBlocker && f.Severity != model.SevAdvisory) {
			continue
		}
		keyPref := ""
		if f.Severity == model.SevAdvisory {
			// Spec 15B P0-10: Namespace advisory baselines (`adv:`) so a baselined advisory can NEVER mask a promoted SevBlocker!
			keyPref = "adv:"
		}
		lt := lineAt(f.File, f.Line)
		encSym := enclosingSymbolForLine(factsByPath[filepath.ToSlash(f.File)], f.Line)
		occKey := keyPref + strings.ToUpper(f.RuleID) + "\x00" + filepath.ToSlash(f.File) + "\x00" + encSym + "\x00" + normalizeStructuralTokens(lt)
		occ := occCount[occKey]
		occCount[occKey]++

		// Dual-key match: AST structural fingerprint (with enclosing symbol), empty-sym structural, line fingerprint, legacy bare!
		sfp := keyPref + StructuralFingerprint(*f, encSym, lt, occ)
		if remaining[sfp] > 0 {
			remaining[sfp]--
			f.OverriddenBy = "baseline"
			matchedCount++
			continue
		}
		if encSym != "" {
			if sfpNoSym := keyPref + StructuralFingerprint(*f, "", lt, occ); remaining[sfpNoSym] > 0 {
				remaining[sfpNoSym]--
				f.OverriddenBy = "baseline"
				matchedCount++
				continue
			}
		}
		fp := keyPref + FindingFingerprint(*f, lt)
		if remaining[fp] > 0 {
			remaining[fp]--
			f.OverriddenBy = "baseline"
			matchedCount++
			continue
		}
		if keyPref == "" {
			if leg := legacyBareFingerprint(*f, lt); remaining[leg] > 0 {
				remaining[leg]--
				f.OverriddenBy = "baseline"
				matchedCount++
			}
		}
	}
	return out, matchedCount
}

func enclosingSymbolForLine(ff *astcore.FileFacts, line int) string {
	if ff == nil || line <= 0 {
		return ""
	}
	best := ""
	bestSpan := int(1e9)
	for _, s := range ff.Symbols {
		if s.StartLine <= line && line <= s.EndLine {
			span := s.EndLine - s.StartLine
			if span < bestSpan {
				bestSpan = span
				best = s.Name
			}
		}
	}
	return best
}

// WriteBaseline atomically writes `.loup/baseline.json` to disk.
func WriteBaseline(repoRoot, relPath string, bf *BaselineFile) (string, error) {
	if strings.TrimSpace(relPath) == "" {
		relPath = DefaultBaselineFile
	}
	if bf == nil {
		bf = &BaselineFile{SchemaVersion: 1, Fingerprints: make(map[string]int)}
	}
	bf.SchemaVersion = 1
	if bf.Fingerprints == nil {
		bf.Fingerprints = make(map[string]int)
	}
	raw, err := json.MarshalIndent(bf, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	outPath := filepath.Join(repoRoot, filepath.FromSlash(relPath))
	dir := filepath.Dir(outPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, "baseline-*.json.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	var lastErr error
	for range 5 {
		if err := os.Rename(tmp, outPath); err == nil {
			return outPath, nil
		} else {
			lastErr = err
			time.Sleep(10 * time.Millisecond)
		}
	}
	_ = os.Remove(tmp)
	return "", lastErr
}

// BuildBaselineFromFindings constructs a BaselineFile from non-HardBlocker findings.
func BuildBaselineFromFindings(findings []model.Finding, rawByPath map[string][]byte, factsByPath ...map[string]*astcore.FileFacts) *BaselineFile {
	bf := &BaselineFile{SchemaVersion: 1, Fingerprints: make(map[string]int)}
	var fm map[string]*astcore.FileFacts
	if len(factsByPath) > 0 {
		fm = factsByPath[0]
	}
	linesCache := make(map[string][]string)
	occCount := make(map[string]int)
	for _, f := range findings {
		if f.HardBlocker || (f.Severity != model.SevBlocker && f.Severity != model.SevAdvisory) {
			continue
		}
		keyPref := ""
		if f.Severity == model.SevAdvisory {
			keyPref = "adv:"
		}
		rel := filepath.ToSlash(f.File)
		lines, ok := linesCache[rel]
		if !ok {
			if raw := rawByPath[rel]; len(raw) > 0 {
				lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
			}
			linesCache[rel] = lines
		}
		lineText := ""
		if f.Line > 0 && f.Line <= len(lines) {
			lineText = lines[f.Line-1]
		}
		if fm != nil {
			encSym := enclosingSymbolForLine(fm[rel], f.Line)
			occKey := keyPref + strings.ToUpper(f.RuleID) + "\x00" + rel + "\x00" + encSym + "\x00" + normalizeStructuralTokens(lineText)
			occ := occCount[occKey]
			occCount[occKey]++
			bf.Fingerprints[keyPref+StructuralFingerprint(f, encSym, lineText, occ)]++
		} else {
			bf.Fingerprints[keyPref+FindingFingerprint(f, lineText)]++
		}
	}
	return bf
}
