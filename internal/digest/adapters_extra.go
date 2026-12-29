package digest

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/model"
)

// ParseGitleaksJSON parses `gitleaks detect --report-format json` / `gitleaks git --report-format json`.
// Every detected secret is marked HardBlocker + DedupDomain="secret" so it supersedes/dedups Loup's built-in secret scan cleanly.
func ParseGitleaksJSON(raw []byte, repoRoot ...string) ([]model.Finding, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var rows []struct {
		Description string `json:"Description"`
		StartLine   int    `json:"StartLine"`
		EndLine     int    `json:"EndLine"`
		File        string `json:"File"`
		RuleID      string `json:"RuleID"`
	}
	if err := json.Unmarshal(trimmed, &rows); err != nil {
		return nil, fmt.Errorf("parse gitleaks json: %w", err)
	}
	root := ""
	if len(repoRoot) > 0 {
		root = repoRoot[0]
	}
	out := make([]model.Finding, 0, len(rows))
	for _, r := range rows {
		file := normalizeSARIFURIInRepo(r.File, root)
		if file == "" {
			continue
		}
		rule := cmp.Or(strings.TrimSpace(r.RuleID), "secret")
		msg := strings.TrimSpace(r.Description)
		if msg == "" {
			msg = fmt.Sprintf("Secret detected by gitleaks (%s)", rule)
		}
		out = append(out, model.Finding{
			RuleID:      "gitleaks:" + rule,
			Category:    "tool:gitleaks",
			Severity:    model.SevBlocker,
			HardBlocker: true,
			External:    true,
			DedupDomain: "secret",
			File:        file,
			Line:        max(1, r.StartLine),
			EndLine:     r.EndLine,
			Message:     msg,
			FixHint:     "Remove the hardcoded secret and rotate the credential immediately.",
		})
	}
	return out, nil
}

// ParseSARIFWithFixes parses SARIF 2.1.0 with repo-confined URI normalization, canonical semantic domain tagging,
// and safe line/column -> LF-UTF8 byte-offset translation for SARIF `fixes[].artifactChanges[]` via `os.OpenRoot`.
func ParseSARIFWithFixes(raw []byte, repoRoot string) ([]model.Finding, error) {
	type sarifRegion struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn"`
		EndLine     int `json:"endLine"`
		EndColumn   int `json:"endColumn"`
		ByteOffset  int `json:"byteOffset"`
		ByteLength  int `json:"byteLength"`
	}
	var doc struct {
		Runs []struct {
			ColumnKind         string `json:"columnKind"` // "utf16CodeUnits" (SARIF 2.1.0 default) | "unicodeCodePoints"
			OriginalUriBaseIds map[string]struct {
				URI       string `json:"uri"`
				URIBaseID string `json:"uriBaseId"`
			} `json:"originalUriBaseIds"`
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID                   string `json:"id"`
						DefaultConfiguration struct {
							Level string `json:"level"`
						} `json:"defaultConfiguration"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Level      string         `json:"level"`
				Properties map[string]any `json:"properties"`
				Message    struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI       string `json:"uri"`
							URIBaseID string `json:"uriBaseId"`
						} `json:"artifactLocation"`
						Region sarifRegion `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Fixes []struct {
					Description struct {
						Text string `json:"text"`
					} `json:"description"`
					ArtifactChanges []struct {
						ArtifactLocation struct {
							URI       string `json:"uri"`
							URIBaseID string `json:"uriBaseId"`
						} `json:"artifactLocation"`
						Replacements []struct {
							DeletedRegion   sarifRegion `json:"deletedRegion"`
							InsertedContent struct {
								Text string `json:"text"`
							} `json:"insertedContent"`
						} `json:"replacements"`
					} `json:"artifactChanges"`
				} `json:"fixes"`
			} `json:"results"`
		} `json:"runs"`
	}

	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse sarif: %w", err)
	}

	var root *os.Root
	if repoRoot != "" {
		if r, err := os.OpenRoot(repoRoot); err == nil {
			root = r
			defer root.Close()
		}
	}
	fileCache := make(map[string]sarifCachedFile)

	var out []model.Finding
	for _, run := range doc.Runs {
		toolName := strings.ToLower(strings.TrimSpace(run.Tool.Driver.Name))
		colKind := cmp.Or(strings.TrimSpace(run.ColumnKind), "utf16CodeUnits")
		defaultLevels := make(map[string]string, len(run.Tool.Driver.Rules))
		for _, rl := range run.Tool.Driver.Rules {
			if rl.ID != "" && rl.DefaultConfiguration.Level != "" {
				defaultLevels[rl.ID] = rl.DefaultConfiguration.Level
			}
		}

		for _, r := range run.Results {
			level := cmp.Or(r.Level, defaultLevels[r.RuleID])
			sev := model.SevAdvisory
			if strings.EqualFold(level, "error") {
				sev = model.SevBlocker
			}
			if toolName == "zizmor" {
				if zs, ok := r.Properties["zizmor/severity"].(string); ok {
					if strings.EqualFold(zs, "high") || strings.EqualFold(zs, "critical") {
						sev = model.SevBlocker
					}
				}
			}
			if strings.Contains(toolName, "osv") {
				if osvHighCritRe.MatchString(strings.ToUpper(r.Message.Text)) {
					sev = model.SevBlocker
				}
			}
			if strings.Contains(toolName, "trivy") {
				if sevProp, ok := r.Properties["security-severity"].(string); ok {
					if score, pErr := strconv.ParseFloat(strings.TrimSpace(sevProp), 64); pErr == nil && score >= 7.0 {
						sev = model.SevBlocker
					}
				}
			}

			resolveBaseURI := func(uri, baseID string) string {
				curURI := uri
				curBase := baseID
				for range 4 {
					if curBase == "" {
						break
					}
					entry, ok := run.OriginalUriBaseIds[curBase]
					if !ok || entry.URI == "" {
						break
					}
					baseNorm := strings.TrimRight(strings.ReplaceAll(entry.URI, `\`, "/"), "/")
					if baseNorm != "" && !strings.HasPrefix(curURI, "file://") && !strings.HasPrefix(curURI, "/") {
						curURI = baseNorm + "/" + strings.TrimPrefix(curURI, "./")
					}
					curBase = entry.URIBaseID
				}
				return normalizeSARIFURIInRepo(curURI, repoRoot)
			}

			file := ""
			line := 1
			endLine := 0
			if len(r.Locations) > 0 {
				loc := r.Locations[0].PhysicalLocation.ArtifactLocation
				file = resolveBaseURI(loc.URI, loc.URIBaseID)
				if file == "" && loc.URI != "" {
					// Rejected path traversal or absolute out-of-repo URI!
					continue
				}
				line = max(1, r.Locations[0].PhysicalLocation.Region.StartLine)
				endLine = r.Locations[0].PhysicalLocation.Region.EndLine
			}
			domain := inferSARIFDedupDomain(toolName, r.RuleID)
			ruleID := cmp.Or(r.RuleID, toolName, "sarif")

			var fixEdit *model.TextEdit
			// SECURITY: Only accept single-file, single-replacement SARIF fixes where fixFile == finding.File!
			if root != nil && file != "" && len(r.Fixes) > 0 && len(r.Fixes[0].ArtifactChanges) == 1 {
				ac := r.Fixes[0].ArtifactChanges[0]
				fixFile := resolveBaseURI(ac.ArtifactLocation.URI, ac.ArtifactLocation.URIBaseID)
				if fixFile != "" && fixFile == file && len(ac.Replacements) == 1 {
					rep := ac.Replacements[0]
					reg := rep.DeletedRegion
					if cf, ok := loadSARIFFixFile(root, repoRoot, fixFile, fileCache); ok {
						if reg.StartLine > 0 {
							sb, eb, okSpan := sarifRegionToLFByteSpan(cf.norm, reg.StartLine, reg.StartColumn, reg.EndLine, reg.EndColumn, colKind)
							if okSpan && (eb > sb || rep.InsertedContent.Text != "") {
								fixEdit = &model.TextEdit{
									File:        fixFile,
									StartByte:   sb,
									EndByte:     eb,
									Replacement: rep.InsertedContent.Text,
									RuleID:      ruleID,
								}
							}
						} else if !cf.hasCRLF && reg.ByteOffset >= 0 && reg.ByteLength >= 0 && reg.ByteOffset+reg.ByteLength <= len(cf.norm) && (reg.ByteLength > 0 || rep.InsertedContent.Text != "") {
							// Fallback to byteOffset ONLY when file has pure LF endings (never corrupt CRLF files!).
							fixEdit = &model.TextEdit{
								File:        fixFile,
								StartByte:   reg.ByteOffset,
								EndByte:     reg.ByteOffset + reg.ByteLength,
								Replacement: rep.InsertedContent.Text,
								RuleID:      ruleID,
							}
						}
					}
				}
			}

			out = append(out, model.Finding{
				RuleID:       ruleID,
				Category:     "tool:" + cmp.Or(toolName, "sarif"),
				Severity:     sev,
				HardBlocker:  domain == "secret" && sev == model.SevBlocker,
				AdvisoryOnly: sev == model.SevAdvisory,
				External:     true,
				DedupDomain:  domain,
				File:         file,
				Line:         line,
				EndLine:      endLine,
				Message:      strings.TrimSpace(r.Message.Text),
				Fix:          fixEdit,
			})
		}
	}
	return out, nil
}

// DetectAndParseExternal auto-detects or explicitly parses external scanner JSON/SARIF/NDJSON output.
func DetectAndParseExternal(format string, raw []byte, repoRoot string) ([]model.Finding, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if f == "" || f == "auto" {
		f = sniffExternalFormat(trimmed)
	}
	switch f {
	case "sarif":
		return ParseSARIFWithFixes(trimmed, repoRoot)
	case "gitleaks":
		return ParseGitleaksJSON(trimmed, repoRoot)
	case "trufflehog":
		return ParseTrufflehogJSON(trimmed, repoRoot)
	case "squawk":
		return ParseSquawkJSON(trimmed, repoRoot)
	case "oasdiff":
		return ParseOASDiffJSON(trimmed, repoRoot)
	case "biome":
		return ParseBiomeJSON(trimmed, repoRoot)
	case "ast-grep":
		return ParseAstGrepJSON(trimmed, repoRoot)
	case "trivy":
		return ParseTrivyJSON(trimmed, repoRoot)
	default:
		return nil, fmt.Errorf("unsupported external format %q (expected auto|sarif|gitleaks|trufflehog|squawk|oasdiff|biome|ast-grep|trivy)", format)
	}
}

// ParseTrivyJSON normalizes Trivy native JSON (`trivy fs --format json`) AND Trivy SARIF output
// into standard Loup findings (Vulnerabilities, Misconfigurations, and Secrets).
func ParseTrivyJSON(raw []byte, repoRoot string) ([]model.Finding, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if bytes.Contains(trimmed, []byte(`"runs"`)) && (bytes.Contains(trimmed, []byte(`"sarif`)) || bytes.Contains(trimmed, []byte(`"2.1.0"`))) {
		return ParseSARIFWithFixes(trimmed, repoRoot)
	}
	var doc struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
			} `json:"Vulnerabilities"`
			Misconfigurations []struct {
				ID            string `json:"ID"`
				Title         string `json:"Title"`
				Message       string `json:"Message"`
				Resolution    string `json:"Resolution"`
				Severity      string `json:"Severity"`
				CauseMetadata struct {
					StartLine int `json:"StartLine"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
			Secrets []struct {
				RuleID    string `json:"RuleID"`
				Title     string `json:"Title"`
				Severity  string `json:"Severity"`
				StartLine int    `json:"StartLine"`
			} `json:"Secrets"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return nil, fmt.Errorf("parse trivy json: %w", err)
	}
	trivySev := func(s string) (model.Severity, bool) {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "CRITICAL", "HIGH":
			return model.SevBlocker, false
		default:
			return model.SevAdvisory, true
		}
	}
	var out []model.Finding
	for _, res := range doc.Results {
		file := normalizeSARIFURIInRepo(res.Target, repoRoot)
		if file == "" {
			if repoRoot != "" && res.Target != "" && (strings.Contains(res.Target, "..") || strings.HasPrefix(strings.ToLower(res.Target), "file://") || filepath.IsAbs(res.Target)) {
				continue // Reject path traversal / out-of-repo URI!
			}
			file = res.Target
		}
		for _, v := range res.Vulnerabilities {
			sev, adv := trivySev(v.Severity)
			hint := "Upgrade vulnerable dependency."
			if v.FixedVersion != "" {
				hint = fmt.Sprintf("Upgrade %s (%s) to %s.", v.PkgName, v.InstalledVersion, v.FixedVersion)
			}
			out = append(out, model.Finding{
				RuleID:       "TRIVY:" + cmp.Or(v.VulnerabilityID, "VULN"),
				Category:     "tool:trivy",
				Severity:     sev,
				AdvisoryOnly: adv,
				External:     true,
				DedupDomain:  "supply-chain",
				File:         file,
				Line:         1,
				Message:      fmt.Sprintf("%s@%s: %s", v.PkgName, v.InstalledVersion, cmp.Or(v.Title, v.VulnerabilityID)),
				FixHint:      hint,
			})
		}
		for _, m := range res.Misconfigurations {
			sev, adv := trivySev(m.Severity)
			out = append(out, model.Finding{
				RuleID:       "TRIVY:" + cmp.Or(m.ID, "MISCONFIG"),
				Category:     "tool:trivy",
				Severity:     sev,
				AdvisoryOnly: adv,
				External:     true,
				DedupDomain:  "iac",
				File:         file,
				Line:         max(1, m.CauseMetadata.StartLine),
				Message:      cmp.Or(m.Message, m.Title, m.ID),
				FixHint:      m.Resolution,
			})
		}
		for _, sec := range res.Secrets {
			out = append(out, model.Finding{
				RuleID:      "TRIVY:" + cmp.Or(sec.RuleID, "SECRET"),
				Category:    "tool:trivy",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				External:    true,
				DedupDomain: "secret",
				File:        file,
				Line:        max(1, sec.StartLine),
				Message:     cmp.Or(sec.Title, "Secret detected by Trivy"),
				FixHint:     "Remove secret and rotate credentials.",
			})
		}
	}
	return out, nil
}

func sniffExternalFormat(trimmed []byte) string {
	if bytes.Contains(trimmed, []byte(`"runs"`)) && (bytes.Contains(trimmed, []byte(`"sarif`)) || bytes.Contains(trimmed, []byte(`"2.1.0"`)) || bytes.Contains(trimmed, []byte(`"results"`))) {
		return "sarif"
	}
	if bytes.Contains(trimmed, []byte(`"SchemaVersion"`)) && bytes.Contains(trimmed, []byte(`"Results"`)) &&
		(bytes.Contains(trimmed, []byte(`"Vulnerabilities"`)) || bytes.Contains(trimmed, []byte(`"Misconfigurations"`)) || bytes.Contains(trimmed, []byte(`"Secrets"`)) || bytes.Contains(trimmed, []byte(`"ArtifactName"`))) {
		return "trivy"
	}
	if bytes.Contains(trimmed, []byte(`"diagnostics"`)) && bytes.Contains(trimmed, []byte(`"location"`)) {
		return "biome"
	}
	if bytes.Contains(trimmed, []byte(`"DetectorName"`)) && bytes.Contains(trimmed, []byte(`"SourceMetadata"`)) {
		return "trufflehog"
	}
	if bytes.HasPrefix(trimmed, []byte("[")) {
		if bytes.Contains(trimmed, []byte(`"RuleID"`)) && bytes.Contains(trimmed, []byte(`"StartLine"`)) {
			return "gitleaks"
		}
		if bytes.Contains(trimmed, []byte(`"rule_name"`)) {
			return "squawk"
		}
		if bytes.Contains(trimmed, []byte(`"ruleId"`)) && bytes.Contains(trimmed, []byte(`"range"`)) {
			return "ast-grep"
		}
		if bytes.Contains(trimmed, []byte(`"id"`)) && bytes.Contains(trimmed, []byte(`"level"`)) && bytes.Contains(trimmed, []byte(`"text"`)) {
			return "oasdiff"
		}
	}
	return "sarif"
}

func inferSARIFDedupDomain(toolName, ruleID string) string {
	t := strings.ToLower(toolName)
	r := strings.ToLower(ruleID)
	switch {
	case strings.Contains(t, "gitleaks") || strings.Contains(t, "trufflehog") || strings.Contains(r, "secret"):
		return "secret"
	case strings.Contains(t, "squawk") || strings.Contains(r, "sql-migration"):
		return "sql"
	case strings.Contains(t, "oasdiff") || strings.Contains(r, "openapi"):
		return "openapi"
	case strings.Contains(t, "opengrep") || strings.Contains(t, "semgrep") || strings.Contains(t, "trivy") ||
		strings.Contains(t, "osv") || strings.Contains(t, "zizmor") || strings.Contains(t, "codeql") ||
		strings.Contains(t, "gosec") || strings.Contains(t, "bandit"):
		return "sast"
	default:
		return "lint"
	}
}

type sarifCachedFile struct {
	norm    string
	hasCRLF bool
	ok      bool
}

func loadSARIFFixFile(root *os.Root, repoRoot, rel string, cache map[string]sarifCachedFile) (sarifCachedFile, bool) {
	if c, seen := cache[rel]; seen {
		return c, c.ok
	}
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		cache[rel] = sarifCachedFile{}
		return sarifCachedFile{}, false
	}
	if info, err := os.Lstat(filepath.Join(repoRoot, filepath.FromSlash(rel))); err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() {
		cache[rel] = sarifCachedFile{}
		return sarifCachedFile{}, false
	}
	raw, err := root.ReadFile(rel)
	if err != nil || len(raw) > 4*1024*1024 {
		cache[rel] = sarifCachedFile{}
		return sarifCachedFile{}, false
	}
	hasCRLF := bytes.Contains(raw, []byte("\r\n"))
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	cf := sarifCachedFile{norm: norm, hasCRLF: hasCRLF, ok: true}
	cache[rel] = cf
	return cf, true
}

// sarifRegionToLFByteSpan translates 1-based SARIF (startLine, startColumn, endLine, endColumn)
// honoring `columnKind` ("utf16CodeUnits" | "unicodeCodePoints") into LF-normalized UTF-8 byte offsets.
func sarifRegionToLFByteSpan(norm string, startLine, startCol, endLine, endCol int, colKind string) (int, int, bool) {
	if startLine <= 0 {
		return 0, 0, false
	}
	if endLine <= 0 {
		endLine = startLine
	}
	if endLine < startLine {
		return 0, 0, false
	}
	sb, ok1 := lineColToByteOffset(norm, startLine, max(1, startCol), colKind, false)
	if !ok1 {
		return 0, 0, false
	}
	var eb int
	var ok2 bool
	if endCol > 0 {
		eb, ok2 = lineColToByteOffset(norm, endLine, endCol, colKind, false)
	} else {
		// SARIF 2.1.0: omitted endColumn covers through the end of endLine.
		eb, ok2 = lineColToByteOffset(norm, endLine, 1, colKind, true)
	}
	if !ok2 || eb < sb {
		return 0, 0, false
	}
	return sb, eb, true
}

func lineColToByteOffset(norm string, lineNum, col1 int, colKind string, toLineEnd bool) (int, bool) {
	start := 0
	cur := 1
	for cur < lineNum && start < len(norm) {
		nl := strings.IndexByte(norm[start:], '\n')
		if nl < 0 {
			return 0, false
		}
		start += nl + 1
		cur++
	}
	if cur != lineNum {
		return 0, false
	}
	end := len(norm)
	if nl := strings.IndexByte(norm[start:], '\n'); nl >= 0 {
		end = start + nl
	}
	if toLineEnd {
		return end, true
	}
	line := norm[start:end]
	target := max(0, col1-1)
	units := 0
	byteIdx := 0
	useUTF16 := !strings.EqualFold(colKind, "unicodeCodePoints")
	for byteIdx < len(line) && units < target {
		r, sz := utf8.DecodeRuneInString(line[byteIdx:])
		if useUTF16 {
			units += utf16.RuneLen(r)
		} else {
			units++
		}
		byteIdx += sz
	}
	return start + byteIdx, true
}
