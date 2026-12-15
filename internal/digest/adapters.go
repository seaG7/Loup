package digest

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/seaG7/Loup/internal/model"
)

var osvHighCritRe = regexp.MustCompile(`\b(CRITICAL|HIGH)\b`)

// ParseSARIF normalizes SARIF 2.1.0 output from loup, ruff, golangci-lint, osv-scanner, and zizmor.
// Supports rule defaultConfiguration.level fallback, zizmor/osv-scanner normalizers, and URL unescaping.
func ParseSARIF(raw []byte) ([]model.Finding, error) {
	var doc struct {
		Runs []struct {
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
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}

	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse sarif: %w", err)
	}

	var out []model.Finding
	for _, run := range doc.Runs {
		toolName := strings.ToLower(run.Tool.Driver.Name)
		defaultLevels := make(map[string]string, len(run.Tool.Driver.Rules))
		for _, rl := range run.Tool.Driver.Rules {
			if rl.ID != "" && rl.DefaultConfiguration.Level != "" {
				defaultLevels[rl.ID] = rl.DefaultConfiguration.Level
			}
		}

		for _, r := range run.Results {
			level := cmp.Or(r.Level, defaultLevels[r.RuleID])
			sev := model.SevAdvisory
			if level == "error" {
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

			file := ""
			line := 1
			if len(r.Locations) > 0 {
				file = normalizeSARIFURI(r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
				line = max(1, r.Locations[0].PhysicalLocation.Region.StartLine)
			}
			out = append(out, model.Finding{
				RuleID:       cmp.Or(r.RuleID, toolName),
				Category:     "tool:" + cmp.Or(toolName, "sarif"),
				Severity:     sev,
				AdvisoryOnly: sev == model.SevAdvisory,
				External:     true,
				DedupDomain:  inferSARIFDedupDomain(toolName, r.RuleID),
				File:         file,
				Line:         line,
				Message:      strings.TrimSpace(r.Message.Text),
			})
		}
	}
	return out, nil
}

// ParseSquawkJSON parses native `squawk --reporter=json` output (squawk does NOT support SARIF!).
func ParseSquawkJSON(raw []byte) ([]model.Finding, error) {
	var rows []struct {
		File    string `json:"file"`
		Line    int    `json:"line"`
		Rule    string `json:"rule_name"`
		Message string `json:"message"`
		Level   string `json:"level"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("parse squawk json: %w", err)
	}
	out := make([]model.Finding, 0, len(rows))
	for _, r := range rows {
		sev := model.SevAdvisory
		if strings.EqualFold(r.Level, "error") {
			sev = model.SevBlocker
		}
		out = append(out, model.Finding{
			RuleID:       "squawk:" + r.Rule,
			Category:     "tool:squawk",
			Severity:     sev,
			AdvisoryOnly: sev == model.SevAdvisory,
			External:     true,
			DedupDomain:  "sql",
			File:         normalizeSARIFURI(r.File),
			Line:         max(1, r.Line),
			Message:      r.Message,
		})
	}
	return out, nil
}

// ParseOASDiffJSON parses native `oasdiff breaking --format json` output (oasdiff does NOT support SARIF!).
func ParseOASDiffJSON(raw []byte) ([]model.Finding, error) {
	var rows []struct {
		ID     string `json:"id"`
		Text   string `json:"text"`
		Level  int    `json:"level"`
		Source string `json:"source"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("parse oasdiff json: %w", err)
	}
	out := make([]model.Finding, 0, len(rows))
	for _, r := range rows {
		sev := model.SevAdvisory
		if r.Level >= 3 {
			sev = model.SevBlocker
		}
		out = append(out, model.Finding{
			RuleID:       "oasdiff:" + r.ID,
			Category:     "tool:oasdiff",
			Severity:     sev,
			AdvisoryOnly: sev == model.SevAdvisory,
			External:     true,
			DedupDomain:  "openapi",
			File:         cmp.Or(normalizeSARIFURI(r.Source), "openapi.yaml"),
			Line:         1,
			Message:      r.Text,
		})
	}
	return out, nil
}

// ParseAstGrepJSON parses `ast-grep scan --json=compact` output (always `ast-grep`, never `sg`!).
func ParseAstGrepJSON(raw []byte) ([]model.Finding, error) {
	var rows []struct {
		RuleID   string `json:"ruleId"`
		Severity string `json:"severity"`
		Message  string `json:"message"`
		File     string `json:"file"`
		Range    struct {
			Start struct {
				Line int `json:"line"`
			} `json:"start"`
		} `json:"range"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("parse ast-grep json: %w", err)
	}
	out := make([]model.Finding, 0, len(rows))
	for _, r := range rows {
		sev := model.SevAdvisory
		if strings.EqualFold(r.Severity, "error") {
			sev = model.SevBlocker
		}
		out = append(out, model.Finding{
			RuleID:       "ast-grep:" + r.RuleID,
			Category:     "custom-rule",
			Severity:     sev,
			AdvisoryOnly: sev == model.SevAdvisory,
			External:     true,
			DedupDomain:  "lint",
			File:         normalizeSARIFURI(r.File),
			Line:         r.Range.Start.Line + 1,
			Message:      r.Message,
		})
	}
	return out, nil
}

// ParseTrufflehogJSON parses streaming NDJSON from `trufflehog --json` using zero-copy bytes.SplitSeq.
func ParseTrufflehogJSON(raw []byte) ([]model.Finding, error) {
	type thRow struct {
		DetectorName   string `json:"DetectorName"`
		Verified       bool   `json:"Verified"`
		SourceMetadata struct {
			Data struct {
				Filesystem struct {
					File string `json:"file"`
					Line int    `json:"line"`
				} `json:"Filesystem"`
				Git struct {
					File string `json:"file"`
					Line int    `json:"line"`
				} `json:"Git"`
			} `json:"Data"`
		} `json:"SourceMetadata"`
	}
	seen := make(map[string]bool)
	var out []model.Finding
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var r thRow
		if err := json.Unmarshal(line, &r); err != nil || r.DetectorName == "" {
			continue
		}
		file := cmp.Or(r.SourceMetadata.Data.Filesystem.File, r.SourceMetadata.Data.Git.File)
		ln := cmp.Or(r.SourceMetadata.Data.Filesystem.Line, r.SourceMetadata.Data.Git.Line, 1)
		key := fmt.Sprintf("%s:%s:%d", r.DetectorName, file, ln)
		if seen[key] {
			continue
		}
		seen[key] = true
		sev := model.SevAdvisory
		if r.Verified {
			sev = model.SevBlocker
		}
		out = append(out, model.Finding{
			RuleID:       "trufflehog:" + r.DetectorName,
			Category:     "tool:trufflehog",
			Severity:     sev,
			HardBlocker:  r.Verified,
			AdvisoryOnly: !r.Verified,
			External:     true,
			DedupDomain:  "secret",
			File:         normalizeSARIFURI(file),
			Line:         ln,
			Message:      fmt.Sprintf("Potential %s secret detected (verified=%v)", r.DetectorName, r.Verified),
		})
	}
	return out, nil
}

// ParseBiomeJSON parses `biome check --reporter=json` output (both Biome v1 object and Biome v2 string `location.path`).
func ParseBiomeJSON(raw []byte) ([]model.Finding, error) {
	var doc struct {
		Diagnostics []struct {
			Category    string `json:"category"`
			Severity    string `json:"severity"`
			Description string `json:"description"`
			Message     []struct {
				Content string `json:"content"`
			} `json:"message"`
			Location struct {
				Path       json.RawMessage `json:"path"`
				Span       []int           `json:"span"`
				SourceCode string          `json:"sourceCode"`
			} `json:"location"`
		} `json:"diagnostics"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse biome json: %w", err)
	}
	out := make([]model.Finding, 0, len(doc.Diagnostics))
	for _, d := range doc.Diagnostics {
		sev := model.SevAdvisory
		if strings.EqualFold(d.Severity, "error") || strings.EqualFold(d.Severity, "fatal") {
			sev = model.SevBlocker
		}
		msg := strings.TrimSpace(d.Description)
		if msg == "" && len(d.Message) > 0 {
			var parts []string
			for _, m := range d.Message {
				if m.Content != "" {
					parts = append(parts, m.Content)
				}
			}
			msg = strings.TrimSpace(strings.Join(parts, ""))
		}
		filePath := parseBiomeLocationPath(d.Location.Path)
		line := 1
		if len(d.Location.Span) >= 1 && d.Location.SourceCode != "" {
			off := min(max(0, d.Location.Span[0]), len(d.Location.SourceCode))
			line = strings.Count(d.Location.SourceCode[:off], "\n") + 1
		}
		out = append(out, model.Finding{
			RuleID:       "biome:" + cmp.Or(d.Category, "diagnostic"),
			Category:     "tool:biome",
			Severity:     sev,
			AdvisoryOnly: sev == model.SevAdvisory,
			External:     true,
			DedupDomain:  "lint",
			File:         normalizeSARIFURI(filePath),
			Line:         line,
			Message:      cmp.Or(msg, d.Category),
		})
	}
	return out, nil
}

func parseBiomeLocationPath(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	// Biome v2: plain string `"src/app.ts"`
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return s
		}
	}
	// Biome v1: object `{"file":"src/app.ts"}`
	var obj struct {
		File string `json:"file"`
	}
	if json.Unmarshal(trimmed, &obj) == nil {
		return obj.File
	}
	return ""
}

func normalizeSARIFURI(uri string) string {
	return normalizeSARIFURIInRepo(uri, "")
}

// normalizeSARIFURIInRepo normalizes a SARIF/external artifact URI to a safe repo-relative POSIX path,
// rejecting parent traversal (`..`), NUL bytes, and absolute paths outside repoRoot!
func normalizeSARIFURIInRepo(uri, repoRoot string) string {
	u := strings.TrimSpace(uri)
	if u == "" || strings.ContainsRune(u, 0) {
		return ""
	}
	if strings.HasPrefix(u, "file:///") {
		rest := strings.TrimPrefix(u, "file:///")
		normRest := strings.ReplaceAll(rest, `\`, "/")
		// Distinguish POSIX absolute file:///etc/passwd or file:///home/... (and file:///C:/...)
		// from repo-relative SARIF URIs like zizmor's `file:///.github\workflows\ci.yml`!
		if isPOSIXSystemPrefix(normRest) {
			u = "/" + rest
		} else {
			u = rest
		}
	} else if strings.HasPrefix(u, "file://") {
		u = strings.TrimPrefix(u, "file://")
	}
	if unesc, err := url.PathUnescape(u); err == nil {
		u = unesc
	}
	if strings.ContainsRune(u, 0) {
		return ""
	}
	u = strings.ReplaceAll(u, `\`, "/")
	if repoRoot != "" {
		rootNorm := strings.TrimRight(strings.ReplaceAll(filepath.ToSlash(filepath.Clean(repoRoot)), `\`, "/"), "/")
		if rootNorm != "" {
			if strings.HasPrefix(u, rootNorm+"/") {
				u = strings.TrimPrefix(u, rootNorm+"/")
			} else if len(rootNorm) >= 2 && rootNorm[1] == ':' && strings.HasPrefix(strings.ToLower(u), strings.ToLower(rootNorm)+"/") {
				u = u[len(rootNorm)+1:]
			}
		}
	}
	// Reject remaining absolute paths (POSIX `/etc/passwd` or Windows `C:/...` or UNC `//host/...`).
	if strings.HasPrefix(u, "/") || (len(u) >= 2 && u[1] == ':') {
		return ""
	}
	for strings.HasPrefix(u, "./") {
		u = strings.TrimPrefix(u, "./")
	}
	// Reject any `..` traversal segment before cleaning!
	for seg := range strings.SplitSeq(u, "/") {
		if seg == ".." {
			return ""
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(u))
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "..") || strings.HasPrefix(cleaned, "/") {
		return ""
	}
	return cleaned
}

func isPOSIXSystemPrefix(normPath string) bool {
	seg, _, _ := strings.Cut(strings.TrimPrefix(normPath, "/"), "/")
	switch seg {
	case "etc", "usr", "var", "bin", "sbin", "tmp", "opt", "root", "home", "Users", "System", "Library", "private", "proc", "sys", "dev", "mnt", "srv":
		return true
	}
	return false
}
