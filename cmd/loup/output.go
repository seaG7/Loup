package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

func validateFormat(got string, allowed ...string) error {
	for _, a := range allowed {
		if got == a {
			return nil
		}
	}
	return fmt.Errorf("unknown --format %q (expected: %s)", got, strings.Join(allowed, " | "))
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func openBrowser(path string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", "start", "", path)
	case "darwin":
		cmd = exec.Command("open", path)
	default:
		cmd = exec.Command("xdg-open", path)
	}
	_ = cmd.Start()
}

func renderReport(rep *verify.Report, format string) error {
	switch format {
	case "json":
		return writeJSON(rep)
	case "sarif":
		return renderSARIF(rep)
	case "gitlab-codequality":
		return renderGitLabCQ(rep)
	default:
		if rep.BlockerCount == 0 && rep.AdvisoryCount == 0 {
			fmt.Printf("loup check: PASS (%d file(s) verified, 0 findings)\n", rep.FilesChecked)
			return nil
		}
		fmt.Printf("loup check: %d blocker(s), %d advisory (%d file(s) checked)\n", rep.BlockerCount, rep.AdvisoryCount, rep.FilesChecked)
		const maxTextFindings = 25
		shown := min(len(rep.Findings), maxTextFindings)
		for _, f := range rep.Findings[:shown] {
			status := strings.ToUpper(string(f.Severity))
			if f.OverriddenBy != "" {
				status = "OVERRIDDEN:" + f.OverriddenBy
			}
			fmt.Printf("  [%s] %s  %s:%d\n    %s\n", status, f.RuleID, f.File, f.Line, f.Message)
			if f.FixHint != "" && f.OverriddenBy == "" {
				fmt.Printf("    hint: %s\n", f.FixHint)
			}
		}
		if len(rep.Findings) > maxTextFindings {
			fmt.Printf("  ... and %d more finding(s) (use --format json for full report)\n", len(rep.Findings)-maxTextFindings)
		}
		return nil
	}
}

func renderSARIF(rep *verify.Report) error {
	type sarifLoc struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   struct{ Text string `json:"text"` } `json:"message"`
		Locations []sarifLoc `json:"locations"`
	}
	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			continue
		}
		lvl := "warning"
		if f.Severity == model.SevBlocker {
			lvl = "error"
		}
		var loc sarifLoc
		loc.PhysicalLocation.ArtifactLocation.URI = f.File
		loc.PhysicalLocation.Region.StartLine = max(1, f.Line)
		var r sarifResult
		r.RuleID = f.RuleID
		r.Level = lvl
		r.Message.Text = f.Message
		r.Locations = []sarifLoc{loc}
		results = append(results, r)
	}
	return writeJSON(map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{"name": "loup", "version": version},
			},
			"results": results,
		}},
	})
}

func renderGitLabCQ(rep *verify.Report) error {
	type cqItem struct {
		Description string `json:"description"`
		CheckName   string `json:"check_name"`
		Fingerprint string `json:"fingerprint"`
		Severity    string `json:"severity"`
		Location    struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}
	items := make([]cqItem, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.OverriddenBy != "" {
			continue
		}
		var it cqItem
		it.Description = f.Message
		it.CheckName = f.RuleID
		it.Fingerprint = fmt.Sprintf("%s:%s:%d", f.RuleID, f.File, f.Line)
		it.Severity = cmp.Or(map[model.Severity]string{model.SevBlocker: "blocker", model.SevAdvisory: "minor"}[f.Severity], "minor")
		it.Location.Path = f.File
		it.Location.Lines.Begin = max(1, f.Line)
		items = append(items, it)
	}
	return writeJSON(items)
}
