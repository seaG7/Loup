package setup

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

// UpgradeOptions configures setup-layer migration & deprecation cleanup.
type UpgradeOptions struct {
	RepoRoot                  string
	CacheDir                  string
	DefaultBranch             string
	IncludeTracked            bool // false in --local mode: never mutate git-tracked files
	IncludeStaleSessionCaches bool // true in `loup init --upgrade`; false in read-only `loup doctor`
	DryRun                    bool
	IsTracked                 func(rel string) bool
}

// UpgradeReport summarizes setup-layer migration actions.
type UpgradeReport struct {
	Removed      []string
	Migrated     []string
	Updated      []string
	Cleaned      []string
	Skipped      []string
	DeletedFiles []string // repo-relative paths deleted (or planned-deleted in DryRun) for .git/info/exclude sync
}

// HasChanges reports whether any upgrade action was performed (or would be performed in DryRun).
func (r UpgradeReport) HasChanges() bool {
	return len(r.Removed) > 0 || len(r.Migrated) > 0 || len(r.Updated) > 0 || len(r.Cleaned) > 0
}

// WriteCacheManifestWithVersion writes `<cacheDir>/manifest.json` stamped with loup_version & schema_version.
func WriteCacheManifestWithVersion(cacheDir, mode, loupVersion string, files []string) error {
	if cacheDir == "" {
		return nil
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	m := LocalManifest{
		UpdatedAt:     time.Now().UTC(),
		LoupVersion:   strings.TrimSpace(loupVersion),
		SchemaVersion: CurrentUpgradeSchemaVersion,
		Mode:          mode,
		Files:         files,
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(cacheDir, cacheManifestFile), append(raw, '\n'), 0o644)
}

// UpgradeRepo executes all setup-layer migrations cleanly and idempotently.
func UpgradeRepo(opts UpgradeOptions) (*UpgradeReport, error) {
	rep := &UpgradeReport{}
	isTracked := func(rel string) bool {
		if opts.IsTracked == nil {
			return false
		}
		return opts.IsTracked(filepath.ToSlash(rel))
	}
	canEdit := func(rel string) bool {
		return opts.IncludeTracked || !isTracked(rel)
	}

	// 1. Migrate `<cacheDir>/local.toml` (always local, 0 tracked files!).
	if opts.CacheDir != "" {
		localPath := filepath.Join(opts.CacheDir, localConfigFileName)
		if !isSetupSymlink(localPath) {
			if raw, err := os.ReadFile(localPath); err == nil && len(raw) > 0 {
				res, mErr := config.MigrateLocalOverridesBytes(raw)
				if mErr != nil {
					rep.Skipped = append(rep.Skipped, filepath.ToSlash(localPath)+" (migration skipped: "+mErr.Error()+")")
				} else if res.Changed {
					rep.Migrated = append(rep.Migrated, fmt.Sprintf("%s (removed deprecated: %s)", filepath.ToSlash(localPath), strings.Join(res.Removed, ", ")))
					if !opts.DryRun {
						if wErr := os.WriteFile(localPath, res.Output, 0o644); wErr != nil {
							return rep, wErr
						}
					}
				}
			}
		}
	}

	// 2. Migrate `loup.toml` (strip deprecated sections/keys/packs while preserving comments).
	loupTOMLPath := filepath.Join(opts.RepoRoot, config.DefaultFileName)
	if !isSetupSymlink(loupTOMLPath) {
		if raw, err := os.ReadFile(loupTOMLPath); err == nil && len(raw) > 0 {
			res, mErr := config.MigrateConfigBytes(raw)
			if mErr != nil {
				rep.Skipped = append(rep.Skipped, config.DefaultFileName+" (migration skipped: "+mErr.Error()+")")
			} else if res.Changed {
				if !canEdit(config.DefaultFileName) {
					rep.Skipped = append(rep.Skipped, fmt.Sprintf("%s (tracked deprecated keys: %s; re-run with --team)", config.DefaultFileName, strings.Join(res.Removed, ", ")))
				} else {
					rep.Migrated = append(rep.Migrated, fmt.Sprintf("%s (removed deprecated: %s)", config.DefaultFileName, strings.Join(res.Removed, ", ")))
					if !opts.DryRun {
						if wErr := os.WriteFile(loupTOMLPath, res.Output, 0o644); wErr != nil {
							return rep, wErr
						}
					}
				}
			}
		}
	}

	// 3. Remove legacy Loup MCP server registrations (preserving sibling MCP servers).
	mcpRemoved, mcpSkipped, mcpDeleted := cleanLegacyMCP(opts.RepoRoot, opts.DryRun, canEdit)
	rep.Removed = append(rep.Removed, mcpRemoved...)
	rep.Skipped = append(rep.Skipped, mcpSkipped...)
	rep.DeletedFiles = append(rep.DeletedFiles, mcpDeleted...)

	// 4. Refresh Loup-managed skills & rule files (and report skipped tracked skills in --local mode).
	if !opts.IncludeTracked {
		if wouldRefresh, err := RefreshManagedSkillsFiltered(opts.RepoRoot, true, nil); err == nil {
			for _, rel := range wouldRefresh {
				if isTracked(rel) {
					rep.Skipped = append(rep.Skipped, rel+" (tracked outdated skill; re-run with --team)")
				}
			}
		}
	}
	if refreshed, err := RefreshManagedSkillsFiltered(opts.RepoRoot, opts.DryRun, func(rel string) bool {
		return !canEdit(rel)
	}); err != nil {
		return rep, err
	} else {
		for _, rel := range refreshed {
			rep.Updated = append(rep.Updated, rel+" (refreshed loup skill)")
		}
	}

	// 5. Upgrade marked context pointer blocks in AGENTS.md / CLAUDE.md.
	for _, doc := range []string{"AGENTS.md", "CLAUDE.md"} {
		full := filepath.Join(opts.RepoRoot, doc)
		if isSetupSymlink(full) {
			continue
		}
		changed, next, ok := planPointerBlockUpgrade(full)
		if !ok || !changed {
			continue
		}
		if !canEdit(doc) {
			rep.Skipped = append(rep.Skipped, doc+" (tracked outdated context pointer; re-run with --team)")
			continue
		}
		rep.Updated = append(rep.Updated, doc+" (refreshed context pointer)")
		if !opts.DryRun {
			if wErr := os.WriteFile(full, []byte(next), 0o644); wErr != nil {
				return rep, wErr
			}
		}
	}

	// 6. Upgrade Loup-managed CI workflows (preserving user branch & version pins; never overwriting custom workflows).
	ghRel := ".github/workflows/loup-check.yml"
	if status, detail, nextYAML := planGitHubWorkflowUpgrade(opts.RepoRoot, ghRel, opts.DefaultBranch); status != "" {
		switch status {
		case "upgrade":
			if !canEdit(ghRel) {
				rep.Skipped = append(rep.Skipped, ghRel+" (tracked outdated CI workflow: "+detail+"; re-run with --team)")
			} else {
				rep.Updated = append(rep.Updated, ghRel+" ("+detail+")")
				if !opts.DryRun {
					if wErr := os.WriteFile(filepath.Join(opts.RepoRoot, filepath.FromSlash(ghRel)), []byte(nextYAML), 0o644); wErr != nil {
						return rep, wErr
					}
				}
			}
		case "custom_deprecated":
			rep.Skipped = append(rep.Skipped, ghRel+" (customized workflow contains deprecated pattern: "+detail+"; review manually)")
		}
	}
	glRel := ".gitlab-ci.loup.yml"
	if status, detail, nextYAML := planGitLabWorkflowUpgrade(opts.RepoRoot, glRel); status != "" {
		switch status {
		case "upgrade":
			if !canEdit(glRel) {
				rep.Skipped = append(rep.Skipped, glRel+" (tracked outdated CI workflow: "+detail+"; re-run with --team)")
			} else {
				rep.Updated = append(rep.Updated, glRel+" ("+detail+")")
				if !opts.DryRun {
					if wErr := os.WriteFile(filepath.Join(opts.RepoRoot, filepath.FromSlash(glRel)), []byte(nextYAML), 0o644); wErr != nil {
						return rep, wErr
					}
				}
			}
		case "custom_deprecated":
			rep.Skipped = append(rep.Skipped, glRel+" (customized workflow contains deprecated pattern: "+detail+"; review manually)")
		}
	}

	// 7. Migrate legacy `.loup/.manifest.json` -> `<cacheDir>/team-manifest.json`.
	legacyMFull := filepath.Join(opts.RepoRoot, filepath.FromSlash(manifestRelPath))
	if !isSetupSymlink(legacyMFull) && fileExists(legacyMFull) {
		if !canEdit(manifestRelPath) {
			rep.Skipped = append(rep.Skipped, manifestRelPath+" (tracked legacy manifest; re-run with --team)")
		} else {
			if opts.CacheDir != "" {
				rep.Migrated = append(rep.Migrated, manifestRelPath+" -> "+filepath.ToSlash(filepath.Join(opts.CacheDir, teamCacheManifest)))
			} else {
				rep.Removed = append(rep.Removed, manifestRelPath+" (legacy manifest)")
			}
			rep.DeletedFiles = append(rep.DeletedFiles, manifestRelPath)
			if !opts.DryRun {
				canDeleteLegacy := true
				if opts.CacheDir != "" {
					dst := filepath.Join(opts.CacheDir, teamCacheManifest)
					if isSetupSymlink(dst) {
						canDeleteLegacy = false
						rep.Skipped = append(rep.Skipped, manifestRelPath+" (target team-manifest.json is a symlink; skipped)")
					} else if err := mergeLegacyTeamManifest(legacyMFull, dst); err != nil {
						canDeleteLegacy = false
						return rep, fmt.Errorf("migrate %s: %w", manifestRelPath, err)
					}
				}
				if canDeleteLegacy && os.Remove(legacyMFull) == nil {
					_ = os.Remove(filepath.Dir(legacyMFull)) // removes `.loup` ONLY if completely empty
				}
			}
		}
	}

	// 8. Clean orphaned `.gitattributes` lines for removed auto-generated docs dirs.
	gaRel := ".gitattributes"
	gaFull := filepath.Join(opts.RepoRoot, gaRel)
	if !isSetupSymlink(gaFull) && fileExists(gaFull) {
		var orphanLines []string
		if !dirExists(filepath.Join(opts.RepoRoot, "docs", "loup")) {
			orphanLines = append(orphanLines, gitAttrLoupLine)
		}
		if !dirExists(filepath.Join(opts.RepoRoot, ".loup", "context")) {
			orphanLines = append(orphanLines, gitAttrContextLine)
		}
		if raw, err := os.ReadFile(gaFull); err == nil {
			s := string(raw)
			var matched []string
			for _, ln := range orphanLines {
				if strings.Contains(s, ln) {
					matched = append(matched, ln)
				}
			}
			if len(matched) > 0 {
				if !canEdit(gaRel) {
					rep.Skipped = append(rep.Skipped, gaRel+" (tracked orphaned docs/loup linguist line; re-run with --team)")
				} else {
					rep.Cleaned = append(rep.Cleaned, fmt.Sprintf("%s (removed %d orphaned docs rule(s))", gaRel, len(matched)))
					if !opts.DryRun {
						for _, ln := range matched {
							_, _ = stripLineFromFile(gaFull, ln)
						}
					}
				}
			}
		}
	}

	// 9. Clean obsolete cache artifacts from `<cacheDir>` (preserving runs.jsonl, hook-trace.tsv, stats-window.json, live caches).
	if opts.CacheDir != "" {
		cleaned := cleanObsoleteCacheDir(opts.CacheDir, opts.IncludeStaleSessionCaches, opts.DryRun)
		rep.Cleaned = append(rep.Cleaned, cleaned...)
	}

	return rep, nil
}

func isSetupSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func mergeLegacyTeamManifest(srcPath, dstPath string) error {
	srcRaw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	var srcM, dstM installManifest
	if json.Unmarshal(srcRaw, &srcM) != nil {
		return nil // non-JSON legacy file; skip copy without blocking removal
	}
	if existingRaw, rErr := os.ReadFile(dstPath); rErr == nil && len(existingRaw) > 0 {
		_ = json.Unmarshal(existingRaw, &dstM)
	}
	for _, f := range srcM.CreatedFiles {
		if !slices.Contains(dstM.CreatedFiles, f) {
			dstM.CreatedFiles = append(dstM.CreatedFiles, f)
		}
	}
	for _, f := range srcM.PatchedFiles {
		if !slices.Contains(dstM.PatchedFiles, f) {
			dstM.PatchedFiles = append(dstM.PatchedFiles, f)
		}
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(dstM, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, append(encoded, '\n'), 0o644)
}

func cleanLegacyMCP(repoRoot string, dryRun bool, canEdit func(rel string) bool) (removed, skipped, deleted []string) {
	cleanRoot := filepath.Clean(repoRoot)
	for _, spec := range []struct {
		rel       string
		parentKey string
	}{
		{mcpConfigRelPath, "mcpServers"},
		{cursorMCPRelPath, "mcpServers"},
		{opencodeConfigRelPath, "mcp"},
		{".gemini/settings.json", "mcpServers"},
	} {
		full := filepath.Join(repoRoot, filepath.FromSlash(spec.rel))
		if isSetupSymlink(full) {
			continue
		}
		has, wouldDelete := inspectJSONMCPServer(full, spec.parentKey)
		if !has {
			continue
		}
		if !canEdit(spec.rel) {
			skipped = append(skipped, spec.rel+" (tracked deprecated loup MCP server; re-run with --team)")
			continue
		}
		removed = append(removed, spec.rel+" (deprecated loup MCP server)")
		if wouldDelete {
			deleted = append(deleted, spec.rel)
		}
		if !dryRun {
			_ = removeJSONMCPServer(full, spec.rel, spec.parentKey)
			parent := filepath.Clean(filepath.Dir(full))
			if !fileExists(full) && parent != cleanRoot {
				_ = os.Remove(parent) // prunes parent dir ONLY if empty and strictly below repoRoot
			}
		}
	}

	codexFull := filepath.Join(repoRoot, filepath.FromSlash(codexConfigRelPath))
	if !isSetupSymlink(codexFull) {
		if raw, err := os.ReadFile(codexFull); err == nil && len(raw) > 0 {
			if cleaned, had := stripCodexMCPSection(string(raw)); had {
				if !canEdit(codexConfigRelPath) {
					skipped = append(skipped, codexConfigRelPath+" (tracked deprecated loup MCP server; re-run with --team)")
				} else {
					removed = append(removed, codexConfigRelPath+" (deprecated loup MCP server)")
					if strings.TrimSpace(cleaned) == "" {
						deleted = append(deleted, codexConfigRelPath)
					}
					if !dryRun {
						if strings.TrimSpace(cleaned) == "" {
							_ = os.Remove(codexFull)
							if parent := filepath.Clean(filepath.Dir(codexFull)); parent != cleanRoot {
								_ = os.Remove(parent)
							}
						} else {
							_ = os.WriteFile(codexFull, []byte(cleaned), 0o644)
						}
					}
				}
			}
		}
	}
	return removed, skipped, deleted
}

func inspectJSONMCPServer(fullPath, parentKey string) (hasLoup, wouldDelete bool) {
	raw, err := os.ReadFile(fullPath)
	if err != nil || len(raw) == 0 {
		return false, false
	}
	var root map[string]any
	if json.Unmarshal([]byte(stripTrailingJSONCommas(stripJSONCComments(string(raw)))), &root) != nil {
		return false, false
	}
	servers, ok := root[parentKey].(map[string]any)
	if !ok {
		return false, false
	}
	if _, ok := servers["loup"]; !ok {
		return false, false
	}
	return true, len(servers) == 1 && len(root) == 1
}

func canonicalContextPointerBlock() string {
	return agentsMarkStart + "\n" +
		"Keep native read/grep for routine lookups. Use `loup ctx --impact <file#Symbol>` before breaking APIs and `loup ctx --diff` when resuming a branch.\n" +
		agentsMarkEnd
}

func planPointerBlockUpgrade(fullPath string) (changed bool, updated string, found bool) {
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return false, "", false
	}
	useCRLF := strings.Contains(string(raw), "\r\n")
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	sIdx := strings.Index(norm, agentsMarkStart)
	if sIdx < 0 {
		return false, "", false
	}
	afterStart := sIdx + len(agentsMarkStart)
	eRel := strings.Index(norm[afterStart:], agentsMarkEnd)
	if eRel < 0 {
		return false, "", false
	}
	endIdx := afterStart + eRel + len(agentsMarkEnd)
	want := canonicalContextPointerBlock()
	cur := norm[sIdx:endIdx]
	if strings.TrimSpace(cur) == strings.TrimSpace(want) {
		return false, "", true
	}
	next := norm[:sIdx] + want + norm[endIdx:]
	if useCRLF {
		next = strings.ReplaceAll(next, "\n", "\r\n")
	}
	return true, next, true
}

var (
	ghBranchesRe    = model.NewLazyRegexp(`(?m)^\s*branches:\s*\[([^\]]+)\]`)
	ghVersionRe     = model.NewLazyRegexp(`(?m)^\s*version:\s*"([^"]+)"`)
	ghJobKeyRe      = model.NewLazyRegexp(`(?m)^  ([a-zA-Z0-9_-]+):\s*$`)
	ghPinnedSHARe   = model.NewLazyRegexp(`@[0-9a-fA-F]{40}\b`)
	ghRunsOnRe      = model.NewLazyRegexp(`(?m)^\s*runs-on:\s*(\S+)`)
	ghArgsRe        = model.NewLazyRegexp(`(?m)^\s*args:\s*(.+)$`)
	glTopLevelJobRe = model.NewLazyRegexp(`(?m)^([a-zA-Z0-9_.-]+):\s*$`)
)

func planGitHubWorkflowUpgrade(repoRoot, rel, fallbackBranch string) (status, detail, nextYAML string) {
	full := filepath.Join(repoRoot, filepath.FromSlash(rel))
	if isSetupSymlink(full) {
		return "", "", ""
	}
	raw, err := os.ReadFile(full)
	if err != nil || len(raw) == 0 {
		return "", "", ""
	}
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.Contains(s, "seaG7/Loup/action") && !strings.Contains(s, "Loup Commit Integrity") {
		return "", "", ""
	}

	var reasons []string
	if strings.Contains(s, "path: .git/loup") {
		reasons = append(reasons, "caches entire .git/loup instead of facts/graph/docs split")
	} else if strings.Contains(s, "actions/cache@v4") && !strings.Contains(s, "actions/cache/restore@v4") {
		reasons = append(reasons, "missing PR restore/push cache split")
	}
	if strings.Contains(s, `args: "verify"`) || strings.Contains(s, "args: verify") {
		reasons = append(reasons, "deprecated 'verify' command")
	}
	if strings.Contains(s, "loup mcp") || strings.Contains(s, "loup digest") {
		reasons = append(reasons, "deprecated CLI subcommand")
	}
	if len(reasons) == 0 {
		return "", "", ""
	}

	// Preserve ANY customized workflow (explicit opt-out, extra jobs, uncommented codeql/security-events,
	// custom env/adapters, custom runs-on, non-default args, custom run: steps, pinned SHAs, extra triggers).
	if strings.Contains(s, "# loup:custom") || isCustomizedGitHubWorkflow(s) {
		return "custom_deprecated", strings.Join(reasons, "; "), ""
	}

	// Preserve user's exact configured branch list (including `[main]` or `[main, release]`) and action version pin!
	branchesExpr := ""
	if m := ghBranchesRe.FindStringSubmatch(s); len(m) == 2 {
		branchesExpr = strings.TrimSpace(m[1])
	}
	ver := "source"
	if m := ghVersionRe.FindStringSubmatch(s); len(m) == 2 && strings.TrimSpace(m[1]) != "" {
		ver = strings.TrimSpace(m[1])
	}
	var next string
	if branchesExpr != "" {
		next = githubWorkflowYAMLWithBranches(branchesExpr, ver)
	} else {
		next = githubWorkflowYAMLWithVersion(fallbackBranch, ver)
	}
	if strings.TrimSpace(next) == strings.TrimSpace(s) {
		return "", "", ""
	}
	return "upgrade", strings.Join(reasons, "; "), next
}

func isCustomizedGitHubWorkflow(yamlText string) bool {
	if !isSingleLoupGateJob(yamlText) {
		return true
	}
	// Inspect ONLY non-comment lines so commented optional CodeQL/filter examples don't trigger false positives.
	var activeLines []string
	usesCount := 0
	for line := range strings.SplitSeq(yamlText, "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		activeLines = append(activeLines, line)
		if strings.HasPrefix(tr, "- uses:") || strings.HasPrefix(tr, "uses:") {
			usesCount++
		}
		if strings.HasPrefix(tr, "run:") || strings.HasPrefix(tr, "- run:") {
			return true
		}
		if strings.HasPrefix(tr, "env:") ||
			strings.HasPrefix(tr, "workflow_dispatch:") ||
			strings.HasPrefix(tr, "schedule:") ||
			strings.HasPrefix(tr, "workflow_call:") ||
			strings.Contains(tr, "security-events:") ||
			strings.Contains(tr, "codeql-action") ||
			strings.Contains(tr, "LOUP_ALLOW_ADAPTERS") ||
			strings.Contains(tr, "LOUP_OFFLINE") {
			return true
		}
	}
	if usesCount > 5 {
		return true
	}
	activeText := strings.Join(activeLines, "\n")
	if ghPinnedSHARe.MatchString(activeText) {
		return true
	}
	if m := ghRunsOnRe.FindStringSubmatch(activeText); len(m) == 2 && strings.TrimSpace(m[1]) != "ubuntu-latest" {
		return true
	}
	if m := ghArgsRe.FindStringSubmatch(activeText); len(m) == 2 {
		argVal := strings.Trim(strings.TrimSpace(m[1]), `"'`)
		if argVal != "ci" && argVal != "verify" {
			return true
		}
	}
	return false
}

func isSingleLoupGateJob(yamlText string) bool {
	jobsIdx := strings.Index(yamlText, "\njobs:\n")
	if jobsIdx < 0 {
		return false
	}
	tail := yamlText[jobsIdx+len("\njobs:\n"):]
	matches := ghJobKeyRe.FindAllStringSubmatch(tail, -1)
	if len(matches) != 1 {
		return false
	}
	return matches[0][1] == "loup-gate"
}

func planGitLabWorkflowUpgrade(repoRoot, rel string) (status, detail, nextYAML string) {
	full := filepath.Join(repoRoot, filepath.FromSlash(rel))
	if isSetupSymlink(full) {
		return "", "", ""
	}
	raw, err := os.ReadFile(full)
	if err != nil || len(raw) == 0 {
		return "", "", ""
	}
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if !strings.Contains(s, "loup-check:") {
		return "", "", ""
	}
	if !strings.Contains(s, "loup verify") && !strings.Contains(s, "loup digest") {
		return "", "", ""
	}
	if strings.Contains(s, "# loup:custom") || isCustomizedGitLabWorkflow(s) {
		return "custom_deprecated", "deprecated loup verify/digest command", ""
	}
	return "upgrade", "upgraded to canonical `loup ci`", gitlabCIYAML()
}

func isCustomizedGitLabWorkflow(yamlText string) bool {
	topJobs := glTopLevelJobRe.FindAllStringSubmatch(yamlText, -1)
	if len(topJobs) != 1 || topJobs[0][1] != "loup-check" {
		return true
	}
	for line := range strings.SplitSeq(yamlText, "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		if strings.HasPrefix(tr, "image:") || strings.HasPrefix(tr, "tags:") ||
			strings.HasPrefix(tr, "rules:") || strings.HasPrefix(tr, "only:") ||
			strings.HasPrefix(tr, "except:") {
			return true
		}
		if strings.HasPrefix(tr, "LOUP_VERSION:") && !strings.Contains(tr, `"v0.3.0"`) {
			return true
		}
	}
	return false
}

func cleanObsoleteCacheDir(cacheDir string, includeStaleSessions, dryRun bool) []string {
	var cleaned []string
	// 1. Removed-subsystem cache artifacts (ALWAYS flagged & cleaned!)
	obsoleteExact := []struct {
		name  string
		label string
	}{
		{"design-profile.json", "removed design subsystem cache"},
		{"search.cbor.zst", "removed search BM25 cache"},
		{"read-symmap.json", "removed Read-hook symbol cache"},
	}
	for _, ob := range obsoleteExact {
		full := filepath.Join(cacheDir, ob.name)
		if info, err := os.Lstat(full); err == nil && !info.IsDir() {
			cleaned = append(cleaned, filepath.ToSlash(full)+" ("+ob.label+")")
			if !dryRun {
				_ = os.Remove(full)
			}
		}
	}
	// Removed ephemeral docs directory inside cacheDir
	docsSub := filepath.Join(cacheDir, "docs")
	if info, err := os.Lstat(docsSub); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		cleaned = append(cleaned, filepath.ToSlash(docsSub)+" (removed ephemeral docs cache)")
		if !dryRun {
			_ = os.RemoveAll(docsSub)
		}
	}

	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return cleaned
	}
	staleCutoff := time.Now().Add(-7 * 24 * time.Hour)
	var staleCount int
	var stalePaths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "design-profile-") && strings.HasSuffix(name, ".json") {
			full := filepath.Join(cacheDir, name)
			cleaned = append(cleaned, filepath.ToSlash(full)+" (removed design subsystem cache)")
			if !dryRun {
				_ = os.Remove(full)
			}
			continue
		}
		if !includeStaleSessions {
			continue
		}
		isSessionTemp := strings.HasPrefix(name, "session-edits-") ||
			strings.HasPrefix(name, "stop-clean-") ||
			strings.HasPrefix(name, "hook-ctx-seen-") ||
			strings.HasPrefix(name, "hook-jit-count-") ||
			strings.HasPrefix(name, "hook-loop-") ||
			strings.HasPrefix(name, "wrap-thrash-") ||
			strings.HasPrefix(name, "session-mut-") ||
			strings.HasPrefix(name, "filters-head-") ||
			strings.HasPrefix(name, "head-config-")
		if !isSessionTemp {
			continue
		}
		if info, sErr := e.Info(); sErr == nil && info.ModTime().Before(staleCutoff) {
			staleCount++
			stalePaths = append(stalePaths, filepath.Join(cacheDir, name))
		}
	}
	if staleCount > 0 {
		cleaned = append(cleaned, fmt.Sprintf("%s (%d stale session temp file(s) >7d)", filepath.ToSlash(cacheDir), staleCount))
		if !dryRun {
			for _, p := range stalePaths {
				_ = os.Remove(p)
			}
		}
	}
	slices.Sort(cleaned)
	return cleaned
}
