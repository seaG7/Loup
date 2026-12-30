package verify

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"

	"path"
	"path/filepath"

	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/modfile"

	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func extractAddedManifestPackages(path string, baseSrc, headSrc []byte) (ecosystem string, added []string) {
	base := strings.ToLower(filepath.Base(path))
	var baseSet, headSet map[string]bool
	switch {
	case base == "package.json":
		ecosystem = "npm"
		baseSet = parsePackageJSONDeps(baseSrc)
		headSet = parsePackageJSONDeps(headSrc)
	case base == "go.mod":
		ecosystem = "go"
		baseSet = parseGoModDeps(baseSrc)
		headSet = parseGoModDeps(headSrc)
	case base == "cargo.toml":
		ecosystem = "crates"
		baseSet = parseCargoTomlDeps(baseSrc)
		headSet = parseCargoTomlDeps(headSrc)
	case base == "pyproject.toml":
		ecosystem = "pypi"
		baseSet = parsePyprojectDeps(baseSrc)
		headSet = parsePyprojectDeps(headSrc)
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		ecosystem = "pypi"
		baseSet = parseRequirementsTxtDeps(baseSrc)
		headSet = parseRequirementsTxtDeps(headSrc)
	default:
		return "", nil
	}
	for pkg := range headSet {
		if !baseSet[pkg] {
			added = append(added, pkg)
		}
	}
	slices.Sort(added)
	return ecosystem, added
}

func parsePackageJSONDeps(src []byte) map[string]bool {
	out := make(map[string]bool)
	if len(src) == 0 {
		return out
	}
	var pkg struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if json.Unmarshal(src, &pkg) != nil {
		return out
	}
	for _, m := range []map[string]string{pkg.Dependencies, pkg.DevDependencies, pkg.OptionalDependencies} {
		for name, ver := range m {
			v := strings.TrimSpace(ver)
			lv := strings.ToLower(v)
			if strings.HasPrefix(lv, "workspace:") || strings.HasPrefix(lv, "file:") || strings.HasPrefix(lv, "link:") ||
				strings.HasPrefix(lv, "path:") || strings.HasPrefix(lv, "git+") || strings.HasPrefix(lv, "git://") ||
				strings.HasPrefix(lv, "http://") || strings.HasPrefix(lv, "https://") ||
				strings.HasPrefix(lv, "github:") {
				continue
			}
			// Handle npm alias syntax `"my-alias": "npm:real-pkg@^1.0.0"` -> check `"real-pkg"`!
			if after, ok := strings.CutPrefix(v, "npm:"); ok {
				if idx := strings.LastIndexByte(after, '@'); idx > 0 {
					name = after[:idx]
				} else {
					name = after
				}
			}
			out[name] = true
		}
	}
	return out
}

func parseGoModDeps(src []byte) map[string]bool {
	out := make(map[string]bool)
	if len(src) == 0 {
		return out
	}
	mf, err := modfile.ParseLax("go.mod", src, nil)
	if err != nil {
		return out
	}
	replaced := make(map[string]bool)
	for _, rep := range mf.Replace {
		replaced[rep.Old.Path] = true
	}
	for _, req := range mf.Require {
		if !req.Indirect && !replaced[req.Mod.Path] {
			out[req.Mod.Path] = true
		}
	}
	return out
}

func parseCargoTomlDeps(src []byte) map[string]bool {
	out := make(map[string]bool)
	if len(src) == 0 {
		return out
	}
	var doc struct {
		Dependencies      map[string]any `toml:"dependencies"`
		DevDependencies   map[string]any `toml:"dev-dependencies"`
		BuildDependencies map[string]any `toml:"build-dependencies"`
		Workspace         struct {
			Dependencies map[string]any `toml:"dependencies"`
		} `toml:"workspace"`
	}
	if toml.Unmarshal(src, &doc) != nil {
		return out
	}
	for _, m := range []map[string]any{doc.Dependencies, doc.DevDependencies, doc.BuildDependencies, doc.Workspace.Dependencies} {
		for name, val := range m {
			if tbl, ok := val.(map[string]any); ok {
				if _, hasPath := tbl["path"]; hasPath {
					continue
				}
				if _, hasGit := tbl["git"]; hasGit {
					continue
				}
				if _, hasReg := tbl["registry"]; hasReg {
					continue // Custom private registry crate
				}
				if ws, _ := tbl["workspace"].(bool); ws {
					continue
				}
				if realPkg, ok := tbl["package"].(string); ok && realPkg != "" {
					name = realPkg
				}
			}
			out[name] = true
		}
	}
	return out
}

func parsePyprojectDeps(src []byte) map[string]bool {
	out := make(map[string]bool)
	if len(src) == 0 {
		return out
	}
	var doc struct {
		Project struct {
			Dependencies         []string            `toml:"dependencies"`
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		DependencyGroups map[string][]any `toml:"dependency-groups"`
		Tool             struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if toml.Unmarshal(src, &doc) != nil {
		return out
	}
	addSpec := func(spec string) {
		spec = strings.TrimSpace(spec)
		if spec == "" || strings.Contains(spec, " @ ") {
			return
		}
		if m := reqPkgRe.FindStringSubmatch(spec); m != nil {
			out[strings.ToLower(m[1])] = true
		}
	}
	for _, spec := range doc.Project.Dependencies {
		addSpec(spec)
	}
	for _, group := range doc.Project.OptionalDependencies {
		for _, spec := range group {
			addSpec(spec)
		}
	}
	for _, group := range doc.DependencyGroups {
		for _, item := range group {
			if s, ok := item.(string); ok {
				addSpec(s)
			}
		}
	}
	for name, val := range doc.Tool.Poetry.Dependencies {
		if strings.EqualFold(name, "python") {
			continue
		}
		if tbl, ok := val.(map[string]any); ok {
			if _, hasPath := tbl["path"]; hasPath {
				continue
			}
			if _, hasGit := tbl["git"]; hasGit {
				continue
			}
			if _, hasURL := tbl["url"]; hasURL {
				continue
			}
		}
		out[strings.ToLower(name)] = true
	}
	return out
}

func parseRequirementsTxtDeps(src []byte) map[string]bool {
	out := make(map[string]bool)
	for line := range strings.SplitSeq(string(src), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") ||
			strings.HasPrefix(t, ".") || strings.HasPrefix(t, "/") ||
			strings.Contains(t, "://") || strings.HasPrefix(t, "git+") {
			continue
		}
		if m := reqPkgRe.FindStringSubmatch(t); m != nil {
			out[strings.ToLower(cmp.Or(m[1], ""))] = true
		}
	}
	return out
}

// CheckLockfileManifestDesync runs 100% offline to warn (AdvisoryOnly) when a commit adds
// new external dependencies to a package manifest (`package.json`, `go.mod`, `Cargo.toml`, `pyproject.toml`)
// without updating its nearest tracked lockfile in BaseRef/HEAD.
// Emits 0 findings when the repository does not track a lockfile for that ecosystem.
func CheckLockfileManifestDesync(
	ctx context.Context,
	repo *gitrepo.Repo,
	baseRef string,
	rawChanges []gitrepo.FileChange,
	filteredChanges []gitrepo.FileChange,
	baseRawByPath, headRawByPath map[string][]byte,
	workingFiles []string,
) []model.Finding {
	type manifestCand struct {
		path      string
		baseName  string
		addedDeps []string
	}
	var cands []manifestCand
	for _, ch := range filteredChanges {
		if ch.Kind == gitrepo.ChangeDeleted {
			continue
		}
		p := filepath.ToSlash(ch.Path)
		if config.IsVendoredPath(p) || isSlopTestOrFixture(p) {
			continue
		}
		baseName := strings.ToLower(filepath.Base(p))
		if baseName != "package.json" && baseName != "go.mod" && baseName != "cargo.toml" && baseName != "pyproject.toml" {
			continue
		}
		headSrc := headRawByPath[ch.Path]
		if len(headSrc) == 0 {
			headSrc = headRawByPath[p]
		}
		if len(headSrc) == 0 {
			continue
		}
		baseSrc := baseRawByPath[ch.Path]
		if len(baseSrc) == 0 {
			baseSrc = baseRawByPath[p]
		}
		var baseSet, headSet map[string]bool
		switch baseName {
		case "package.json":
			baseSet = parsePackageJSONDepsFiltered(baseSrc, false)
			headSet = parsePackageJSONDepsFiltered(headSrc, false)
		case "go.mod":
			// Include indirect requires in baseSet so promoting an existing `// indirect` dep to direct never FPs!
			baseSet = parseGoModAllDeps(baseSrc)
			headSet = parseGoModDeps(headSrc)
		case "cargo.toml":
			baseSet = parseCargoTomlDeps(baseSrc)
			headSet = parseCargoTomlDeps(headSrc)
		case "pyproject.toml":
			baseSet = parsePyprojectDeps(baseSrc)
			headSet = parsePyprojectDeps(headSrc)
		}
		var added []string
		for pkg := range headSet {
			if !baseSet[pkg] {
				added = append(added, pkg)
			}
		}
		if len(added) == 0 {
			continue
		}
		slices.Sort(added)
		cands = append(cands, manifestCand{path: p, baseName: baseName, addedDeps: added})
	}
	if len(cands) == 0 {
		return nil
	}

	changedSet := make(map[string]bool, len(rawChanges))
	for _, ch := range rawChanges {
		changedSet[filepath.ToSlash(ch.Path)] = true
	}

	treeSet := make(map[string]bool)
	lockCandidates := func(manifestBase string) []string {
		switch manifestBase {
		case "package.json":
			return []string{"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "npm-shrinkwrap.json"}
		case "go.mod":
			return []string{"go.sum"}
		case "cargo.toml":
			return []string{"Cargo.lock"}
		case "pyproject.toml":
			return []string{"uv.lock", "poetry.lock", "pdm.lock"}
		}
		return nil
	}

	// Probe ONLY candidate ancestor lockfile paths at baseRef via `git ls-tree --name-only`
	// (0 blob RAM, exact handling of >8 MiB lockfiles & 0-byte `go.sum`, and NO false workingFiles
	// fallback when baseRef cleanly has 0 lockfiles!).
	probedBaseOK := false
	if repo != nil && baseRef != "" {
		candPaths := make([]string, 0, len(cands)*6)
		seenCand := make(map[string]bool)
		for _, mc := range cands {
			locks := lockCandidates(mc.baseName)
			dir := path.Dir(mc.path)
			for {
				for _, lf := range locks {
					cand := lf
					if dir != "" && dir != "." {
						cand = dir + "/" + lf
					}
					if !seenCand[cand] {
						seenCand[cand] = true
						candPaths = append(candPaths, cand)
					}
				}
				if mc.baseName == "go.mod" || dir == "" || dir == "." {
					break
				}
				next := path.Dir(dir)
				if next == dir {
					break
				}
				dir = next
			}
		}
		if len(candPaths) > 0 {
			if existing, err := repo.ListTreePathsExist(ctx, baseRef, candPaths); err == nil {
				probedBaseOK = true
				for p := range existing {
					treeSet[p] = true
				}
			}
		} else {
			probedBaseOK = true
		}
	}
	if !probedBaseOK && len(treeSet) == 0 {
		for _, f := range workingFiles {
			treeSet[filepath.ToSlash(f)] = true
		}
	}
	if len(treeSet) == 0 {
		return nil
	}

	var findings []model.Finding
	for _, mc := range cands {
		locks := lockCandidates(mc.baseName)
		dir := path.Dir(mc.path)
		var levelLocks []string
		for {
			for _, lf := range locks {
				cand := lf
				if dir != "" && dir != "." {
					cand = dir + "/" + lf
				}
				if treeSet[cand] {
					levelLocks = append(levelLocks, cand)
				}
			}
			// Go's go.sum is strictly sibling-scoped to go.mod (never walk parent modules!).
			if len(levelLocks) > 0 || mc.baseName == "go.mod" || dir == "" || dir == "." {
				break
			}
			next := path.Dir(dir)
			if next == dir {
				break
			}
			dir = next
		}
		if len(levelLocks) == 0 {
			continue
		}
		anyUpdated := false
		for _, lf := range levelLocks {
			if changedSet[lf] {
				anyUpdated = true
				break
			}
		}
		if anyUpdated {
			continue
		}
		nearestLock := levelLocks[0]
		shown := mc.addedDeps
		extra := ""
		if len(shown) > 3 {
			extra = fmt.Sprintf(" (+%d more)", len(shown)-3)
			shown = shown[:3]
		}
		findings = append(findings, model.Finding{
			RuleID:       "LOCKFILE_MANIFEST_DESYNC",
			Category:     "agent-sec",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			File:         mc.path,
			Line:         1,
			Message:      fmt.Sprintf("Manifest %s added external dependency %s%s without updating tracked lockfile %s", mc.path, strings.Join(shown, ", "), extra, nearestLock),
			FixHint:      fmt.Sprintf("Run your package manager to sync %s with %s so CI builds remain reproducible.", nearestLock, mc.path),
		})
	}
	return findings
}

func parseGoModAllDeps(src []byte) map[string]bool {
	out := make(map[string]bool)
	if len(src) == 0 {
		return out
	}
	mf, err := modfile.ParseLax("go.mod", src, nil)
	if err != nil {
		return out
	}
	for _, req := range mf.Require {
		out[req.Mod.Path] = true
	}
	return out
}

func parsePackageJSONDepsFiltered(src []byte, includeOptional bool) map[string]bool {
	out := make(map[string]bool)
	if len(src) == 0 {
		return out
	}
	var pkg struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if json.Unmarshal(src, &pkg) != nil {
		return out
	}
	maps := []map[string]string{pkg.Dependencies, pkg.DevDependencies}
	if includeOptional {
		maps = append(maps, pkg.OptionalDependencies)
	}
	for _, m := range maps {
		for name, ver := range m {
			v := strings.TrimSpace(ver)
			lv := strings.ToLower(v)
			if strings.HasPrefix(lv, "workspace:") || strings.HasPrefix(lv, "file:") || strings.HasPrefix(lv, "link:") ||
				strings.HasPrefix(lv, "path:") || strings.HasPrefix(lv, "git+") || strings.HasPrefix(lv, "git://") ||
				strings.HasPrefix(lv, "http://") || strings.HasPrefix(lv, "https://") ||
				strings.HasPrefix(lv, "github:") {
				continue
			}
			if after, ok := strings.CutPrefix(v, "npm:"); ok {
				if idx := strings.LastIndexByte(after, '@'); idx > 0 {
					name = after[:idx]
				} else {
					name = after
				}
			}
			out[name] = true
		}
	}
	return out
}

// CheckPackageLifecycleScripts detects newly added or modified dangerous npm lifecycle hooks
// (`preinstall`, `install`, `postinstall`, `prepare`) in `package.json` — a primary supply-chain/AI-backdoor vector.
func CheckPackageLifecycleScripts(relPath string, baseSrc, headSrc []byte) []model.Finding {
	relPath = filepath.ToSlash(relPath)
	if !strings.EqualFold(filepath.Base(relPath), "package.json") || len(headSrc) == 0 {
		return nil
	}
	parseScripts := func(raw []byte) map[string]string {
		var pkg struct {
			Scripts map[string]string `json:"scripts"`
		}
		if len(raw) == 0 || json.Unmarshal(raw, &pkg) != nil {
			return nil
		}
		return pkg.Scripts
	}
	baseScripts := parseScripts(baseSrc)
	headScripts := parseScripts(headSrc)
	if len(headScripts) == 0 {
		return nil
	}
	dangerous := []string{
		"preinstall", "install", "postinstall", "prepare",
		"prepack", "postpack", "prepublishOnly", "preuninstall", "postuninstall",
	}
	var findings []model.Finding
	for _, hook := range dangerous {
		hVal := strings.TrimSpace(headScripts[hook])
		if hVal == "" {
			continue
		}
		bVal := strings.TrimSpace(baseScripts[hook])
		if hVal == bVal {
			continue
		}
		line := findLineContaining(string(headSrc), `"`+hook+`"`)
		findings = append(findings, model.Finding{
			RuleID:         "PACKAGE_LIFECYCLE_SCRIPT_ADDED",
			Category:       "agent-sec",
			Severity:       model.SevBlocker,
			NoInlineWaiver: true,
			File:           relPath,
			Line:           line,
			Message:        fmt.Sprintf("Lifecycle script %q added/modified in %s: %q", hook, relPath, hVal),
			FixHint:        "Audit install-time scripts carefully — package.json lifecycle hooks execute arbitrary commands during `npm install`.",
		})
	}
	return findings
}
