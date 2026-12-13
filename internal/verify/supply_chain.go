package verify

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"

	"github.com/seaG7/Loup/internal/model"
)

var (
	// Matches raw HTTP or IP-literal registry URLs in lockfiles (supply-chain hijack / MITM signal).
	insecureLockURLRe = regexp.MustCompile(`(?i)(http://[^\s"'<>]+|https?://\d{1,3}(?:\.\d{1,3}){3}[:/][^\s"'<>]*)`)
	reqPkgRe          = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,127})`)
	npmPkgValidRe     = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
	pypiPkgValidRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	cratePkgValidRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
)

// RegistryEndpoints allows injecting local httptest servers for 100% deterministic offline tests.
type RegistryEndpoints struct {
	NPM     string
	PyPI    string
	Crates  string
	GoProxy string
}

// DefaultRegistryEndpoints returns official public package registry endpoints.
func DefaultRegistryEndpoints() RegistryEndpoints {
	return RegistryEndpoints{
		NPM:     "https://registry.npmjs.org",
		PyPI:    "https://pypi.org",
		Crates:  "https://crates.io",
		GoProxy: "https://proxy.golang.org",
	}
}

func fillEndpoints(ep RegistryEndpoints) RegistryEndpoints {
	def := DefaultRegistryEndpoints()
	return RegistryEndpoints{
		NPM:     cmp.Or(ep.NPM, def.NPM),
		PyPI:    cmp.Or(ep.PyPI, def.PyPI),
		Crates:  cmp.Or(ep.Crates, def.Crates),
		GoProxy: cmp.Or(ep.GoProxy, def.GoProxy),
	}
}

func isOfflineEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("LOUP_OFFLINE")))
	return v == "1" || v == "true" || v == "yes"
}

type lockEntry struct {
	hashes   map[string]bool
	resolved string
	present  bool
}

// CheckLockfileIntegrity runs 100% OFFLINE deterministic supply-chain checks across ALL major lockfiles
// (go.sum, package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, Cargo.lock, poetry.lock, uv.lock):
// 1. Detects modified, added-duplicate, or stripped integrity hashes for an existing (package, version).
// 2. Detects swapped resolved registry hostnames for an existing (package, version).
// 3. Detects newly injected raw `http://` or IP-literal URLs (parsed via net/url, immune to `/localhost/` bypasses!).
func CheckLockfileIntegrity(path string, baseSrc, headSrc []byte) []model.Finding {
	path = filepath.ToSlash(path)
	baseName := strings.ToLower(filepath.Base(path))
	if !isLockfileName(baseName) || len(headSrc) == 0 {
		return nil
	}

	var findings []model.Finding

	if len(baseSrc) > 0 {
		baseEntries := extractLockfileEntries(baseName, baseSrc)
		headEntries := extractLockfileEntries(baseName, headSrc)

		var keys []string
		for k := range baseEntries {
			keys = append(keys, k)
		}
		slices.Sort(keys)

		for _, k := range keys {
			be := baseEntries[k]
			he, exists := headEntries[k]
			if !exists {
				continue
			}
			line := findLineContaining(string(headSrc), lockEntrySearchToken(k))

			// 1a. Stripped integrity hash for an unchanged (pkg, version)!
			if len(be.hashes) > 0 && len(he.hashes) == 0 {
				findings = append(findings, model.Finding{
					RuleID:      "LOCKFILE_HASH_TAMPERING",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        path,
					Line:        line,
					Message:     fmt.Sprintf("Lockfile integrity hash stripped for existing package version %q", k),
					FixHint:     "Restore the integrity hash from the official package manager lockfile.",
				})
				continue
			}

			// 1b. Modified or injected extra hash for an existing (pkg, version) (catches go.sum duplicate-line injection too!)
			if len(be.hashes) > 0 && len(he.hashes) > 0 {
				tampered := false
				for hh := range he.hashes {
					if !be.hashes[hh] {
						tampered = true
						break
					}
				}
				if tampered {
					findings = append(findings, model.Finding{
						RuleID:      "LOCKFILE_HASH_TAMPERING",
						Category:    "agent-sec",
						Severity:    model.SevBlocker,
						HardBlocker: true,
						File:        path,
						Line:        line,
						Message:     fmt.Sprintf("Lockfile integrity hash modified for existing package version %q without version bump", k),
						FixHint:     "Regenerate the lockfile cleanly from the official package manager; never hand-edit or overwrite existing integrity hashes.",
					})
				}
			}

			// 1c. Swapped resolved registry host for an unchanged (pkg, version)!
			if be.resolved != "" && he.resolved != "" && urlHost(be.resolved) != "" && urlHost(he.resolved) != "" && !strings.EqualFold(urlHost(be.resolved), urlHost(he.resolved)) {
				findings = append(findings, model.Finding{
					RuleID:      "LOCKFILE_HASH_TAMPERING",
					Category:    "agent-sec",
					Severity:    model.SevBlocker,
					HardBlocker: true,
					File:        path,
					Line:        line,
					Message:     fmt.Sprintf("Lockfile resolved host changed for %q (%s -> %s) without version bump", k, urlHost(be.resolved), urlHost(he.resolved)),
					FixHint:     "Keep resolved tarball URLs pointing to the official package registry.",
				})
			}
		}
	}

	// 2. Newly added raw `http://` or IP-literal resolved URLs (strictly validated with url.Parse hostname!)
	for lineNum, line := range diffAddedLines(string(baseSrc), string(headSrc)) {
		for _, m := range insecureLockURLRe.FindAllString(line, -1) {
			if isAllowedLockHTTPURL(m) {
				continue
			}
			findings = append(findings, model.Finding{
				RuleID:      "LOCKFILE_HASH_TAMPERING",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        path,
				Line:        lineNum,
				Message:     fmt.Sprintf("Insecure or raw-IP package URL introduced in lockfile: %s", m),
				FixHint:     "Use HTTPS official registry URLs in lockfiles.",
			})
		}
	}

	return findings
}

func isAllowedLockHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "www.w3.org" || host == "spdx.org"
}

func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func isLockfileName(lowerBase string) bool {
	switch lowerBase {
	case "package-lock.json", "npm-shrinkwrap.json", "go.sum", "cargo.lock", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock":
		return true
	}
	return false
}

func addLockHash(m map[string]*lockEntry, key, hash, resolved string) {
	if key == "" {
		return
	}
	e, ok := m[key]
	if !ok {
		e = &lockEntry{hashes: make(map[string]bool), present: true}
		m[key] = e
	}
	if hash != "" {
		e.hashes[hash] = true
	}
	if resolved != "" && e.resolved == "" {
		e.resolved = resolved
	}
}

func extractLockfileEntries(lowerBase string, src []byte) map[string]*lockEntry {
	out := make(map[string]*lockEntry)
	switch lowerBase {
	case "go.sum":
		for line := range strings.SplitSeq(string(src), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				addLockHash(out, fields[0]+"@"+fields[1], fields[2], "")
			}
		}

	case "package-lock.json", "npm-shrinkwrap.json":
		type npmDep struct {
			Version      string            `json:"version"`
			Integrity    string            `json:"integrity"`
			Resolved     string            `json:"resolved"`
			Dependencies map[string]npmDep `json:"dependencies"`
		}
		var lock struct {
			Packages     map[string]npmDep `json:"packages"`
			Dependencies map[string]npmDep `json:"dependencies"`
		}
		if json.Unmarshal(src, &lock) == nil {
			for pkgPath, entry := range lock.Packages {
				if pkgPath != "" && entry.Version != "" {
					addLockHash(out, pkgPath+"@"+entry.Version, entry.Integrity, entry.Resolved)
				}
			}
			var walkDeps func(prefix string, deps map[string]npmDep)
			walkDeps = func(prefix string, deps map[string]npmDep) {
				for name, entry := range deps {
					full := name
					if prefix != "" {
						full = prefix + "/" + name
					}
					if name != "" && entry.Version != "" {
						addLockHash(out, full+"@"+entry.Version, entry.Integrity, entry.Resolved)
					}
					if len(entry.Dependencies) > 0 {
						walkDeps(full, entry.Dependencies)
					}
				}
			}
			walkDeps("", lock.Dependencies)
		}

	case "cargo.lock":
		var lock struct {
			Packages []struct {
				Name     string `toml:"name"`
				Version  string `toml:"version"`
				Checksum string `toml:"checksum"`
				Source   string `toml:"source"`
			} `toml:"package"`
		}
		if toml.Unmarshal(src, &lock) == nil {
			for _, p := range lock.Packages {
				if p.Name != "" && p.Version != "" {
					addLockHash(out, p.Name+"@"+p.Version, p.Checksum, "")
				}
			}
		}

	case "poetry.lock":
		var lock struct {
			Packages []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
				Files   []struct {
					Hash string `toml:"hash"`
				} `toml:"files"`
			} `toml:"package"`
		}
		if toml.Unmarshal(src, &lock) == nil {
			for _, p := range lock.Packages {
				if p.Name == "" || p.Version == "" {
					continue
				}
				key := strings.ToLower(p.Name) + "@" + p.Version
				addLockHash(out, key, "", "")
				for _, f := range p.Files {
					if f.Hash != "" {
						addLockHash(out, key, f.Hash, "")
					}
				}
			}
		}

	case "uv.lock":
		var lock struct {
			Packages []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
				SDist   struct {
					Hash string `toml:"hash"`
				} `toml:"sdist"`
				Wheels []struct {
					Hash string `toml:"hash"`
				} `toml:"wheels"`
			} `toml:"package"`
		}
		if toml.Unmarshal(src, &lock) == nil {
			for _, p := range lock.Packages {
				if p.Name == "" || p.Version == "" {
					continue
				}
				key := strings.ToLower(p.Name) + "@" + p.Version
				addLockHash(out, key, p.SDist.Hash, "")
				for _, w := range p.Wheels {
					if w.Hash != "" {
						addLockHash(out, key, w.Hash, "")
					}
				}
			}
		}

	case "pnpm-lock.yaml":
		inPackages := false
		curPkg := ""
		for line := range strings.SplitSeq(string(src), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			indent := leadingIndent(line)
			if indent == 0 {
				inPackages = strings.TrimSuffix(t, ":") == "packages"
				curPkg = ""
				continue
			}
			if !inPackages {
				continue
			}
			if indent == 2 && strings.HasSuffix(t, ":") {
				curPkg = strings.Trim(strings.TrimSuffix(t, ":"), `"'`)
				addLockHash(out, curPkg, "", "")
				continue
			}
			if curPkg != "" && strings.Contains(t, "integrity:") {
				_, rhs, _ := strings.Cut(t, "integrity:")
				hash := strings.Trim(strings.TrimSpace(strings.TrimSuffix(rhs, "}")), `"'`)
				if hash != "" {
					addLockHash(out, curPkg, hash, "")
				}
			}
		}

	case "yarn.lock":
		curPkg := ""
		for line := range strings.SplitSeq(string(src), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(t, ":") {
				curPkg = strings.Trim(strings.TrimSuffix(t, ":"), `"'`)
				addLockHash(out, curPkg, "", "")
				continue
			}
			if curPkg != "" && (strings.HasPrefix(t, "integrity ") || strings.HasPrefix(t, "integrity:") || strings.HasPrefix(t, "checksum:")) {
				fields := strings.Fields(t)
				if len(fields) >= 2 {
					hash := strings.Trim(fields[len(fields)-1], `"'`)
					addLockHash(out, curPkg, hash, "")
				}
			}
			if curPkg != "" && (strings.HasPrefix(t, "resolved ") || strings.HasPrefix(t, "resolved:")) {
				fields := strings.Fields(t)
				if len(fields) >= 2 {
					res := strings.Trim(fields[len(fields)-1], `"'`)
					addLockHash(out, curPkg, "", res)
				}
			}
		}
	}
	return out
}

func lockEntrySearchToken(key string) string {
	// Use LastIndexByte so scoped `node_modules/@scope/pkg@1.2.3` extracts `node_modules/@scope/pkg`!
	if idx := strings.LastIndexByte(key, '@'); idx > 0 {
		return key[:idx]
	}
	return key
}

func findLineContaining(text, needle string) int {
	if needle == "" {
		return 1
	}
	ln := 0
	for line := range strings.SplitSeq(text, "\n") {
		ln++
		if strings.Contains(line, needle) {
			return ln
		}
	}
	return 1
}

// CheckPhantomPackages checks ONLY newly added manifest dependencies against official package registries
// to stop AI slopsquatting (hallucinated non-existent packages -> HTTP 404).
// STRICTLY OPT-IN (only called when verify.phantom_package_check = true) and FAIL-CLOSED when offline / LOUP_OFFLINE=1!
func CheckPhantomPackages(ctx context.Context, path string, baseSrc, headSrc []byte, offline bool, client *http.Client, endpoints RegistryEndpoints) []model.Finding {
	if offline || isOfflineEnv() || len(headSrc) == 0 {
		return nil
	}
	ecosystem, addedPkgs := extractAddedManifestPackages(path, baseSrc, headSrc)
	if ecosystem == "" || len(addedPkgs) == 0 {
		return nil
	}
	endpoints = fillEndpoints(endpoints)
	if client == nil {
		client = &http.Client{Timeout: 4 * time.Second}
	}

	// Cap to 25 packages with bounded 4-worker concurrency + 8s shared deadline!
	if len(addedPkgs) > 25 {
		addedPkgs = addedPkgs[:25]
	}
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	found404 := make([]bool, len(addedPkgs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, pkg := range addedPkgs {
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			found404[idx] = probePackageNotFound(pctx, client, endpoints, ecosystem, name)
		}(i, pkg)
	}
	wg.Wait()

	var findings []model.Finding
	for i, pkg := range addedPkgs {
		if found404[i] {
			findings = append(findings, model.Finding{
				RuleID:      "PHANTOM_PACKAGE_404",
				Category:    "agent-sec",
				Severity:    model.SevBlocker,
				HardBlocker: true,
				File:        filepath.ToSlash(path),
				Line:        findLineContaining(string(headSrc), pkg),
				Message:     fmt.Sprintf("Slopsquatting risk: newly added %s package %q returned HTTP 404 from official registry", ecosystem, pkg),
				FixHint:     "Verify the exact package name exists on the official registry; remove hallucinated or typosquatted package names.",
			})
		}
	}
	return findings
}

// ProbeSinglePackage404 checks a single package name (used by `loup hook pre` on install commands when opt-in enabled).
func ProbeSinglePackage404(ctx context.Context, ecosystem, pkg string, offline bool, client *http.Client, endpoints RegistryEndpoints) bool {
	if offline || isOfflineEnv() || pkg == "" {
		return false
	}
	endpoints = fillEndpoints(endpoints)
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	return probePackageNotFound(ctx, client, endpoints, ecosystem, pkg)
}

func probePackageNotFound(ctx context.Context, client *http.Client, ep RegistryEndpoints, ecosystem, pkg string) bool {
	var targetURL string
	switch ecosystem {
	case "npm":
		if !npmPkgValidRe.MatchString(pkg) {
			return false
		}
		targetURL = strings.TrimRight(ep.NPM, "/") + "/" + url.PathEscape(pkg)
	case "pypi":
		if !pypiPkgValidRe.MatchString(pkg) {
			return false
		}
		targetURL = strings.TrimRight(ep.PyPI, "/") + "/pypi/" + url.PathEscape(pkg) + "/json"
	case "crates":
		if !cratePkgValidRe.MatchString(pkg) {
			return false
		}
		targetURL = strings.TrimRight(ep.Crates, "/") + "/api/v1/crates/" + url.PathEscape(pkg)
	case "go":
		// SECURITY P0-7: Strictly validate & escape Go module path via golang.org/x/mod/module (blocks SSRF/path traversal!).
		if err := module.CheckPath(pkg); err != nil || isGoPrivateMod(pkg) {
			return false
		}
		escaped, err := module.EscapePath(pkg)
		if err != nil {
			return false
		}
		targetURL = strings.TrimRight(ep.GoProxy, "/") + "/" + escaped + "/@v/list"
	default:
		return false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "loup-slopsquat-check/0.3")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusNotFound
}

func isGoPrivateMod(modPath string) bool {
	gp := cmp.Or(os.Getenv("GOPRIVATE"), os.Getenv("GONOPROXY"))
	if gp == "" {
		return false
	}
	for pat := range strings.SplitSeq(gp, ",") {
		pat = strings.TrimSpace(pat)
		if pat != "" && (modPath == pat || strings.HasPrefix(modPath, strings.TrimSuffix(pat, "*")+"/")) {
			return true
		}
	}
	return false
}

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
				strings.HasPrefix(lv, "git+") || strings.HasPrefix(lv, "http://") || strings.HasPrefix(lv, "https://") ||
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
	for name := range doc.Tool.Poetry.Dependencies {
		if !strings.EqualFold(name, "python") {
			out[strings.ToLower(name)] = true
		}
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
