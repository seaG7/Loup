package verify

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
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

var (
	// Matches raw HTTP or IP-literal registry URLs in lockfiles (supply-chain hijack / MITM signal).
	insecureLockURLRe = model.NewLazyRegexp(`(?i)(http://[^\s"'<>]+|https?://\d{1,3}(?:\.\d{1,3}){3}[:/][^\s"'<>]*)`)
	reqPkgRe          = model.NewLazyRegexp(`^([A-Za-z0-9][A-Za-z0-9._-]{0,127})`)
	npmPkgValidRe     = model.NewLazyRegexp(`^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$`)
	pypiPkgValidRe    = model.NewLazyRegexp(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	cratePkgValidRe   = model.NewLazyRegexp(`^[A-Za-z][A-Za-z0-9_-]*$`)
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
	hashes        map[string]bool
	resolved      string
	resolvedHosts map[string]bool // all registry hostnames seen for this package (used on aggregateOnly entries too!)
	present       bool
	aggregateOnly bool // true for package-level rollups (poetry.lock / uv.lock / pdm.lock): checks total hash stripping (1a) & new registry host swap, never cross-wheel hash diffs!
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
			if be.aggregateOnly || he.aggregateOnly {
				// Even on aggregate entries (uv.lock / poetry.lock / pdm.lock), catch simultaneous wheel-filename + registry-host swap!
				if len(be.resolvedHosts) > 0 && len(he.resolvedHosts) > 0 {
					var headHosts []string
					for hh := range he.resolvedHosts {
						headHosts = append(headHosts, hh)
					}
					slices.Sort(headHosts)
					for _, hh := range headHosts {
						if !be.resolvedHosts[hh] {
							var baseHosts []string
							for bh := range be.resolvedHosts {
								baseHosts = append(baseHosts, bh)
							}
							slices.Sort(baseHosts)
							findings = append(findings, model.Finding{
								RuleID:      "LOCKFILE_HASH_TAMPERING",
								Category:    "agent-sec",
								Severity:    model.SevBlocker,
								HardBlocker: true,
								File:        path,
								Line:        line,
								Message:     fmt.Sprintf("Lockfile resolved host changed for %q (%s -> %s) without version bump", k, strings.Join(baseHosts, ","), hh),
								FixHint:     "Keep resolved package URLs pointing to the official package registry.",
							})
							break
						}
					}
				}
				continue // Per-artifact keys (`pkg@ver#wheel.whl`) handle exact hash tampering without cross-platform wheel FPs!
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
	isReqTxt := strings.HasPrefix(baseName, "requirements") && strings.HasSuffix(baseName, ".txt")
	for lineNum, line := range diffAddedLines(string(baseSrc), string(headSrc)) {
		scanLine := line
		if isReqTxt {
			if idx := strings.IndexByte(scanLine, '#'); idx >= 0 && (idx == 0 || scanLine[idx-1] == ' ' || scanLine[idx-1] == '\t') {
				scanLine = scanLine[:idx]
			}
		}
		for _, m := range insecureLockURLRe.FindAllString(scanLine, -1) {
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
	case "package-lock.json", "npm-shrinkwrap.json", "go.sum", "cargo.lock", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "bun.lock", "pdm.lock":
		return true
	}
	return strings.HasPrefix(lowerBase, "requirements") && strings.HasSuffix(lowerBase, ".txt")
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
	if resolved != "" {
		if e.resolved == "" {
			e.resolved = resolved
		}
		if h := urlHost(resolved); h != "" {
			if e.resolvedHosts == nil {
				e.resolvedHosts = make(map[string]bool)
			}
			e.resolvedHosts[h] = true
		}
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
					addLockHash(out, p.Name+"@"+p.Version, p.Checksum, p.Source)
				}
			}
		}

	case "poetry.lock":
		var lock struct {
			Packages []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
				Files   []struct {
					File string `toml:"file"`
					Hash string `toml:"hash"`
				} `toml:"files"`
			} `toml:"package"`
		}
		if toml.Unmarshal(src, &lock) == nil {
			for _, p := range lock.Packages {
				if p.Name == "" || p.Version == "" {
					continue
				}
				baseKey := strings.ToLower(p.Name) + "@" + p.Version
				addLockHash(out, baseKey, "", "")
				out[baseKey].aggregateOnly = true
				for _, f := range p.Files {
					key := baseKey
					if f.File != "" {
						key = baseKey + "#" + f.File
					} else {
						out[baseKey].aggregateOnly = false
					}
					addLockHash(out, key, f.Hash, "")
					if f.Hash != "" {
						addLockHash(out, baseKey, f.Hash, "")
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
					URL  string `toml:"url"`
					Hash string `toml:"hash"`
				} `toml:"sdist"`
				Wheels []struct {
					URL  string `toml:"url"`
					Hash string `toml:"hash"`
				} `toml:"wheels"`
			} `toml:"package"`
		}
		if toml.Unmarshal(src, &lock) == nil {
			for _, p := range lock.Packages {
				if p.Name == "" || p.Version == "" {
					continue
				}
				baseKey := strings.ToLower(p.Name) + "@" + p.Version
				addLockHash(out, baseKey, "", "")
				out[baseKey].aggregateOnly = true
				if p.SDist.URL != "" || p.SDist.Hash != "" {
					sKey := baseKey + "#sdist"
					if p.SDist.URL != "" {
						sKey = baseKey + "#" + path.Base(p.SDist.URL)
					}
					addLockHash(out, sKey, p.SDist.Hash, p.SDist.URL)
					addLockHash(out, baseKey, p.SDist.Hash, p.SDist.URL)
				}
				for _, w := range p.Wheels {
					if w.URL == "" && w.Hash == "" {
						continue
					}
					wKey := baseKey + "#wheel"
					if w.URL != "" {
						wKey = baseKey + "#" + path.Base(w.URL)
					}
					addLockHash(out, wKey, w.Hash, w.URL)
					addLockHash(out, baseKey, w.Hash, w.URL)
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
				if hash := trimPNPMFieldVal(rhs); hash != "" {
					addLockHash(out, curPkg, hash, "")
				}
			}
			if curPkg != "" && strings.Contains(t, "tarball:") {
				_, rhs, _ := strings.Cut(t, "tarball:")
				if tarball := trimPNPMFieldVal(rhs); tarball != "" {
					addLockHash(out, curPkg, "", tarball)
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
			if curPkg != "" && strings.HasPrefix(t, "resolution:") {
				_, rhs, _ := strings.Cut(t, "resolution:")
				res := strings.Trim(strings.TrimSpace(rhs), `"'`)
				if idx := strings.Index(res, "https://"); idx >= 0 {
					addLockHash(out, curPkg, "", res[idx:])
				} else if idx := strings.Index(res, "http://"); idx >= 0 {
					addLockHash(out, curPkg, "", res[idx:])
				} else if strings.Contains(res, "@npm:") {
					// Canonical default registry host so swapping `@npm:` -> `@https://evil.example/...` triggers host-swap!
					addLockHash(out, curPkg, "", "https://registry.yarnpkg.com")
				}
			}
		}

	case "bun.lock":
		var lock struct {
			Packages map[string][]json.RawMessage `json:"packages"`
		}
		if json.Unmarshal(stripJSONCForLock(src), &lock) == nil {
			for pkgKey, tuple := range lock.Packages {
				if len(tuple) == 0 {
					continue
				}
				var nameVer string
				_ = json.Unmarshal(tuple[0], &nameVer)
				if nameVer == "" {
					nameVer = pkgKey
				}
				var resolved, hash string
				if len(tuple) >= 2 {
					_ = json.Unmarshal(tuple[1], &resolved)
				}
				for i := len(tuple) - 1; i >= 1; i-- {
					var s string
					if json.Unmarshal(tuple[i], &s) == nil {
						ls := strings.ToLower(s)
						if strings.HasPrefix(ls, "sha512-") || strings.HasPrefix(ls, "sha256-") || strings.HasPrefix(ls, "sha1-") || strings.HasPrefix(ls, "sha384-") {
							hash = s
							break
						}
					}
				}
				// In Bun v1.2+ 4-tuple npm entries, empty tuple[1] means default registry.npmjs.org!
				if resolved == "" && len(tuple) >= 4 && hash != "" {
					resolved = "https://registry.npmjs.org"
				}
				addLockHash(out, nameVer, hash, resolved)
			}
		}

	case "pdm.lock":
		var lock struct {
			Packages []struct {
				Name    string `toml:"name"`
				Version string `toml:"version"`
				Files   []struct {
					File string `toml:"file"`
					URL  string `toml:"url"`
					Hash string `toml:"hash"`
				} `toml:"files"`
			} `toml:"package"`
			Metadata struct {
				Files map[string][]struct {
					File string `toml:"file"`
					URL  string `toml:"url"`
					Hash string `toml:"hash"`
				} `toml:"files"`
			} `toml:"metadata"`
		}
		if toml.Unmarshal(src, &lock) == nil {
			for _, p := range lock.Packages {
				if p.Name == "" || p.Version == "" {
					continue
				}
				baseKey := strings.ToLower(p.Name) + "@" + p.Version
				addLockHash(out, baseKey, "", "")
				out[baseKey].aggregateOnly = true
				for _, f := range p.Files {
					key := baseKey
					if f.File != "" {
						key = baseKey + "#" + f.File
					} else if f.URL != "" {
						key = baseKey + "#" + path.Base(f.URL)
					} else {
						out[baseKey].aggregateOnly = false
					}
					addLockHash(out, key, f.Hash, f.URL)
					addLockHash(out, baseKey, f.Hash, f.URL)
				}
			}
			for pkgVer, files := range lock.Metadata.Files {
				parts := strings.Fields(pkgVer)
				if len(parts) < 2 {
					continue
				}
				baseKey := strings.ToLower(parts[0]) + "@" + parts[1]
				addLockHash(out, baseKey, "", "")
				out[baseKey].aggregateOnly = true
				for _, f := range files {
					key := baseKey
					if f.File != "" {
						key = baseKey + "#" + f.File
					} else {
						out[baseKey].aggregateOnly = false
					}
					addLockHash(out, key, f.Hash, f.URL)
					addLockHash(out, baseKey, f.Hash, f.URL)
				}
			}
		}

	default:
		if strings.HasPrefix(lowerBase, "requirements") && strings.HasSuffix(lowerBase, ".txt") {
			parseRequirementsLockEntries(out, src)
		}
	}
	return out
}

// stripJSONCForLock removes // and /* */ comments and trailing commas before ] or } so bun.lock parses via encoding/json.
func stripJSONCForLock(src []byte) []byte {
	var b strings.Builder
	b.Grow(len(src))
	inStr := false
	esc := false
	n := len(src)
	for i := 0; i < n; i++ {
		c := src[i]
		if inStr {
			b.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i++
			continue
		}
		b.WriteByte(c)
	}
	cleaned := b.String()
	// Strip trailing commas before ] or } outside strings.
	var out strings.Builder
	out.Grow(len(cleaned))
	inStr = false
	esc = false
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		if inStr {
			out.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(cleaned) && (cleaned[j] == ' ' || cleaned[j] == '\t' || cleaned[j] == '\r' || cleaned[j] == '\n') {
				j++
			}
			if j < len(cleaned) && (cleaned[j] == ']' || cleaned[j] == '}') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return []byte(out.String())
}

func parseRequirementsLockEntries(out map[string]*lockEntry, src []byte) {
	// Join backslash-continued lines typical of pip-compile / hash-pinned requirements.txt.
	norm := strings.ReplaceAll(string(src), "\r\n", "\n")
	rawLines := strings.Split(norm, "\n")
	var logical []string
	var cur strings.Builder
	for _, ln := range rawLines {
		if idx := strings.IndexByte(ln, '#'); idx >= 0 {
			// Preserve URL fragments while stripping `# comments` preceded by whitespace or at col 0.
			if idx == 0 || ln[idx-1] == ' ' || ln[idx-1] == '\t' {
				ln = ln[:idx]
			}
		}
		t := strings.TrimSpace(ln)
		if t == "" {
			if cur.Len() > 0 {
				logical = append(logical, cur.String())
				cur.Reset()
			}
			continue
		}
		if strings.HasSuffix(t, `\`) {
			cur.WriteString(strings.TrimSpace(strings.TrimSuffix(t, `\`)))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(t)
		logical = append(logical, cur.String())
		cur.Reset()
	}
	if cur.Len() > 0 {
		logical = append(logical, cur.String())
	}

	indexURL := ""
	for _, line := range logical {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "--index-url" || fields[0] == "-i" {
			if len(fields) >= 2 {
				indexURL = fields[1]
			}
			continue
		}
		if after, ok := strings.CutPrefix(fields[0], "--index-url="); ok {
			indexURL = after
			continue
		}
		if strings.HasPrefix(fields[0], "-") {
			continue
		}
		spec := fields[0]
		var pkgKey, resolved string
		startIdx := 1
		if name, ver, ok := strings.Cut(spec, "=="); ok {
			// Strip extras like `pkg[extra]` and env markers `; python_version...`
			if b := strings.IndexByte(name, '['); b >= 0 {
				name = name[:b]
			}
			if semi := strings.IndexByte(ver, ';'); semi >= 0 {
				ver = ver[:semi]
			}
			name = strings.ToLower(strings.TrimSpace(name))
			ver = strings.TrimSpace(ver)
			if name != "" && ver != "" {
				pkgKey = name + "@" + ver
			}
		} else if len(fields) >= 3 && fields[1] == "==" {
			// Spaced pin: `requests == 2.31.0 --hash=sha256:...`
			name := spec
			if b := strings.IndexByte(name, '['); b >= 0 {
				name = name[:b]
			}
			ver := fields[2]
			if semi := strings.IndexByte(ver, ';'); semi >= 0 {
				ver = ver[:semi]
			}
			name = strings.ToLower(strings.TrimSpace(name))
			ver = strings.TrimSpace(ver)
			if name != "" && ver != "" {
				pkgKey = name + "@" + ver
			}
			startIdx = 3
		} else if len(fields) >= 3 && fields[1] == "@" {
			// PEP 508 direct URL: `requests @ https://... --hash=sha256:...`
			name := spec
			if b := strings.IndexByte(name, '['); b >= 0 {
				name = name[:b]
			}
			name = strings.ToLower(strings.TrimSpace(name))
			if name != "" {
				pkgKey = name + "@direct"
				resolved = fields[2]
			}
			startIdx = 3
		}
		var hashes []string
		for i := startIdx; i < len(fields); i++ {
			f := fields[i]
			if f == "@" && i+1 < len(fields) {
				resolved = fields[i+1]
				i++
				continue
			}
			if after, ok := strings.CutPrefix(f, "--hash="); ok && after != "" {
				hashes = append(hashes, after)
			} else if f == "--hash" && i+1 < len(fields) {
				hashes = append(hashes, fields[i+1])
				i++
			}
		}
		if resolved == "" {
			resolved = indexURL
		}
		if pkgKey != "" && (len(hashes) > 0 || resolved != "") {
			addLockHash(out, pkgKey, "", resolved)
			for _, h := range hashes {
				addLockHash(out, pkgKey, h, resolved)
			}
		}
	}
}

func trimPNPMFieldVal(rhs string) string {
	s := strings.TrimSpace(rhs)
	cut := len(s)
	for _, sep := range []string{",", "}", " #"} {
		if idx := strings.Index(s, sep); idx >= 0 && idx < cut {
			cut = idx
		}
	}
	return strings.Trim(strings.TrimSpace(s[:cut]), `"'`)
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
