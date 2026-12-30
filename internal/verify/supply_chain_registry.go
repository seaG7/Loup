package verify

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/module"

	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

// PrivateRegistryConfig stores trusted BaseRef/HEAD private registry overrides so
// PHANTOM_PACKAGE_404 never false-positives on private npm scopes, PyPI indexes, or Cargo mirrors.
type PrivateRegistryConfig struct {
	NPMGlobalCustom      bool
	NPMCustomScopes      map[string]bool // lower-case "@scope" -> true
	CargoReplaceCratesIO bool
	PyPICustom           bool
}

// LoadTrustedPrivateRegistries reads `.npmrc`, `pip.conf`, `uv.toml`, `pyproject.toml`, and `.cargo/config.toml`
// STRICTLY from baseRef (never working tree or HeadRef!) to prevent same-PR bypasses!
func LoadTrustedPrivateRegistries(ctx context.Context, repo *gitrepo.Repo, baseRef, manifestPath string) PrivateRegistryConfig {
	var cfg PrivateRegistryConfig
	for _, envKey := range []string{"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" && !isDefaultPyPIRegistry(v) {
			cfg.PyPICustom = true
		}
	}
	if repo == nil || baseRef == "" {
		return cfg
	}
	// Check nearest ancestor `.npmrc`, `uv.toml`, and `pyproject.toml` from manifestPath up to repo root.
	dir := path.Dir(filepath.ToSlash(manifestPath))
	for {
		joinRel := func(name string) string {
			if dir == "" || dir == "." {
				return name
			}
			return dir + "/" + name
		}
		if raw, err := repo.ShowFile(ctx, baseRef, joinRel(".npmrc")); err == nil && len(raw) > 0 {
			mergeNPMRC(&cfg, raw)
		}
		if !cfg.PyPICustom {
			if raw, err := repo.ShowFile(ctx, baseRef, joinRel("uv.toml")); err == nil && len(raw) > 0 {
				mergeUVConfig(&cfg, raw)
			}
		}
		if !cfg.PyPICustom {
			if raw, err := repo.ShowFile(ctx, baseRef, joinRel("pyproject.toml")); err == nil && len(raw) > 0 {
				mergePyProjectRegistries(&cfg, raw)
			}
		}
		if dir == "" || dir == "." {
			break
		}
		next := path.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}

	if !cfg.PyPICustom {
		for _, pipCfg := range []string{"pip.conf", ".pip/pip.conf", ".uv.toml"} {
			if raw, err := repo.ShowFile(ctx, baseRef, pipCfg); err == nil && len(raw) > 0 {
				if strings.HasSuffix(pipCfg, ".toml") {
					mergeUVConfig(&cfg, raw)
				} else {
					mergePipConf(&cfg, raw)
				}
				if cfg.PyPICustom {
					break
				}
			}
		}
	}

	for _, cargoCfg := range []string{".cargo/config.toml", ".cargo/config"} {
		if raw, err := repo.ShowFile(ctx, baseRef, cargoCfg); err == nil && len(raw) > 0 {
			mergeCargoConfig(&cfg, raw)
			break
		}
	}
	return cfg
}

func mergeNPMRC(cfg *PrivateRegistryConfig, raw []byte) {
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		// Strip inline `#` / `;` comments outside URLs if preceded by whitespace
		if idx := strings.Index(t, " #"); idx > 0 {
			t = strings.TrimSpace(t[:idx])
		}
		if idx := strings.Index(t, " ;"); idx > 0 {
			t = strings.TrimSpace(t[:idx])
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimRight(strings.Trim(strings.TrimSpace(v), `"'`), "/")
		if v == "" || isDefaultNPMRegistry(v) {
			continue
		}
		if k == "registry" {
			cfg.NPMGlobalCustom = true
		} else if strings.HasPrefix(k, "@") && strings.HasSuffix(k, ":registry") {
			scope := strings.TrimSuffix(k, ":registry")
			if cfg.NPMCustomScopes == nil {
				cfg.NPMCustomScopes = make(map[string]bool)
			}
			cfg.NPMCustomScopes[scope] = true
		}
	}
}

func isDefaultNPMRegistry(u string) bool {
	lu := strings.TrimRight(strings.ToLower(strings.TrimSpace(u)), "/")
	return lu == "https://registry.npmjs.org" || lu == "http://registry.npmjs.org" || lu == "https://registry.yarnpkg.com"
}

func mergeCargoConfig(cfg *PrivateRegistryConfig, raw []byte) {
	var parsed struct {
		Source map[string]struct {
			ReplaceWith string `toml:"replace-with"`
		} `toml:"source"`
	}
	if toml.Unmarshal(raw, &parsed) == nil {
		if cratesIO, ok := parsed.Source["crates-io"]; ok && strings.TrimSpace(cratesIO.ReplaceWith) != "" {
			cfg.CargoReplaceCratesIO = true
		}
	}
}

func (c PrivateRegistryConfig) skipsPackage(ecosystem, pkg string) bool {
	switch ecosystem {
	case "npm":
		if c.NPMGlobalCustom {
			return true
		}
		if strings.HasPrefix(pkg, "@") {
			if scope, _, ok := strings.Cut(strings.ToLower(pkg), "/"); ok && c.NPMCustomScopes[scope] {
				return true
			}
		}
	case "crates":
		return c.CargoReplaceCratesIO
	case "pypi":
		return c.PyPICustom
	}
	return false
}

func isDefaultPyPIRegistry(u string) bool {
	lu := strings.TrimRight(strings.ToLower(strings.TrimSpace(u)), "/")
	return lu == "" || lu == "https://pypi.org/simple" || lu == "https://pypi.org" || lu == "https://pypi.python.org/simple"
}

func mergePipConf(cfg *PrivateRegistryConfig, raw []byte) {
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") || strings.HasPrefix(t, "[") {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if (k == "index-url" || k == "extra-index-url") && v != "" && !isDefaultPyPIRegistry(v) {
			cfg.PyPICustom = true
			return
		}
	}
}

func mergeUVConfig(cfg *PrivateRegistryConfig, raw []byte) {
	var parsed struct {
		IndexURL      string   `toml:"index-url"`
		ExtraIndexURL []string `toml:"extra-index-url"`
		Index         []struct {
			URL string `toml:"url"`
		} `toml:"index"`
	}
	if toml.Unmarshal(raw, &parsed) != nil {
		return
	}
	if parsed.IndexURL != "" && !isDefaultPyPIRegistry(parsed.IndexURL) {
		cfg.PyPICustom = true
		return
	}
	for _, u := range parsed.ExtraIndexURL {
		if u != "" && !isDefaultPyPIRegistry(u) {
			cfg.PyPICustom = true
			return
		}
	}
	for _, idx := range parsed.Index {
		if idx.URL != "" && !isDefaultPyPIRegistry(idx.URL) {
			cfg.PyPICustom = true
			return
		}
	}
}

func mergePyProjectRegistries(cfg *PrivateRegistryConfig, raw []byte) {
	var parsed struct {
		Tool struct {
			UV struct {
				IndexURL      string   `toml:"index-url"`
				ExtraIndexURL []string `toml:"extra-index-url"`
				Index         []struct {
					URL string `toml:"url"`
				} `toml:"index"`
			} `toml:"uv"`
			Poetry struct {
				Source []struct {
					URL string `toml:"url"`
				} `toml:"source"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if toml.Unmarshal(raw, &parsed) != nil {
		return
	}
	if parsed.Tool.UV.IndexURL != "" && !isDefaultPyPIRegistry(parsed.Tool.UV.IndexURL) {
		cfg.PyPICustom = true
		return
	}
	for _, u := range parsed.Tool.UV.ExtraIndexURL {
		if u != "" && !isDefaultPyPIRegistry(u) {
			cfg.PyPICustom = true
			return
		}
	}
	for _, idx := range parsed.Tool.UV.Index {
		if idx.URL != "" && !isDefaultPyPIRegistry(idx.URL) {
			cfg.PyPICustom = true
			return
		}
	}
	for _, src := range parsed.Tool.Poetry.Source {
		if src.URL != "" && !isDefaultPyPIRegistry(src.URL) {
			cfg.PyPICustom = true
			return
		}
	}
}

// RegistryProber performs a read-only public registry status probe returning the HTTP status code.
// Production uses zero-net/http `curl`; unit tests inject an `httptest`-backed prober.
type RegistryProber func(ctx context.Context, targetURL string) (statusCode int, err error)

// CheckPhantomPackages checks ONLY newly added manifest dependencies against official package registries
// to stop AI slopsquatting (hallucinated non-existent packages -> HTTP 404).
// STRICTLY OPT-IN (only called when verify.phantom_package_check = true) and FAIL-CLOSED when offline / LOUP_OFFLINE=1!
func CheckPhantomPackages(ctx context.Context, path string, baseSrc, headSrc []byte, offline bool, prober RegistryProber, endpoints RegistryEndpoints) []model.Finding {
	return CheckPhantomPackagesWithPrivate(ctx, path, baseSrc, headSrc, offline, prober, endpoints, PrivateRegistryConfig{})
}

// CheckPhantomPackagesWithPrivate honors trusted BaseRef `.npmrc` and `.cargo/config.toml` private registry overrides.
func CheckPhantomPackagesWithPrivate(ctx context.Context, path string, baseSrc, headSrc []byte, offline bool, prober RegistryProber, endpoints RegistryEndpoints, priv PrivateRegistryConfig) []model.Finding {
	if offline || isOfflineEnv() || len(headSrc) == 0 {
		return nil
	}
	ecosystem, addedPkgs := extractAddedManifestPackages(path, baseSrc, headSrc)
	if ecosystem == "" || len(addedPkgs) == 0 {
		return nil
	}
	endpoints = fillEndpoints(endpoints)
	if prober == nil {
		prober = defaultCurlRegistryProber
	}

	if len(addedPkgs) > 25 {
		addedPkgs = addedPkgs[:25]
	}
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	found404 := make([]bool, len(addedPkgs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, pkg := range addedPkgs {
		if priv.skipsPackage(ecosystem, pkg) {
			continue
		}
		wg.Add(1)
		go func(idx int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			found404[idx] = probePackageNotFound(pctx, prober, endpoints, ecosystem, name)
		}(i, pkg)
	}
	wg.Wait()

	var findings []model.Finding
	for i, pkg := range addedPkgs {
		if found404[i] {
			findings = append(findings, model.Finding{
				RuleID:   "PHANTOM_PACKAGE_404",
				Category: "agent-sec",
				Severity: model.SevBlocker,
				File:     filepath.ToSlash(path),
				Line:     findLineContaining(string(headSrc), pkg),
				Message:  fmt.Sprintf("Slopsquatting risk: newly added %s package %q returned HTTP 404 from official registry", ecosystem, pkg),
				FixHint:  "Verify the exact package name exists on the official registry; remove hallucinated or typosquatted package names.",
			})
		}
	}
	return findings
}

// ProbeSinglePackage404 checks a single package name against official registries when opt-in enabled.
func ProbeSinglePackage404(ctx context.Context, ecosystem, pkg string, offline bool, prober RegistryProber, endpoints RegistryEndpoints) bool {
	return ProbeSinglePackage404WithPrivate(ctx, ecosystem, pkg, offline, prober, endpoints, PrivateRegistryConfig{})
}

// ProbeSinglePackage404WithPrivate checks a single package while honoring HEAD-trusted private registry configs.
func ProbeSinglePackage404WithPrivate(ctx context.Context, ecosystem, pkg string, offline bool, prober RegistryProber, endpoints RegistryEndpoints, priv PrivateRegistryConfig) bool {
	if offline || isOfflineEnv() || pkg == "" || priv.skipsPackage(ecosystem, pkg) {
		return false
	}
	endpoints = fillEndpoints(endpoints)
	if prober == nil {
		prober = defaultCurlRegistryProber
	}
	return probePackageNotFound(ctx, prober, endpoints, ecosystem, pkg)
}

func defaultCurlRegistryProber(ctx context.Context, targetURL string) (int, error) {
	if (!strings.HasPrefix(targetURL, "https://") && !strings.HasPrefix(targetURL, "http://")) ||
		strings.ContainsAny(targetURL, "\r\n\x00 \t") {
		return 0, fmt.Errorf("invalid registry probe URL %q", targetURL)
	}
	curlPath, err := exec.LookPath("curl")
	if err != nil {
		return 0, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	args := []string{
		"-sS", "-g", "-L", "--max-redirs", "5",
		"--proto", "=http,https", "--proto-redir", "=http,https",
		"-o", os.DevNull, "-w", "%{http_code}", "--max-time", "4",
		"-A", "loup-slopsquat-check/1",
	}
	if strings.Contains(targetURL, "registry.npmjs.org/") {
		args = append(args, "-H", "Accept: application/vnd.npm.install-v1+json")
	}
	args = append(args, "--", targetURL)
	cmd := exec.CommandContext(reqCtx, curlPath, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return 0, err
	}
	code, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil {
		return 0, err
	}
	return code, nil
}

func probePackageNotFound(ctx context.Context, prober RegistryProber, ep RegistryEndpoints, ecosystem, pkg string) bool {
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

	code, err := prober(ctx, targetURL)
	if err != nil {
		return false
	}
	return code == 404
}

func isGoPrivateMod(modPath string) bool {
	gp := cmp.Or(os.Getenv("GOPRIVATE"), os.Getenv("GONOPROXY"))
	if gp == "" {
		return false
	}
	for pat := range strings.SplitSeq(gp, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		prefix := strings.TrimSuffix(strings.TrimSuffix(pat, "*"), "/")
		if modPath == pat || (prefix != "" && (modPath == prefix || strings.HasPrefix(modPath, prefix+"/"))) {
			return true
		}
	}
	return false
}
