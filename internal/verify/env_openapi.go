package verify

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

var (
	envTemplateFiles = []string{".env.example", ".env.template", ".env.sample"}
	colonParamRe     = regexp.MustCompile(`:[A-Za-z_][A-Za-z0-9_]*`)
	angleParamRe     = regexp.MustCompile(`<[^>/]+>`)
	braceParamRe     = regexp.MustCompile(`\{[^}/]+\}`)
	oasPathKeyRe     = regexp.MustCompile(`(?m)^\s*["']?(/[^"'\s:]+)["']?\s*:`)
)

// CheckEnvAndOpenAPIDrift runs strictly diff-delta contract advisories:
// 1. ENV_VAR_UNDOCUMENTED / ENV_VAR_ORPHANED_REMOVAL: activates ONLY when .env.example/.env.template/.env.sample exists!
// 2. OPENAPI_ROUTE_DRIFT: activates ONLY when an OpenAPI spec exists and a diff adds an HTTP route not in spec!
func CheckEnvAndOpenAPIDrift(ctx context.Context, repo *gitrepo.Repo, headRef string, pairs []FilePair, repoFiles []*astcore.FileFacts) []model.Finding {
	if repo == nil || len(pairs) == 0 {
		return nil
	}
	var findings []model.Finding

	// 1. Env var drift (ONLY if .env.example / .env.template / .env.sample exists!)
	envFile, envKeys := loadEnvTemplate(ctx, repo, headRef)
	if envFile != "" {
		// Overlay pairs onto repoFiles so liveEnvInRepo is always snapshot-consistent (even across moves or --ci)!
		pairMap := make(map[string]FilePair, len(pairs))
		for _, p := range pairs {
			pairMap[p.Path] = p
		}
		liveEnvInRepo := make(map[string]bool)
		seen := make(map[string]bool)
		for _, f := range repoFiles {
			if f == nil || astcore.IsTestFile(f.Path) {
				continue
			}
			seen[f.Path] = true
			src := f
			if p, changed := pairMap[f.Path]; changed {
				src = p.Head
			}
			if src != nil {
				for _, k := range src.EnvKeys {
					liveEnvInRepo[k] = true
				}
			}
		}
		for _, p := range pairs {
			if !seen[p.Path] && p.Head != nil && !astcore.IsTestFile(p.Path) {
				for _, k := range p.Head.EnvKeys {
					liveEnvInRepo[k] = true
				}
			}
		}

		for _, p := range pairs {
			if astcore.IsTestFile(p.Path) || astcore.IsTestHelperFile(p.Path) {
				continue
			}
			baseEnv := make(map[string]bool)
			if p.Base != nil {
				for _, k := range p.Base.EnvKeys {
					baseEnv[k] = true
				}
			}
			headEnv := make(map[string]bool)
			if p.Head != nil {
				for _, k := range p.Head.EnvKeys {
					headEnv[k] = true
				}
			}
			for k := range headEnv {
				if baseEnv[k] || isStandardSystemEnv(k) || envKeys[k] {
					continue
				}
				findings = append(findings, model.Finding{
					RuleID:   "ENV_VAR_UNDOCUMENTED",
					Category: "doc-integrity",
					Severity: model.SevAdvisory,
					File:     p.Path,
					Line:     1,
					Message:  fmt.Sprintf("New environment variable %q is not documented in %s", k, envFile),
					FixHint:  fmt.Sprintf("Add `%s=` to %s so local dev and CI setups stay in sync.", k, envFile),
				})
			}
			for k := range baseEnv {
				if headEnv[k] || isStandardSystemEnv(k) || !envKeys[k] || liveEnvInRepo[k] {
					continue
				}
				findings = append(findings, model.Finding{
					RuleID:   "ENV_VAR_ORPHANED_REMOVAL",
					Category: "doc-integrity",
					Severity: model.SevAdvisory,
					File:     envFile,
					Line:     1,
					Message:  fmt.Sprintf("Removed env var %q from %s is still listed in %s", k, p.Path, envFile),
					FixHint:  fmt.Sprintf("Remove obsolete %s entry from %s if no longer used.", k, envFile),
				})
			}
		}
	}

	// 2. OpenAPI diff-delta route drift (ONLY when an openapi.{yaml,yml,json} spec exists!)
	oasFile, oasRaw := loadOpenAPISpec(ctx, repo, headRef)
	if oasFile != "" && len(oasRaw) > 0 {
		oasPaths := extractOpenAPIPaths(oasRaw)
		for _, p := range pairs {
			if astcore.IsTestFile(p.Path) || astcore.IsTestHelperFile(p.Path) {
				continue
			}
			baseRoutes := make(map[string]bool)
			if p.Base != nil {
				for _, rt := range p.Base.Routes {
					baseRoutes[normalizeRoutePath(rt.Path)] = true
				}
			}
			if p.Head != nil {
				for _, rt := range p.Head.Routes {
					nr := normalizeRoutePath(rt.Path)
					if !baseRoutes[nr] && len(nr) >= 4 && !oasPaths[nr] {
						findings = append(findings, model.Finding{
							RuleID:   "OPENAPI_ROUTE_DRIFT",
							Category: "doc-integrity",
							Severity: model.SevAdvisory,
							File:     p.Path,
							Line:     max(1, rt.Line),
							Message:  fmt.Sprintf("Added route %s %s is not present in %s", rt.Method, rt.Path, oasFile),
							FixHint:  fmt.Sprintf("Update %s (for breaking schema diffs, run `loup digest --oasdiff`).", oasFile),
						})
					}
				}
			}
		}
	}

	slices.SortFunc(findings, func(a, b model.Finding) int {
		if a.File != b.File {
			return strings.Compare(a.File, b.File)
		}
		if a.RuleID != b.RuleID {
			return strings.Compare(a.RuleID, b.RuleID)
		}
		return strings.Compare(a.Message, b.Message)
	})
	return findings
}

func loadEnvTemplate(ctx context.Context, repo *gitrepo.Repo, headRef string) (string, map[string]bool) {
	for _, name := range envTemplateFiles {
		var raw []byte
		var err error
		if headRef != "" {
			raw, err = repo.ShowFile(ctx, headRef, name)
		} else {
			raw, err = repo.ReadWorkingFile(name)
		}
		if err != nil || len(raw) == 0 {
			continue
		}
		keys := make(map[string]bool)
		for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			t = strings.TrimPrefix(t, "export ")
			if k, _, ok := strings.Cut(t, "="); ok {
				k = strings.TrimSpace(k)
				if k != "" {
					keys[k] = true
				}
			}
		}
		return name, keys
	}
	return "", nil
}

func loadOpenAPISpec(ctx context.Context, repo *gitrepo.Repo, headRef string) (string, []byte) {
	candidates := []string{"openapi.yaml", "openapi.yml", "openapi.json", "api/openapi.yaml", "api/openapi.yml", "docs/openapi.yaml"}
	for _, c := range candidates {
		var raw []byte
		var err error
		if headRef != "" {
			raw, err = repo.ShowFile(ctx, headRef, c)
		} else {
			raw, err = repo.ReadWorkingFile(c)
		}
		if err == nil && len(raw) > 0 && len(raw) <= 2*1024*1024 {
			return filepath.ToSlash(c), raw
		}
	}
	return "", nil
}

func extractOpenAPIPaths(raw []byte) map[string]bool {
	out := make(map[string]bool)
	for _, m := range oasPathKeyRe.FindAllStringSubmatch(string(raw), -1) {
		if len(m) >= 2 {
			out[normalizeRoutePath(m[1])] = true
		}
	}
	return out
}

// normalizeRoutePath canonicalizes Express `:id`, Django `<int:id>`, and OpenAPI `{id}` to `{}` so
// parameterized routes match accurately across frameworks without false OPENAPI_ROUTE_DRIFT!
func normalizeRoutePath(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return "/"
	}
	p = colonParamRe.ReplaceAllString(p, "{}")
	p = angleParamRe.ReplaceAllString(p, "{}")
	p = braceParamRe.ReplaceAllString(p, "{}")
	return p
}

func isStandardSystemEnv(k string) bool {
	u := strings.ToUpper(strings.TrimSpace(k))
	for _, pref := range []string{
		"GITHUB_", "GITLAB_", "CI_", "XDG_", "KUBERNETES_", "AWS_", "GOOGLE_", "AZURE_",
		"CARGO_", "RUST_", "PYTHON", "NPM_", "NODE_", "LOUP_", "LC_", "GIT_", "OTEL_",
	} {
		if strings.HasPrefix(u, pref) {
			return true
		}
	}
	switch u {
	case "CI", "PATH", "HOME", "USER", "SHELL", "TERM", "PWD", "TMPDIR", "TEMP", "TMP",
		"PORT", "HOST", "ENV", "DEBUG", "LOG_LEVEL", "NO_COLOR", "FORCE_COLOR", "TZ", "LANG",
		"EDITOR", "VISUAL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "GH_TOKEN",
		"GOPATH", "GOROOT", "GOOS", "GOARCH", "GOPROXY", "GOFLAGS", "GOMODCACHE", "GOCACHE", "GONOSUMDB", "CGO_ENABLED":
		return true
	}
	return false
}
