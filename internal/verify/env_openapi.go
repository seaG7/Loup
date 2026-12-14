package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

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

	// Pre-list HeadRef tree once in --ci mode to avoid redundant negative `git show` subprocesses!
	var treeSet map[string]bool
	if headRef != "" {
		if treeFiles, err := repo.ListTreeFiles(ctx, headRef, ""); err == nil && len(treeFiles) > 0 {
			treeSet = make(map[string]bool, len(treeFiles))
			for _, tf := range treeFiles {
				treeSet[filepath.ToSlash(tf)] = true
			}
		}
	}

	// 1. Env var drift (monorepo-aware: discovers nearest ancestor .env.example/.env.template/.env.sample per file!)
	envCache := make(map[string]cachedEnvTemplate)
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
		envFile, envKeys := resolveNearestEnvTemplate(ctx, repo, headRef, treeSet, p.Path, envCache)
		if envFile == "" {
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

	// 2. OpenAPI diff-delta route drift (monorepo-aware: discovers nearest ancestor openapi.{yaml,yml,json} per file!)
	oasCache := make(map[string]cachedOpenAPISpec)
	for _, p := range pairs {
		if astcore.IsTestFile(p.Path) || astcore.IsTestHelperFile(p.Path) {
			continue
		}
		oasFile, oasPaths, oasMethods, oasHasRef := resolveNearestOpenAPISpec(ctx, repo, headRef, treeSet, p.Path, oasCache)
		if oasFile == "" || len(oasPaths) == 0 {
			continue
		}
		baseRoutes := make(map[string]bool)
		if p.Base != nil {
			for _, rt := range p.Base.Routes {
				nr := normalizeRoutePath(rt.Path)
				bm := strings.ToUpper(strings.TrimSpace(rt.Method))
				baseRoutes[bm+" "+nr] = true
				baseRoutes["ANY "+nr] = true
			}
		}
		if p.Head != nil {
			for _, rt := range p.Head.Routes {
				nr := normalizeRoutePath(rt.Path)
				hm := strings.ToUpper(strings.TrimSpace(rt.Method))
				if hm == "" {
					hm = "ANY"
				}
				if len(nr) < 4 {
					continue
				}
				if baseRoutes[hm+" "+nr] || (hm == "ANY" && baseRoutes["ANY "+nr]) {
					continue
				}
				// Match (METHOD, path) when method is concrete and OpenAPI path item has methods without $ref;
				// fall back to path-only when route method is ""/"ANY" or OpenAPI uses $ref!
				matched := false
				if oasPaths[nr] {
					if hm == "ANY" || oasHasRef[nr] || len(oasMethods[nr]) == 0 {
						matched = true
					} else if oasMethods[nr][hm] {
						matched = true
					}
				}
				if !matched {
					findings = append(findings, model.Finding{
						RuleID:       "OPENAPI_ROUTE_DRIFT",
						Category:     "doc-integrity",
						Severity:     model.SevAdvisory,
						AdvisoryOnly: true,
						File:         p.Path,
						Line:         max(1, rt.Line),
						Message:      fmt.Sprintf("Added route %s %s is not present in %s", hm, rt.Path, oasFile),
						FixHint:      fmt.Sprintf("Update %s (for breaking schema diffs, run `loup digest --oasdiff`).", oasFile),
					})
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

type cachedEnvTemplate struct {
	file string
	keys map[string]bool
}

type cachedOpenAPISpec struct {
	file    string
	paths   map[string]bool
	methods map[string]map[string]bool
	hasRef  map[string]bool
}

func ancestorDirs(relPath string) []string {
	dir := filepath.ToSlash(filepath.Dir(filepath.ToSlash(relPath)))
	var out []string
	for {
		if dir == "." || dir == "/" || dir == "" {
			out = append(out, "")
			return out
		}
		out = append(out, dir)
		next := filepath.ToSlash(filepath.Dir(dir))
		if next == dir {
			out = append(out, "")
			return out
		}
		dir = next
	}
}

func resolveNearestEnvTemplate(ctx context.Context, repo *gitrepo.Repo, headRef string, treeSet map[string]bool, filePath string, cache map[string]cachedEnvTemplate) (string, map[string]bool) {
	for _, dir := range ancestorDirs(filePath) {
		if c, ok := cache[dir]; ok {
			if c.file != "" {
				return c.file, c.keys
			}
			continue
		}
		f, ks := loadEnvTemplateInDir(ctx, repo, headRef, treeSet, dir)
		cache[dir] = cachedEnvTemplate{file: f, keys: ks}
		if f != "" {
			return f, ks
		}
	}
	return "", nil
}

func loadEnvTemplateInDir(ctx context.Context, repo *gitrepo.Repo, headRef string, treeSet map[string]bool, dir string) (string, map[string]bool) {
	for _, name := range envTemplateFiles {
		cand := name
		if dir != "" {
			cand = dir + "/" + name
		}
		if treeSet != nil && !treeSet[cand] {
			continue
		}
		var raw []byte
		var err error
		if headRef != "" {
			raw, err = repo.ShowFile(ctx, headRef, cand)
		} else {
			raw, err = repo.ReadWorkingFile(cand)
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
		return filepath.ToSlash(cand), keys
	}
	return "", nil
}

func resolveNearestOpenAPISpec(ctx context.Context, repo *gitrepo.Repo, headRef string, treeSet map[string]bool, filePath string, cache map[string]cachedOpenAPISpec) (string, map[string]bool, map[string]map[string]bool, map[string]bool) {
	for _, dir := range ancestorDirs(filePath) {
		if c, ok := cache[dir]; ok {
			if c.file != "" {
				return c.file, c.paths, c.methods, c.hasRef
			}
			continue
		}
		f, raw := loadOpenAPISpecInDir(ctx, repo, headRef, treeSet, dir)
		var paths map[string]bool
		var methods map[string]map[string]bool
		var hasRef map[string]bool
		if f != "" && len(raw) > 0 {
			paths, methods, hasRef = extractOpenAPIRoutes(raw)
		}
		cache[dir] = cachedOpenAPISpec{file: f, paths: paths, methods: methods, hasRef: hasRef}
		if f != "" {
			return f, paths, methods, hasRef
		}
	}
	return "", nil, nil, nil
}

func loadOpenAPISpecInDir(ctx context.Context, repo *gitrepo.Repo, headRef string, treeSet map[string]bool, dir string) (string, []byte) {
	candidates := []string{"openapi.yaml", "openapi.yml", "openapi.json", "api/openapi.yaml", "api/openapi.yml", "docs/openapi.yaml"}
	for _, c := range candidates {
		cand := c
		if dir != "" {
			cand = dir + "/" + c
		}
		if treeSet != nil && !treeSet[cand] {
			continue
		}
		var raw []byte
		var err error
		if headRef != "" {
			raw, err = repo.ShowFile(ctx, headRef, cand)
		} else {
			raw, err = repo.ReadWorkingFile(cand)
		}
		if err == nil && len(raw) > 0 && len(raw) <= 2*1024*1024 {
			return filepath.ToSlash(cand), raw
		}
	}
	return "", nil
}

func extractOpenAPIRoutes(raw []byte) (paths map[string]bool, methods map[string]map[string]bool, hasRef map[string]bool) {
	paths = make(map[string]bool)
	methods = make(map[string]map[string]bool)
	hasRef = make(map[string]bool)

	// Structured parse via encoding/json or go.yaml.in/yaml/v3 (resolving servers[].url base path prefixes!)
	var doc map[string]any
	parsedOK := false
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		parsedOK = json.Unmarshal(raw, &doc) == nil && doc != nil
	} else {
		parsedOK = yaml.Unmarshal(raw, &doc) == nil && doc != nil
	}
	if parsedOK {
		if rawPaths, ok := doc["paths"].(map[string]any); ok && len(rawPaths) > 0 {
			prefixes := extractOpenAPIServerPrefixes(doc)
			for rawP, item := range rawPaths {
				normP := normalizeRoutePath(rawP)
				variants := []string{normP}
				for _, pre := range prefixes {
					if pre != "" && !strings.HasPrefix(normP, pre) {
						variants = append(variants, normalizeRoutePath(pre+normP))
					}
				}
				for _, vp := range variants {
					paths[vp] = true
				}
				if itemMap, ok := item.(map[string]any); ok {
					if _, isRef := itemMap["$ref"]; isRef {
						for _, vp := range variants {
							hasRef[vp] = true
						}
					}
					for mk := range itemMap {
						up := strings.ToUpper(strings.TrimSpace(mk))
						switch up {
						case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
							for _, vp := range variants {
								if methods[vp] == nil {
									methods[vp] = make(map[string]bool)
								}
								methods[vp][up] = true
							}
						}
					}
				}
			}
			return paths, methods, hasRef
		}
	}

	// Fallback line scanner for partial/malformed specs
	curPath := ""
	curIndent := -1
	pathChildIndent := -1
	for line := range strings.SplitSeq(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if m := oasPathKeyRe.FindStringSubmatch(line); len(m) >= 2 {
			curPath = normalizeRoutePath(m[1])
			paths[curPath] = true
			curIndent = len(line) - len(strings.TrimLeft(line, " \t"))
			pathChildIndent = -1
			continue
		}
		if curPath == "" {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		ind := len(line) - len(strings.TrimLeft(line, " \t"))
		if ind <= curIndent && !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "}") {
			curPath = ""
			curIndent = -1
			pathChildIndent = -1
			continue
		}
		if pathChildIndent < 0 && ind > curIndent {
			pathChildIndent = ind
		}
		// Only direct path-item `$ref` and direct HTTP verb keys (NOT nested response/schema `$ref`s!).
		if ind == pathChildIndent {
			if key, _, ok := strings.Cut(trimmed, ":"); ok {
				k := strings.ToUpper(strings.Trim(strings.TrimSpace(key), `"'`))
				if k == "$REF" {
					hasRef[curPath] = true
					continue
				}
				switch k {
				case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
					if methods[curPath] == nil {
						methods[curPath] = make(map[string]bool)
					}
					methods[curPath][k] = true
				}
			}
		}
	}
	return paths, methods, hasRef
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

func extractOpenAPIServerPrefixes(doc map[string]any) []string {
	var out []string
	seen := make(map[string]bool)
	addPrefix := func(rawURL string) {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return
		}
		p := rawURL
		if strings.Contains(rawURL, "://") {
			if u, err := url.Parse(rawURL); err == nil {
				p = u.Path
			}
		}
		p = strings.TrimSuffix(strings.TrimSpace(p), "/")
		if p != "" && p != "/" && strings.HasPrefix(p, "/") && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if basePath, ok := doc["basePath"].(string); ok {
		addPrefix(basePath)
	}
	if servers, ok := doc["servers"].([]any); ok {
		for _, srv := range servers {
			if sm, ok := srv.(map[string]any); ok {
				if u, ok := sm["url"].(string); ok {
					addPrefix(u)
				}
			}
		}
	}
	return out
}

// CheckOpenAPIBreakingChanges detects breaking API contract changes when an OpenAPI YAML/JSON spec is edited:
// removed path, removed HTTP method, or newly added `required: true` parameter on an existing operation.
func CheckOpenAPIBreakingChanges(relPath string, baseSrc, headSrc []byte) []model.Finding {
	relPath = filepath.ToSlash(relPath)
	l := strings.ToLower(relPath)
	if len(baseSrc) == 0 || len(headSrc) == 0 {
		return nil
	}
	if !strings.Contains(l, "openapi") && !strings.Contains(l, "swagger") {
		return nil
	}
	if !strings.HasSuffix(l, ".yaml") && !strings.HasSuffix(l, ".yml") && !strings.HasSuffix(l, ".json") {
		return nil
	}
	if isSecretHardExcludedPath(l) || astcore.IsTestFile(l) {
		return nil
	}
	parseDoc := func(raw []byte) map[string]any {
		var d map[string]any
		if strings.HasPrefix(strings.TrimSpace(string(raw)), "{") {
			_ = json.Unmarshal(raw, &d)
		} else {
			_ = yaml.Unmarshal(raw, &d)
		}
		return d
	}
	baseDoc := parseDoc(baseSrc)
	headDoc := parseDoc(headSrc)
	if baseDoc == nil || headDoc == nil {
		return nil
	}
	basePaths, _ := baseDoc["paths"].(map[string]any)
	headPaths, _ := headDoc["paths"].(map[string]any)
	if len(basePaths) == 0 {
		return nil
	}

	headByNorm := make(map[string]map[string]any, len(headPaths))
	for hp, hv := range headPaths {
		if hm, ok := hv.(map[string]any); ok {
			headByNorm[normalizeRoutePath(hp)] = hm
		}
	}

	var findings []model.Finding
	var keys []string
	for p := range basePaths {
		keys = append(keys, p)
	}
	slices.Sort(keys)

	for _, p := range keys {
		bItem, _ := basePaths[p].(map[string]any)
		hItem, exists := headPaths[p].(map[string]any)
		if !exists {
			// Allow path-parameter renames (`/users/{id}` -> `/users/{userId}`) without false breaking change!
			hItem, exists = headByNorm[normalizeRoutePath(p)]
		}
		if !exists {
			findings = append(findings, model.Finding{
				RuleID:   "OPENAPI_BREAKING_CHANGE",
				Category: "prod-integrity",
				Severity: model.SevBlocker,
				File:     relPath,
				Line:     1,
				Message:  fmt.Sprintf("Breaking OpenAPI change: endpoint path %q removed from %s", p, relPath),
				FixHint:  "Deprecate the endpoint instead of removing it, or bump the API version.",
			})
			continue
		}
		for _, meth := range []string{"get", "post", "put", "delete", "patch", "head", "options"} {
			bOp, bOK := bItem[meth].(map[string]any)
			if !bOK {
				continue
			}
			hOp, hOK := hItem[meth].(map[string]any)
			if !hOK {
				findings = append(findings, model.Finding{
					RuleID:   "OPENAPI_BREAKING_CHANGE",
					Category: "prod-integrity",
					Severity: model.SevBlocker,
					File:     relPath,
					Line:     1,
					Message:  fmt.Sprintf("Breaking OpenAPI change: %s %s removed from %s", strings.ToUpper(meth), p, relPath),
					FixHint:  "Mark the operation deprecated instead of deleting it in-place.",
				})
				continue
			}
			// Check newly added required parameters on existing operation (deterministically sorted!)
			bReq := extractOpenAPIRequiredParams(bOp)
			hReq := extractOpenAPIRequiredParams(hOp)
			var hReqNames []string
			for paramName := range hReq {
				hReqNames = append(hReqNames, paramName)
			}
			slices.Sort(hReqNames)
			for _, paramName := range hReqNames {
				if !bReq[paramName] {
					findings = append(findings, model.Finding{
						RuleID:   "OPENAPI_BREAKING_CHANGE",
						Category: "prod-integrity",
						Severity: model.SevBlocker,
						File:     relPath,
						Line:     1,
						Message:  fmt.Sprintf("Breaking OpenAPI change: new required parameter %q added to %s %s", paramName, strings.ToUpper(meth), p),
						FixHint:  "Make the new parameter optional with a safe default value to avoid breaking existing API clients.",
					})
				}
			}
		}
	}
	return findings
}

func extractOpenAPIRequiredParams(op map[string]any) map[string]bool {
	out := make(map[string]bool)
	params, ok := op["parameters"].([]any)
	if !ok {
		return out
	}
	for _, rawP := range params {
		pm, ok := rawP.(map[string]any)
		if !ok {
			continue
		}
		req, _ := pm["required"].(bool)
		name, _ := pm["name"].(string)
		if req && name != "" {
			out[name] = true
		}
	}
	return out
}
