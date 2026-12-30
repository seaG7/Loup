package verify

import (
	"encoding/base64"
	"fmt"
	"github.com/seaG7/Loup/internal/model"
	"hash/crc32"
	"strings"
	"sync"
)

// acNode is a compact pure-Go Aho-Corasick automaton node for O(N) multi-pattern literal prefiltering
// over 60+ Gitleaks-grade vendor secret prefixes before ANY regex runs!
type acNode struct {
	next map[byte]int
	fail int
	out  []int // indices into secretRuleTable
}

type ahoCorasick struct {
	nodes []acNode
}

func buildAhoCorasick(keywords []acKeyword) *ahoCorasick {
	ac := &ahoCorasick{nodes: []acNode{{next: make(map[byte]int)}}}
	for _, kw := range keywords {
		cur := 0
		low := strings.ToLower(kw.lit)
		for i := 0; i < len(low); i++ {
			ch := low[i]
			nxt, ok := ac.nodes[cur].next[ch]
			if !ok {
				nxt = len(ac.nodes)
				ac.nodes = append(ac.nodes, acNode{next: make(map[byte]int)})
				ac.nodes[cur].next[ch] = nxt
			}
			cur = nxt
		}
		ac.nodes[cur].out = append(ac.nodes[cur].out, kw.ruleIdx)
	}
	// BFS failure links
	var q []int
	for _, nxt := range ac.nodes[0].next {
		q = append(q, nxt)
	}
	for len(q) > 0 {
		u := q[0]
		q = q[1:]
		for ch, v := range ac.nodes[u].next {
			q = append(q, v)
			f := ac.nodes[u].fail
			for f != 0 {
				if _, ok := ac.nodes[f].next[ch]; ok {
					break
				}
				f = ac.nodes[f].fail
			}
			if nf, ok := ac.nodes[f].next[ch]; ok && nf != v {
				ac.nodes[v].fail = nf
			}
			if len(ac.nodes[ac.nodes[v].fail].out) > 0 {
				ac.nodes[v].out = append(ac.nodes[v].out, ac.nodes[ac.nodes[v].fail].out...)
			}
		}
	}
	return ac
}

// matchRuleIndices scans `text` case-insensitively in O(len(text)) and returns the deduplicated set of triggered rule indices.
func (ac *ahoCorasick) matchRuleIndices(text string, numRules int) []int {
	cur := 0
	var hits []int
	seen := make([]bool, numRules)
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		for cur != 0 {
			if _, ok := ac.nodes[cur].next[ch]; ok {
				break
			}
			cur = ac.nodes[cur].fail
		}
		if nxt, ok := ac.nodes[cur].next[ch]; ok {
			cur = nxt
		}
		for _, rid := range ac.nodes[cur].out {
			if rid < len(seen) && !seen[rid] {
				seen[rid] = true
				hits = append(hits, rid)
			}
		}
	}
	return hits
}

type acKeyword struct {
	lit     string
	ruleIdx int
}

type vendorSecretRule struct {
	name        string
	keywords    []string
	re          *model.LazyRegexp
	secretGroup int     // capture group index containing the secret material ONLY (0 = full match)
	minEntropy  float64 // 0 -> default 3.5
}

var (
	secretACOnce      sync.Once
	secretACAutomaton *ahoCorasick
	vendorSecretRules []vendorSecretRule

	// Generic hardcoded secret assignment -> STRICTLY AdvisoryOnly: true (len >= 20, entropy >= 4.3, mixed classes, non-UUID/path)
	genericSecretAssignRe    = model.NewLazyRegexp(`(?i)\b[a-z0-9_]*(?:api_?key|secret_?key|auth_?token|access_?token|private_?key|client_?secret|signing_?key|webhook_?secret|db_?password)[a-z0-9_]*\s*(?::=|=|:)\s*["']([A-Za-z0-9_+=/.-]{20,})["']`)
	genericSecretEnvUnquotRe = model.NewLazyRegexp(`(?i)^\s*(?:export\s+)?[A-Z0-9_]*(?:API_?KEY|SECRET_?KEY|AUTH_?TOKEN|ACCESS_?TOKEN|PRIVATE_?KEY|CLIENT_?SECRET|SIGNING_?KEY|WEBHOOK_?SECRET|DB_?PASSWORD)[A-Z0-9_]*\s*=\s*([A-Za-z0-9_+=/.-]{20,})\s*(?:#.*)?$`)
	genericSecretYAMLKVRe    = model.NewLazyRegexp(`^\s*[A-Za-z0-9_.-]+\s*:\s*["']?([A-Za-z0-9_+=/.-]{16,})["']?\s*(?:#.*)?$`)
	genericSecretTFDefaultRe = model.NewLazyRegexp(`(?i)^\s*default\s*=\s*"([A-Za-z0-9_+=/.-]{16,})"`)
	jwtTokenRe               = model.NewLazyRegexp(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,})\b`)
	uuidLiteralRe            = model.NewLazyRegexp(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	b64PEMProbeRe            = model.NewLazyRegexp(`\bLS0tLS1CRUdJTi[A-Za-z0-9+/=]{24,}`)
)

func initSecretRulesAC() {
	secretACOnce.Do(func() {
		vendorSecretRules = []vendorSecretRule{
			// AI & LLM Providers
			{"OpenAI API key", []string{"sk-proj-", "sk-svcacct-", "sk-admin-"}, model.NewLazyRegexp(`\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}[A-Za-z0-9])\b`), 1, 3.6},
			{"OpenRouter API key", []string{"sk-or-v1-"}, model.NewLazyRegexp(`\b(sk-or-v1-[A-Za-z0-9_-]{20,})\b`), 1, 3.6},
			{"Anthropic API key", []string{"sk-ant-"}, model.NewLazyRegexp(`\b(sk-ant-[A-Za-z0-9_-]{20,}[A-Za-z0-9])\b`), 1, 3.6},
			{"Legacy sk-* API key", []string{"sk-"}, model.NewLazyRegexp(`\b(sk-[A-Za-z0-9]{32,})\b`), 1, 3.8},
			{"HuggingFace token", []string{"hf_"}, model.NewLazyRegexp(`\b(hf_[A-Za-z0-9]{30,})\b`), 1, 3.6},
			{"Replicate API token", []string{"r8_"}, model.NewLazyRegexp(`\b(r8_[A-Za-z0-9]{36,})\b`), 1, 3.6},
			{"Groq API key", []string{"gsk_"}, model.NewLazyRegexp(`\b(gsk_[A-Za-z0-9]{40,})\b`), 1, 3.6},
			{"Perplexity API key", []string{"pplx-"}, model.NewLazyRegexp(`\b(pplx-[A-Za-z0-9]{40,})\b`), 1, 3.6},
			{"xAI API key", []string{"xai-"}, model.NewLazyRegexp(`\b(xai-[A-Za-z0-9]{40,})\b`), 1, 3.6},
			{"Cohere / Fireworks key", []string{"fw_"}, model.NewLazyRegexp(`\b(fw_[A-Za-z0-9]{24,})\b`), 1, 3.6},
			// Cloud Providers (AWS, GCP, Azure, DigitalOcean, Cloudflare, Fly, Vercel, Render, Supabase)
			{"AWS Access Key ID", []string{"akia", "asia"}, model.NewLazyRegexp(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`), 1, 3.2},
			{"AWS Secret Access Key", []string{"aws_secret_access_key", "aws_secret_key"}, model.NewLazyRegexp(`(?i)(?:aws_secret_access_key|aws_secret_key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`), 1, 3.8},
			{"Azure Storage / SAS secret", []string{"accountkey=", "sharedaccesssignature"}, model.NewLazyRegexp(`(?i)(?:AccountKey=|SharedAccessSignature=[^\s"']*sig=)([A-Za-z0-9+/=%]{32,})`), 1, 3.6},
			{"GCP Service Account private key ID", []string{"\"private_key_id\""}, model.NewLazyRegexp(`"private_key_id"\s*:\s*"([a-f0-9]{40})"`), 1, 3.3},
			{"NPM _authToken", []string{":_authtoken="}, model.NewLazyRegexp(`(?i):_authToken=([A-Za-z0-9_.-]{24,})`), 1, 3.5},
			{"Google API key", []string{"aiza"}, model.NewLazyRegexp(`\b(AIza[0-9A-Za-z_-]{35})\b`), 1, 3.6},
			{"GCP OAuth token", []string{"ya29."}, model.NewLazyRegexp(`\b(ya29\.[0-9A-Za-z_-]{30,})\b`), 1, 3.6},
			{"DigitalOcean PAT", []string{"dop_v1_", "doo_v1_", "dor_v1_"}, model.NewLazyRegexp(`\b(do[por]_v1_[a-f0-9]{64})\b`), 1, 3.4},
			{"Alibaba Access Key", []string{"ltai"}, model.NewLazyRegexp(`\b(LTAI[A-Za-z0-9]{16,24})\b`), 1, 3.4},
			{"Cloudflare API token", []string{"cfat_", "cfrt_"}, model.NewLazyRegexp(`\b(cf[ar]t_[A-Za-z0-9_-]{32,})\b`), 1, 3.6},
			{"Fly.io token", []string{"fo1_", "fm2_"}, model.NewLazyRegexp(`\b((?:fo1|fm2)_[A-Za-z0-9_-]{32,})\b`), 1, 3.6},
			{"Vercel token", []string{"vcp_", "vck_"}, model.NewLazyRegexp(`\b(vc[pk]_[A-Za-z0-9]{24,})\b`), 1, 3.6},
			{"Render API key", []string{"rnd_"}, model.NewLazyRegexp(`\b(rnd_[A-Za-z0-9]{24,})\b`), 1, 3.6},
			{"Supabase secret key", []string{"sbp_", "sb_secret_"}, model.NewLazyRegexp(`\b((?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{24,}))\b`), 1, 3.4},
			{"PlanetScale token", []string{"pscale_tkn_", "pscale_pw_"}, model.NewLazyRegexp(`\b(pscale_(?:tkn|pw)_[A-Za-z0-9_-]{32,})\b`), 1, 3.6},
			{"Neon API key", []string{"napi_"}, model.NewLazyRegexp(`\b(napi_[A-Za-z0-9]{40,})\b`), 1, 3.6},
			{"HashiCorp Vault token", []string{"hvs.", "hvb."}, model.NewLazyRegexp(`\b(hv[sb]\.[A-Za-z0-9_-]{24,})\b`), 1, 3.6},
			{"Terraform Cloud token", []string{".atlasv1."}, model.NewLazyRegexp(`\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,})\b`), 1, 3.6},
			{"Pulumi access token", []string{"pul-"}, model.NewLazyRegexp(`\b(pul-[a-f0-9]{40})\b`), 1, 3.4},
			{"Doppler token", []string{"dp.pt.", "dp.st.", "dp.sa."}, model.NewLazyRegexp(`\b(dp\.(?:pt|st|sa)\.[A-Za-z0-9_-]{32,})\b`), 1, 3.6},
			// Source Control & Packages
			{"GitHub token", []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, model.NewLazyRegexp(`\b((?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{59,}))\b`), 1, 3.6},
			{"GitLab PAT", []string{"glpat-", "gldt-", "glrt-", "gloas-"}, model.NewLazyRegexp(`\b((?:glpat|gldt|glrt|gloas)-[A-Za-z0-9_-]{20,})\b`), 1, 3.6},
			{"NPM access token", []string{"npm_"}, model.NewLazyRegexp(`\b(npm_[A-Za-z0-9]{36})\b`), 1, 3.6},
			{"PyPI API token", []string{"pypi-"}, model.NewLazyRegexp(`\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,})\b`), 1, 3.6},
			{"Cargo crates.io token", []string{"cio"}, model.NewLazyRegexp(`\b(cio[A-Za-z0-9]{32})\b`), 1, 3.6},
			{"RubyGems API key", []string{"rubygems_"}, model.NewLazyRegexp(`\b(rubygems_[a-f0-9]{48})\b`), 1, 3.4},
			{"Docker Hub PAT", []string{"dckr_pat_"}, model.NewLazyRegexp(`\b(dckr_pat_[A-Za-z0-9_-]{27,})\b`), 1, 3.6},
			{"NuGet API key", []string{"oy2"}, model.NewLazyRegexp(`\b(oy2[a-z0-9]{43})\b`), 1, 3.5},
			{"Clojars deploy token", []string{"clojars_"}, model.NewLazyRegexp(`\b(CLOJARS_[A-Za-z0-9]{40,})\b`), 1, 3.5},
			// Payments & Commerce
			{"Stripe / Clerk Live Secret Key", []string{"sk_live_", "rk_live_"}, model.NewLazyRegexp(`\b((?:sk|rk)_live_[A-Za-z0-9_-]{20,})\b`), 1, 3.6},
			{"Stripe Webhook Secret", []string{"whsec_"}, model.NewLazyRegexp(`\b(whsec_[A-Za-z0-9]{32,})\b`), 1, 3.6},
			{"Square Access Token", []string{"sq0atp-", "sq0csp-", "eaaa"}, model.NewLazyRegexp(`\b((?:sq0(?:atp|csp)-[A-Za-z0-9_-]{22,}|EAAA[A-Za-z0-9_-]{60}))\b`), 1, 3.6},
			{"Shopify token", []string{"shpat_", "shpca_", "shppa_", "shpss_"}, model.NewLazyRegexp(`\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b`), 1, 3.4},
			{"Paddle API key", []string{"pdl_live_"}, model.NewLazyRegexp(`\b(pdl_live_[A-Za-z0-9_-]{32,})\b`), 1, 3.6},
			{"Plaid secret", []string{"access-production-"}, model.NewLazyRegexp(`\b(access-production-[a-f0-9-]{36})\b`), 1, 3.2},
			{"Adyen API key", []string{"aqeyhmfx"}, model.NewLazyRegexp(`\b(AQEyhmfx[A-Za-z0-9_+=/%-]{40,})\b`), 1, 3.6},
			// Messaging, Email, Auth & Observability
			{"Slack token", []string{"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-"}, model.NewLazyRegexp(`\b((?:xox[baprs]|xapp)-[A-Za-z0-9-]{16,})\b`), 1, 3.4},
			{"Slack Webhook", []string{"hooks.slack.com/services/"}, model.NewLazyRegexp(`(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24})`), 1, 3.6},
			{"Discord Bot/Webhook", []string{"discord.com/api/webhooks/"}, model.NewLazyRegexp(`(https://(?:canary\.|ptb\.)?discord\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,})`), 1, 3.6},
			{"Telegram Bot token", []string{":aa"}, model.NewLazyRegexp(`\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})\b`), 1, 3.6},
			{"SendGrid API key", []string{"sg."}, model.NewLazyRegexp(`\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b`), 1, 3.8},
			{"Resend API key", []string{"re_"}, model.NewLazyRegexp(`\b(re_[A-Za-z0-9]{24,})\b`), 1, 3.6},
			{"Mailgun API key", []string{"key-"}, model.NewLazyRegexp(`\b(key-[0-9a-f]{32})\b`), 1, 3.4},
			{"Mailchimp API key", []string{"-us1", "-us2", "-us3", "-us4", "-us5", "-us6", "-us7", "-us8", "-us9"}, model.NewLazyRegexp(`\b([0-9a-f]{32}-us[0-9]{1,2})\b`), 1, 3.4},
			{"Postmark server token", []string{"x-postmark-server-token"}, model.NewLazyRegexp(`(?i)x-postmark-server-token["']?\s*[:=]\s*["']([0-9a-f-]{36})["']`), 1, 3.2},
			{"Twilio API key", []string{"twilio"}, model.NewLazyRegexp(`\b(SK[0-9a-fA-F]{32})\b`), 1, 3.4},
			{"Sentry auth token", []string{"sntrys_", "sntryu_"}, model.NewLazyRegexp(`\b(sntry[su]_[A-Za-z0-9_+/=]{40,})\b`), 1, 3.6},
			{"Datadog API/App key", []string{"dd_api_key", "dd_app_key"}, model.NewLazyRegexp(`(?i)dd_(?:api|app)_key["']?\s*[:=]\s*["']([a-f0-9]{32,40})["']`), 1, 3.3},
			{"Grafana Cloud token", []string{"glc_", "glsa_"}, model.NewLazyRegexp(`\b((?:glc|glsa)_[A-Za-z0-9_+/=-]{32,})\b`), 1, 3.6},
			{"New Relic key", []string{"nrak-", "nraa-"}, model.NewLazyRegexp(`\b(NRA[KA]-[A-Z0-9]{27})\b`), 1, 3.5},
			{"Linear API key", []string{"lin_api_"}, model.NewLazyRegexp(`\b(lin_api_[A-Za-z0-9]{36,})\b`), 1, 3.6},
			{"Notion integration token", []string{"ntn_", "secret_"}, model.NewLazyRegexp(`\b((?:ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43}))\b`), 1, 3.6},
			{"Airtable PAT", []string{"airtable", "pat"}, model.NewLazyRegexp(`\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b`), 1, 3.5},
			{"Figma PAT", []string{"figd_"}, model.NewLazyRegexp(`\b(figd_[A-Za-z0-9_-]{40})\b`), 1, 3.6},
			{"Mapbox secret token", []string{"sk.eyj"}, model.NewLazyRegexp(`\b(sk\.eyJ[A-Za-z0-9_-]{60,})\b`), 1, 3.8},
			{"1Password service token", []string{"ops_eyj"}, model.NewLazyRegexp(`\b(ops_eyJ[A-Za-z0-9+/=]{100,})\b`), 1, 3.8},
			{"Age secret key", []string{"age-secret-key-1"}, model.NewLazyRegexp(`\b(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})\b`), 1, 3.6},
		}

		var kws []acKeyword
		for i, r := range vendorSecretRules {
			for _, kw := range r.keywords {
				kws = append(kws, acKeyword{lit: kw, ruleIdx: i})
			}
		}
		secretACAutomaton = buildAhoCorasick(kws)
	})
}

// scanLineVendorSecretsAC uses the O(N) Aho-Corasick prefilter + secretGroup-only entropy check
// + Base64 PEM probe + GitHub CRC32 checksum verification, returning (matchedRuleName, isHighConfidence, verifiedLiveChecksum).
func scanLineVendorSecretsAC(line string) (string, bool, bool) {
	initSecretRulesAC()

	// 1. Base64-encoded PEM private key probe (`-----BEGIN` -> `LS0tLS1CRUdJTi`)
	for _, b64m := range b64PEMProbeRe.FindAllString(line, -1) {
		if decoded, err := base64.StdEncoding.DecodeString(padB64(b64m[:min(len(b64m), 64)])); err == nil {
			if strings.Contains(string(decoded), "PRIVATE KEY") {
				return "Base64-encoded PEM private key", true, false
			}
		}
	}

	// 2. Aho-Corasick O(N) prefilter -> run ONLY matching regexes!
	ruleIDs := secretACAutomaton.matchRuleIndices(line, len(vendorSecretRules))
	for _, rid := range ruleIDs {
		r := vendorSecretRules[rid]
		matches := r.re.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			tok := m[0]
			if r.secretGroup > 0 && r.secretGroup < len(m) {
				tok = m[r.secretGroup]
			}
			if isPlaceholderSecret(tok) {
				continue
			}
			minEnt := r.minEntropy
			if minEnt <= 0 {
				minEnt = 3.5
			}
			if shannonEntropy(tok) >= minEnt && hasMixedCharClasses(tok) {
				verifiedChecksum := isVerifiedGitHubTokenCRC32(tok)
				return r.name, true, verifiedChecksum
			}
		}
	}
	return "", false, false
}

// isVerifiedGitHubTokenCRC32 validates the official GitHub classic token CRC32 checksum
// on `gh[pousr]_<30 base62 chars><6 base62 checksum chars>`.
func isVerifiedGitHubTokenCRC32(tok string) bool {
	if len(tok) != 40 || tok[3] != '_' {
		return false
	}
	prefix := tok[:4]
	if prefix != "ghp_" && prefix != "gho_" && prefix != "ghu_" && prefix != "ghs_" && prefix != "ghr_" {
		return false
	}
	body := tok[4:34]
	chkStr := tok[34:40]
	var decoded uint64
	for i := range len(chkStr) {
		c := chkStr[i]
		var v uint64
		switch {
		case c >= '0' && c <= '9':
			v = uint64(c - '0')
		case c >= 'A' && c <= 'Z':
			v = uint64(c-'A') + 10
		case c >= 'a' && c <= 'z':
			v = uint64(c-'a') + 36
		default:
			return false
		}
		decoded = decoded*62 + v
	}
	return uint64(crc32.ChecksumIEEE([]byte(body))) == decoded
}

// scanLineGenericSecretAdvisory checks for generic hardcoded secret variable assignments
// (`api_key = "..."`, `client_secret = "..."`, plus unquoted `API_KEY=...` inside `.env*` files)
// with strict anti-FP thresholds (len >= 20, entropy >= 4.3, mixed classes, non-UUID, non-path, non-placeholder)
// — ALWAYS returns AdvisoryOnly: true!
func scanLineGenericSecretAdvisory(line string) (string, bool) {
	return scanLineGenericSecretAdvisoryForPath("", line)
}

func scanLineGenericSecretAdvisoryForPath(relPath, line string) (string, bool) {
	m := genericSecretAssignRe.FindStringSubmatch(line)
	if len(m) < 2 && isDotEnvPath(relPath) {
		m = genericSecretEnvUnquotRe.FindStringSubmatch(line)
	}
	if len(m) < 2 {
		return "", false
	}
	val := m[1]
	if len(val) < 20 || isPlaceholderSecret(val) || uuidLiteralRe.MatchString(val) {
		return "", false
	}
	if strings.Contains(val, "/") && !strings.ContainsAny(val, "+=") {
		return "", false // looks like a file path or URL path
	}
	if shannonEntropy(val) >= 4.3 && hasMixedCharClasses(val) {
		return fmt.Sprintf("High-entropy literal assigned to secret-like identifier (len=%d, H=%.2f)", len(val), shannonEntropy(val)), true
	}
	return "", false
}

func isDotEnvPath(relPath string) bool {
	if relPath == "" {
		return false
	}
	base := strings.ToLower(relPath)
	if slash := strings.LastIndexByte(base, '/'); slash >= 0 {
		base = base[slash+1:]
	}
	return base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env")
}

func padB64(s string) string {
	s = strings.TrimRight(s, "=")
	if rem := len(s) % 4; rem == 1 {
		s = s[:len(s)-1]
	} else if rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	return s
}

// scanLineSignedJWT detects hardcoded signed JWTs (`eyJ<hdr>.eyJ<payload>.<sig>`) ONLY in production code
// (caller strictly excludes tests, fixtures, docs, and examples). Verifies base64url header JSON contains
// `"alg"` (not `"none"`) and signature has high Shannon entropy + mixed classes.
func scanLineSignedJWT(line string) bool {
	if !strings.Contains(line, "eyJ") {
		return false
	}
	for _, m := range jwtTokenRe.FindAllStringSubmatch(line, -1) {
		if len(m) < 2 {
			continue
		}
		tok := m[1]
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			continue
		}
		hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil || len(hdrBytes) < 6 {
			continue
		}
		hdr := strings.ToLower(string(hdrBytes))
		if !strings.HasPrefix(strings.TrimSpace(hdr), "{") || !strings.Contains(hdr, `"alg"`) || strings.Contains(hdr, `"none"`) {
			continue
		}
		sig := parts[2]
		if isPlaceholderSecret(sig) {
			continue
		}
		if shannonEntropy(sig) >= 3.6 && hasMixedCharClasses(sig) {
			return true
		}
	}
	return false
}

// scanHighEntropyValue validates a candidate secret literal from K8s `stringData:` or Terraform `default =`.
func scanHighEntropyValue(val string) (float64, bool) {
	if len(val) < 16 || isPlaceholderSecret(val) || uuidLiteralRe.MatchString(val) {
		return 0, false
	}
	if strings.Contains(val, "/") && !strings.ContainsAny(val, "+=") {
		return 0, false
	}
	if strings.HasPrefix(val, "${") || strings.HasPrefix(val, "{{") {
		return 0, false
	}
	h := shannonEntropy(val)
	if h >= 3.9 && hasMixedCharClasses(val) {
		return h, true
	}
	return 0, false
}
