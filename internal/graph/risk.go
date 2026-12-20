package graph

import (
	"cmp"
	"fmt"
	"path"
	"path/filepath"

	"slices"
	"strings"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

var (
	riskAuthRe     = model.NewLazyRegexp(`(?i)(?:^|[/._-])(auth|authn|authz|jwt|oauth|oidc|rbac|crypto|crypt|perm|perms|permission|permissions|acl|session|sessions|token|tokens|security)(?:$|[/._-])`)
	riskGameAuthRe = model.NewLazyRegexp(`(?i)(?:^|[/._-])(auth|authn|authz|jwt|oauth|oidc|rbac|crypto|crypt|acl|security|anticheat|anti-cheat|authority|entitlement|iap)(?:$|[/._-])`)
	riskBillingRe  = model.NewLazyRegexp(`(?i)(?:^|[/._-])(billing|payment|payments|stripe|ledger|checkout|invoice|invoices|payout|payouts|wallet|subscription|subscriptions)(?:$|[/._-])`)
	riskInfraRe    = model.NewLazyRegexp(`(?i)(?:^|/)(?:\.github/workflows/|dockerfile|containerfile|terraform/|helm/|k8s/|loup\.toml$|\.loup/)`)
)

// RiskInput holds deterministic graph, diff, and contract signals for zero-config 0..100 risk scoring.
type RiskInput struct {
	Graph                   *Graph
	RepoFiles               []*astcore.FileFacts
	ChangedFiles            []string
	ContractChangedFiles    map[string]bool
	NumStatByFile           map[string]int
	HasTestIntegrityFinding bool
	Archetype               config.Archetype // Optional: calibrates domain risk signals (e.g. Unity `Match/Session` != web auth)
}

// IsMechanicalPath reports whether relPath is a lockfile, generated artifact, snapshot, or build output
// that should not inflate BehavioralLOC or human review cognitive load.
func IsMechanicalPath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	base := path.Base(p)
	switch base {
	case "go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
		"bun.lock", "bun.lockb", "cargo.lock", "uv.lock", "poetry.lock",
		"gemfile.lock", "composer.lock", "packages.lock.json", "packages-lock.json",
		"gradle.lockfile", "mix.lock", "rebar.lock", "podfile.lock", "flake.lock":
		return true
	}
	if config.IsEngineOrIDEAssetPath(p) || config.IsGeneratedPath(p) {
		return true
	}
	for _, suf := range []string{
		".pb.go", "_grpc.pb.go", ".sql.go", "_gen.go", ".gen.go",
		".generated.ts", ".generated.js", ".generated.go", ".generated.cs",
		".snap", ".min.js", ".min.css", ".map",
	} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return strings.HasPrefix(p, "docs/loup/") || strings.HasPrefix(p, ".loup/context/")
}

// IsDocOrConfigPath reports whether relPath is documentation or non-code configuration.
func IsDocOrConfigPath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	base := path.Base(p)
	for _, suf := range []string{".md", ".mdx", ".txt", ".rst", ".adoc", ".png", ".jpg", ".svg", ".ico", ".gif"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return false
}

func isConfigOnlyPath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	base := path.Base(p)
	for _, suf := range []string{".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"} {
		if strings.HasSuffix(base, suf) {
			return true
		}
	}
	return base == ".gitignore" || base == ".gitattributes" || base == ".editorconfig"
}

// IsMigrationPath reports whether relPath is a database schema or migration file.
func IsMigrationPath(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(relPath), `\`, "/"))
	if strings.HasSuffix(p, ".prisma") || strings.HasSuffix(p, ".proto") {
		return true
	}
	if !strings.HasSuffix(p, ".sql") {
		return false
	}
	for _, seg := range []string{"migration", "migrate", "alembic", "flyway", "liquibase", "db/schema", "schema/"} {
		if strings.Contains(p, seg) {
			return true
		}
	}
	base := path.Base(p)
	return len(base) >= 3 && ((base[0] == 'v' && base[1] >= '0' && base[1] <= '9') || (base[0] >= '0' && base[0] <= '9'))
}

// AssessDiffRisk computes a transparent, deterministic 0..100 risk score and tier ("low"|"medium"|"high"|"critical")
// purely from AST, CSR graph centrality/blast radius, sensitive domains, and diff size.
func AssessDiffRisk(in RiskInput) model.RiskSummary {
	if len(in.ChangedFiles) == 0 {
		return model.RiskSummary{Score: 0, Tier: "low"}
	}

	normChanged := make([]string, 0, len(in.ChangedFiles))
	changedSet := make(map[string]bool, len(in.ChangedFiles))
	for _, f := range in.ChangedFiles {
		nf := strings.ReplaceAll(filepath.ToSlash(f), `\`, "/")
		if nf != "" && !changedSet[nf] {
			changedSet[nf] = true
			normChanged = append(normChanged, nf)
		}
	}

	allDocsOnly := true
	var prodCodeFiles []string
	var touchedTestFiles []string
	behavioralLOC, mechanicalLOC := 0, 0

	var authHit, billingHit, migrationHit, infraHit bool
	for _, f := range normChanged {
		loc := in.NumStatByFile[f]
		isDoc := IsDocOrConfigPath(f)
		isCfg := isConfigOnlyPath(f)
		isTest := astcore.IsTestFile(f) || astcore.IsTestHelperFile(f)
		isMech := IsMechanicalPath(f)

		if !isDoc {
			allDocsOnly = false
		}
		if isTest {
			touchedTestFiles = append(touchedTestFiles, f)
			mechanicalLOC += loc
		} else if isDoc || isMech {
			mechanicalLOC += loc
		} else if isCfg {
			behavioralLOC += loc
		} else {
			prodCodeFiles = append(prodCodeFiles, f)
			behavioralLOC += loc
		}

		isGameArch := in.Archetype == config.ArchetypeUnity || in.Archetype == config.ArchetypeGodot || in.Archetype == config.ArchetypeUnreal
		if !isTest && !isDoc {
			if isGameArch {
				if riskGameAuthRe.MatchString(f) {
					authHit = true
				}
			} else if riskAuthRe.MatchString(f) {
				authHit = true
			}
			if riskBillingRe.MatchString(f) {
				billingHit = true
			}
			if IsMigrationPath(f) {
				migrationHit = true
			}
		}
		if riskInfraRe.MatchString(f) {
			infraHit = true
		}
	}

	score := 0
	var reasons []string

	// 1. Sensitive Domain / Path Weight (capped at +40)
	sensScore := 0
	if billingHit {
		sensScore += 30
		reasons = append(reasons, "billing/payments (+30)")
	}
	if authHit {
		sensScore += 25
		reasons = append(reasons, "auth/security (+25)")
	}
	if migrationHit {
		sensScore += 20
		reasons = append(reasons, "schema/migration (+20)")
	}
	if infraHit {
		sensScore += 20
		reasons = append(reasons, "ci/policy/infra (+20)")
	}
	if sensScore > 40 {
		sensScore = 40
	}
	score += sensScore

	// 2. Graph Blast Radius & Centrality (capped at +35)
	graphScore := 0
	if in.Graph != nil && len(prodCodeFiles) > 0 {
		blast2 := in.Graph.SymbolBlastRadius(prodCodeFiles, 2)
		maxFanIn := 0
		for _, f := range prodCodeFiles {
			if d := len(in.Graph.SymbolBlastRadius([]string{f}, 1)); d > maxFanIn {
				maxFanIn = d
			}
		}
		touchesTopCentral := touchesTop5PercentCentral(in.Graph, prodCodeFiles)
		if len(blast2) >= 15 || touchesTopCentral {
			graphScore += 20
			if len(blast2) >= 15 {
				reasons = append(reasons, fmt.Sprintf("blast-radius=%d files (+20)", len(blast2)))
			} else {
				reasons = append(reasons, "top-5% central file (+20)")
			}
		}
		if maxFanIn >= 5 {
			add := min(15, maxFanIn)
			graphScore += add
			reasons = append(reasons, fmt.Sprintf("fan-in=%d (+%d)", maxFanIn, add))
		}
	}
	if graphScore > 35 {
		graphScore = 35
	}
	score += graphScore

	// 3. Contract & Change Complexity (capped at +25)
	compScore := 0
	contractBreakWithCallers := false
	for f := range in.ContractChangedFiles {
		nf := strings.ReplaceAll(filepath.ToSlash(f), `\`, "/")
		if in.Graph != nil && len(in.Graph.SymbolBlastRadius([]string{nf}, 1)) > 0 {
			contractBreakWithCallers = true
			break
		}
	}
	if contractBreakWithCallers {
		compScore += 15
		reasons = append(reasons, "exported contract delta with callers (+15)")
	}

	repoHasTests := false
	for _, rf := range in.RepoFiles {
		if rf != nil && astcore.IsTestFile(rf.Path) {
			repoHasTests = true
			break
		}
	}
	isGameNoCLI := in.Archetype == config.ArchetypeUnity || in.Archetype == config.ArchetypeGodot || in.Archetype == config.ArchetypeUnreal
	if len(prodCodeFiles) > 0 && repoHasTests && len(touchedTestFiles) == 0 && !isGameNoCLI {
		compScore += 10
		reasons = append(reasons, "no paired tests updated (+10)")
	}
	if behavioralLOC > 400 {
		compScore += 10
		reasons = append(reasons, fmt.Sprintf("large behavioral diff %d LOC (+10)", behavioralLOC))
	}
	if compScore > 25 {
		compScore = 25
	}
	score += compScore

	// 4. Mitigators
	if len(prodCodeFiles) > 0 && len(touchedTestFiles) > 0 && !in.HasTestIntegrityFinding {
		score -= 10
		reasons = append(reasons, "paired tests updated (-10)")
	}
	if allDocsOnly && score > 15 {
		score = 15
		reasons = append(reasons, "docs-only clamp (max 15)")
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	return model.RiskSummary{
		Score:         score,
		Tier:          riskTier(score),
		Reasons:       reasons,
		BehavioralLOC: behavioralLOC,
		MechanicalLOC: mechanicalLOC,
	}
}

func riskTier(score int) string {
	switch {
	case score >= 85:
		return "critical"
	case score >= 65:
		return "high"
	case score >= 35:
		return "medium"
	default:
		return "low"
	}
}

func touchesTop5PercentCentral(g *Graph, prodFiles []string) bool {
	cent := g.FileCentrality()
	if len(cent) < 20 {
		return false
	}
	type pair struct {
		path string
		val  float64
	}
	ranked := make([]pair, 0, len(cent))
	for p, v := range cent {
		ranked = append(ranked, pair{path: p, val: v})
	}
	slices.SortFunc(ranked, func(a, b pair) int {
		if c := cmp.Compare(b.val, a.val); c != 0 {
			return c
		}
		return cmp.Compare(a.path, b.path)
	})
	topN := max(1, len(ranked)/20)
	topSet := make(map[string]bool, topN)
	for _, r := range ranked[:topN] {
		topSet[r.path] = true
	}
	for _, f := range prodFiles {
		if topSet[f] {
			return true
		}
	}
	return false
}
