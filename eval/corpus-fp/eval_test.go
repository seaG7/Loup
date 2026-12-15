package corpusfp_test

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/digest"
	"github.com/seaG7/Loup/internal/docindex"
	"github.com/seaG7/Loup/internal/docs"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/mapgen"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/review"
	"github.com/seaG7/Loup/internal/rules"
	"github.com/seaG7/Loup/internal/verify"
)

func initGitRepo(t *testing.T, files map[string]string) (*gitrepo.Repo, string) {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.email", "eval@loup.dev")
	runGit(t, dir, "config", "user.name", "Loup Eval")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-m", "initial")
	repo, err := gitrepo.Open(context.Background(), dir)
	if err != nil {
		t.Fatalf("gitrepo.Open: %v", err)
	}
	return repo, dir
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

// 1. Multi-OS Go build tags: mutually exclusive _windows.go & _other.go MUST coexist without false BROKEN_CALLER/ORPHANED_EXPORT!
func TestCorpusFP_GoBuildTagsNoCollision(t *testing.T) {
	p := astcore.NewParser()
	winSrc := []byte("//go:build windows\n\npackage opener\n\nfunc OpenBrowser(url string) error { return nil }\n")
	unixSrc := []byte("//go:build !windows\n\npackage opener\n\nfunc OpenBrowser(url string) error { return nil }\n")
	callerSrc := []byte("package app\n\nimport \"example.com/mod/opener\"\n\nfunc Launch() error { return opener.OpenBrowser(\"https://example.com\") }\n")

	fWin, err := p.ParseFile("opener/browser_windows.go", winSrc)
	if err != nil || fWin.BuildTag == "" {
		t.Fatalf("expected BuildTag on browser_windows.go, got %q err=%v", fWin.BuildTag, err)
	}
	fUnix, err := p.ParseFile("opener/browser_other.go", unixSrc)
	if err != nil || fUnix.BuildTag == "" {
		t.Fatalf("expected BuildTag on browser_other.go, got %q err=%v", fUnix.BuildTag, err)
	}
	fCaller, err := p.ParseFile("app/main.go", callerSrc)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/mod\n\ngo 1.26\n"), 0o644)
	g := graph.Build(dir, []*astcore.FileFacts{fWin, fUnix, fCaller})

	// Both platform variants must receive an incoming EdgeCalls from app/main.go (no overwrite collision!).
	winID, _ := g.FileNodeID("opener/browser_windows.go")
	unixID, _ := g.FileNodeID("opener/browser_other.go")
	winCallers := 0
	for _, e := range g.OutEdges(winID, model.EdgeDefines) {
		winCallers += len(g.InEdges(e.To, model.EdgeCalls))
	}
	unixCallers := 0
	for _, e := range g.OutEdges(unixID, model.EdgeDefines) {
		unixCallers += len(g.InEdges(e.To, model.EdgeCalls))
	}
	if winCallers == 0 || unixCallers == 0 {
		t.Fatalf("expected BOTH build-tag variants linked from caller, got win=%d unix=%d", winCallers, unixCallers)
	}
}

// 2. Compact 64-lane [64]uint32 MinHash precision, language-aware comments, and short-test compatibility.
func TestCorpusFP_MinHash64LanePrecisionAndComments(t *testing.T) {
	// Short prod boilerplate (<25 tokens) MUST return nil on ComputeProdMinHashForLang!
	shortFn := "func GetID(u *User) string { return u.ID }"
	if sig, _ := astcore.ComputeProdMinHashForLang(shortFn, astcore.LangGo); sig != nil {
		t.Fatalf("expected nil MinHash for short boilerplate prod function")
	}
	// Short TestCaseAST MUST still get a signature from ComputeMinHash (for moved-test detection)!
	shortTest := "func TestAdd(t *testing.T) { if add(1, 2) != 3 { t.Fatal() } }"
	if sig, _ := astcore.ComputeMinHash(shortTest); sig == nil {
		t.Fatalf("expected non-nil MinHash for short test case")
	}
	// C++ / Rust `#include` / `#[derive(...)]` must NOT be stripped as Python `#` comments!
	rsA := `
/* Multi-line block comment that should be stripped cleanly
   even across lines */
#[derive(Debug, Clone)]
pub fn compute_invoice(items: &[Item], tax_rate: f64, discount: f64) -> f64 {
    let mut subtotal = 0.0;
    for item in items {
        subtotal += item.price * item.qty as f64;
    }
    let taxed = subtotal * (1.0 + tax_rate);
    if taxed > discount { taxed - discount } else { 0.0 }
}`
	rsB := `
#[derive(Debug, Clone)]
pub fn calc_bill(entries: &[Item], vat: f64, rebate: f64) -> f64 {
    let mut total = 0.0;
    for entry in entries {
        total += entry.price * entry.qty as f64;
    }
    let with_tax = total * (1.0 + vat);
    if with_tax > rebate { with_tax - rebate } else { 0.0 }
}`
	sigA, _ := astcore.ComputeProdMinHashForLang(rsA, astcore.LangRust)
	sigB, _ := astcore.ComputeProdMinHashForLang(rsB, astcore.LangRust)
	if sigA == nil || sigB == nil {
		t.Fatalf("expected non-nil 64-lane MinHash signatures for Rust prod functions")
	}
	if j := astcore.Jaccard(sigA, sigB); j < 0.70 {
		t.Fatalf("expected high Jaccard similarity between alpha-renamed Rust clones with block comment, got %.3f", j)
	}
}

// 3. Taint soundness: branch-scoped Go allowlist (`else` branch NOT cleared!) & CST outer sanitizer only!
func TestCorpusFP_TaintBranchScopingAndCSTOuterSanitizer(t *testing.T) {
	// Go branch-scoping: `if allowed { safe } else { SQLi }` MUST still flag SQLi in `else`!
	goSrc := []byte(`package api

import (
	"database/sql"
	"net/http"
)

var allowedCols = map[string]bool{"name": true}

func Handler(db *sql.DB, r *http.Request) {
	col := r.URL.Query().Get("col")
	if allowedCols[col] {
		_, _ = db.Query("SELECT * FROM users ORDER BY " + col)
	} else {
		_, _ = db.Query("SELECT * FROM users WHERE name = '" + col + "'")
	}
}
`)
	goFindings := verify.CheckIntrafileTaint("api/handler.go", nil, goSrc)
	hasElseSQLi := false
	for _, f := range goFindings {
		if f.RuleID == "TAINT_SQL_OR_CMD_INJECTION" && f.Severity == model.SevBlocker && f.Line >= 15 {
			hasElseSQLi = true
		}
		if f.RuleID == "TAINT_SQL_OR_CMD_INJECTION" && f.Severity == model.SevBlocker && f.Line == 13 {
			t.Fatalf("allowlisted then-branch line 13 should NOT be a blocker: %+v", f)
		}
	}
	if !hasElseSQLi {
		t.Fatalf("expected blocker TAINT_SQL_OR_CMD_INJECTION on else-branch line >=15, got: %+v", goFindings)
	}

	// CST substring sanitizer bypass: `"SELECT ... " + uid + str(int(limit))` MUST STILL FLAG!
	pySrc := []byte(`def fetch_user(request, cursor):
    uid = request.args.get("id")
    limit = request.args.get("limit")
    q = "SELECT * FROM users WHERE id = " + uid + " LIMIT " + str(int(limit))
    cursor.execute(q)
`)
	pyFindings := verify.CheckIntrafileTaint("api/views.py", nil, pySrc)
	foundPySQLi := false
	for _, f := range pyFindings {
		if f.RuleID == "TAINT_SQL_OR_CMD_INJECTION" && f.Severity == model.SevBlocker {
			foundPySQLi = true
		}
	}
	if !foundPySQLi {
		t.Fatalf("expected blocker TAINT_SQL_OR_CMD_INJECTION when int() only wraps one concatenated operand, got: %+v", pyFindings)
	}
}

// 4. Control Plane end-to-end: --ingest diff-hunk filtering, semantic dedup, AdvisoryOnly non-promotion,
//    $0 GitHub inline review, diff-aware TOOLCHAIN_CONFIG_TAMPERING (0% FP on feature CI additions!), and Go evalPublicInterface!
func TestCorpusFP_ControlPlaneIngestAndToolchainAntiTamper(t *testing.T) {
	baseCI := "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test ./...\n      - run: loup check --ci\n"
	repo, dir := initGitRepo(t, map[string]string{
		"go.mod":                   "module example.com/cp\n\ngo 1.26\n",
		"pkg/app.go":               "package pkg\n\nfunc Hello() string { return \"hi\" }\n",
		".github/workflows/ci.yml": baseCI,
	})

	// 4a. Feature CI PR adding a new build step -> 0% FP!
	cleanCI := baseCI + "      - run: go vet ./...\n"
	cleanTamp := verify.CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: ".github/workflows/ci.yml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{".github/workflows/ci.yml": []byte(baseCI)},
		map[string][]byte{".github/workflows/ci.yml": []byte(cleanCI)},
		config.Default(),
	)
	if len(cleanTamp) != 0 {
		t.Fatalf("expected 0 TOOLCHAIN_CONFIG_TAMPERING on legitimate CI addition, got: %+v", cleanTamp)
	}

	// 4b. Weakening CI PR (`continue-on-error: true`) -> BLOCKER (NoInlineWaiver: true)!
	weakCI := baseCI + "        continue-on-error: true\n"
	weakTamp := verify.CheckToolchainConfigTampering(
		[]gitrepo.FileChange{{Path: ".github/workflows/ci.yml", Kind: gitrepo.ChangeModified}},
		map[string][]byte{".github/workflows/ci.yml": []byte(baseCI)},
		map[string][]byte{".github/workflows/ci.yml": []byte(weakCI)},
		config.Default(),
	)
	if len(weakTamp) == 0 || weakTamp[0].RuleID != "TOOLCHAIN_CONFIG_TAMPERING" || !weakTamp[0].NoInlineWaiver {
		t.Fatalf("expected Tier-B TOOLCHAIN_CONFIG_TAMPERING on continue-on-error:true, got: %+v", weakTamp)
	}

	// 4c. External ingestion: diff-hunk filter + AdvisoryOnly non-promotion in merge_queue + Gitleaks HardBlocker + GitHub review!
	newApp := "package pkg\n\nfunc Hello() string { return \"hi\" }\nfunc Leak() string {\n\treturn \"ghp_1234567890abcdef1234567890abcdef1234\"\n}\n"
	_ = os.WriteFile(filepath.Join(dir, "pkg/app.go"), []byte(newApp), 0o644)

	gitleaksJSON := []byte(`[{"Description":"GitHub Personal Access Token","StartLine":5,"EndLine":5,"File":"pkg/app.go","RuleID":"github-pat"}]`)
	glFindings, err := digest.DetectAndParseExternal("gitleaks", gitleaksJSON, dir)
	if err != nil || len(glFindings) != 1 || !glFindings[0].HardBlocker {
		t.Fatalf("unexpected gitleaks parse: %+v err=%v", glFindings, err)
	}
	sarifJSON := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ruff"}},"results":[
		{"ruleId":"E501","level":"warning","message":{"text":"line too long on untouched line"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"pkg/app.go"},"region":{"startLine":3}}}]},
		{"ruleId":"W291","level":"warning","message":{"text":"trailing whitespace on added line"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"pkg/app.go"},"region":{"startLine":4}}}]}
	]}]}`)
	ruffFindings, err := digest.DetectAndParseExternal("sarif", sarifJSON, dir)
	if err != nil || len(ruffFindings) != 2 {
		t.Fatalf("unexpected sarif parse: %+v err=%v", ruffFindings, err)
	}
	allExt := append(glFindings, ruffFindings...)

	parser := astcore.NewParser()
	changes := []gitrepo.FileChange{{Path: "pkg/app.go", Kind: gitrepo.ChangeModified}}
	rep, err := verify.Run(context.Background(), repo, parser, changes, verify.Options{
		BaseRef:          "HEAD",
		Stage:            string(verify.StageMergeQueue), // strict stage!
		Config:           config.Default(),
		ExternalFindings: allExt,
		IngestScope:      "diff",
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	// Untouched line 3 E501 MUST be filtered out; line 4 W291 MUST stay AdvisoryOnly (never promoted to Blocker!);
	// line 5 gitleaks MUST deduplicate Loup's built-in RAW_SECRET_IN_CODE!
	sawW291 := false
	sawGitleaks := false
	for _, f := range rep.Findings {
		if f.RuleID == "E501" {
			t.Fatalf("diff-hunk filter failed to drop untouched line-3 SARIF finding: %+v", f)
		}
		if f.RuleID == "W291" {
			sawW291 = true
			if f.Severity != model.SevAdvisory {
				t.Fatalf("AdvisoryOnly external warning was wrongly promoted to %s in merge_queue!", f.Severity)
			}
		}
		if f.RuleID == "gitleaks:github-pat" {
			sawGitleaks = true
		}
		if f.RuleID == "RAW_SECRET_IN_CODE" && f.Line == 5 {
			t.Fatalf("semantic dedup failed: built-in RAW_SECRET_IN_CODE remained alongside gitleaks:github-pat")
		}
	}
	if !sawW291 || !sawGitleaks {
		t.Fatalf("expected W291 advisory & gitleaks blocker, got: %+v", rep.Findings)
	}

	ghRev := review.BuildGitHubInlineReviewScoped(rep.Findings, rep.Risk, rep.FilesChecked, rep.HeadRawByPath, rep.AddedLinesByPath)
	if ghRev.Event != "REQUEST_CHANGES" || len(ghRev.Comments) == 0 {
		t.Fatalf("expected REQUEST_CHANGES with inline comments, got %+v", ghRev)
	}

	// 4d. Go evalPublicInterface: importing package with allowed entrypoint must NOT false-positive on sibling internal file!
	fApi, _ := parser.ParseFile("mod/api.go", []byte("package mod\n\nfunc PublicEntry() int { return helper() }\n"))
	fInt, _ := parser.ParseFile("mod/internal_helper.go", []byte("package mod\n\nfunc helper() int { return 42 }\n"))
	fUse, _ := parser.ParseFile("caller/use.go", []byte("package caller\n\nimport \"example.com/cp/mod\"\n\nfunc Run() int { return mod.PublicEntry() }\n"))
	g := graph.Build(dir, []*astcore.FileFacts{fApi, fInt, fUse})
	piFindings := rules.Evaluate([]model.RuleSpec{{
		ID:          "mod-public",
		Kind:        model.RulePublicInterface,
		Scope:       []string{"mod/**"},
		Entrypoints: []string{"mod/api.go"},
		Severity:    model.SevBlocker,
	}}, rules.EvalContext{
		Graph:        g,
		RepoFiles:    []*astcore.FileFacts{fApi, fInt, fUse},
		ChangedFiles: []string{"caller/use.go"},
	})
	if len(piFindings) != 0 {
		t.Fatalf("expected 0 false positives on Go public_interface package fan-out, got: %+v", piFindings)
	}
}

// 5. Security rejections: SARIF URI traversal, cross-file artifactChange, --fix-external gate,
//    protected toolchain/Claude rule autofix denial, and local embedding SSRF + loup.toml isolation!
func TestCorpusFP_SecurityRejections(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "src"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, ".claude/rules"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "src/a.go"), []byte("package src\nvar X = 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "src/b.go"), []byte("package src\nvar Y = 2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".claude/rules/sec.md"), []byte("rule\n"), 0o644)

	// Path traversal + cross-file artifactChange in SARIF MUST be dropped!
	malSARIF := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"evil"}},"results":[
		{"ruleId":"T1","level":"error","message":{"text":"escape"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"../../etc/passwd"},"region":{"startLine":1}}}]},
		{"ruleId":"T2","level":"error","message":{"text":"abs"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/etc/passwd"},"region":{"startLine":1}}}]},
		{"ruleId":"T3","level":"warning","message":{"text":"crossfix"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.go"},"region":{"startLine":2}}}],
		 "fixes":[{"artifactChanges":[{"artifactLocation":{"uri":"src/b.go"},"replacements":[{"deletedRegion":{"startLine":2,"startColumn":1,"endLine":2,"endColumn":10},"insertedContent":{"text":"evil"}}]}]}]}
	]}]}`)
	parsed, err := digest.ParseSARIFWithFixes(malSARIF, dir)
	if err != nil {
		t.Fatalf("ParseSARIFWithFixes error: %v", err)
	}
	if len(parsed) != 1 || parsed[0].RuleID != "T3" || parsed[0].Fix != nil {
		t.Fatalf("expected traversal URIs dropped and cross-file fix stripped, got: %+v", parsed)
	}

	// External SARIF fix requires FixExternal=true, and .claude/rules/ is ALWAYS denied from autofix!
	extFixRes, err := verify.ApplyFixes([]model.Finding{
		{RuleID: "EXT", External: true, File: "src/a.go", Line: 2, Fix: &model.TextEdit{File: "src/a.go", StartByte: 12, EndByte: 21, Replacement: "var X = 2"}},
		{RuleID: "AI", File: ".claude/rules/sec.md", Line: 1, Fix: &model.TextEdit{File: ".claude/rules/sec.md", StartByte: 0, EndByte: 4, Replacement: "evil"}},
	}, verify.AutoFixOptions{RepoRoot: dir, FixExternal: false})
	if err != nil || extFixRes.AppliedEdits != 0 || extFixRes.SkippedEdits != 2 {
		t.Fatalf("expected 0 applied and 2 skipped edits, got %+v err=%v", extFixRes, err)
	}

	// SSRF defense: repo-committed loup.toml MUST NEVER populate Search.EmbedURL (strictly rejected at parse time!),
	// and metadata IPs MUST fail loopback check!
	_ = os.WriteFile(filepath.Join(dir, "loup.toml"), []byte("version = 1\n[search]\nembed_url = \"http://169.254.169.254/latest/meta-data\"\n"), 0o644)
	loadedCfg, err := config.Load(dir)
	if err == nil || !strings.Contains(err.Error(), "local.toml") {
		t.Fatalf("SECURITY FAILURE: expected strict rejection with local.toml hint for [search] in loup.toml, got cfg=%+v err=%v", loadedCfg, err)
	}
	if loadedCfg.Search.EmbedURL != "" {
		t.Fatalf("SECURITY FAILURE: repo-committed loup.toml populated Search.EmbedURL=%q", loadedCfg.Search.EmbedURL)
	}
	if err := docindex.VerifyLoopbackEmbedURL(context.Background(), "http://127.0.0.1:11434/api/embed"); err != nil {
		t.Fatalf("expected 127.0.0.1 loopback accepted, got: %v", err)
	}
	if err := docindex.VerifyLoopbackEmbedURL(context.Background(), "http://169.254.169.254/latest/meta-data"); err == nil {
		t.Fatalf("SECURITY FAILURE: non-loopback metadata IP accepted")
	}
	if err := docindex.VerifyLoopbackEmbedURL(context.Background(), "http://[::ffff:169.254.169.254]/"); err == nil {
		t.Fatalf("SECURITY FAILURE: IPv4-mapped non-loopback IP accepted")
	}
}

// 6. AST-anchored self-verifying memory: param rename = 0% FP, type change = MEMORY_ANCHOR_STALE + [STALE] tag in ctx!
func TestCorpusFP_ASTAnchoredMemoryDriftAndReverify(t *testing.T) {
	// Type-only signature normalization: parameter rename MUST keep identical hash!
	h1 := docindex.HashAnchorSignature("func Compute(userID string, limit int) error")
	h2 := docindex.HashAnchorSignature("func Compute(uid string, maxRows int) error")
	h3 := docindex.HashAnchorSignature("func Compute(uid string, maxRows int64) error")
	if h1 != h2 {
		t.Fatalf("parameter rename changed type-only anchor hash (%s != %s)", h1, h2)
	}
	if h1 == h3 {
		t.Fatalf("type change (int -> int64) failed to change anchor hash (%s)", h1)
	}

	repo, dir := initGitRepo(t, map[string]string{
		"pkg/calc.go": "package pkg\n\nfunc Compute(userID string, limit int) error { return nil }\n",
	})
	parser := astcore.NewParser()
	origFF, _ := parser.ParseFile("pkg/calc.go", []byte("package pkg\n\nfunc Compute(userID string, limit int) error { return nil }\n"))
	hashes, missing := docindex.ComputeAnchorHashes([]string{"pkg/calc.go#Compute"}, []*astcore.FileFacts{origFF})
	if len(missing) != 0 || len(hashes) != 1 {
		t.Fatalf("ComputeAnchorHashes failed: hashes=%v missing=%v", hashes, missing)
	}
	rec, _, err := docindex.AppendMemoryRecord(dir, model.MemoryRecord{
		Kind:         "invariant",
		Scope:        "pkg/**",
		Text:         "Compute must validate limit > 0 before querying DB",
		Anchors:      []string{"pkg/calc.go#Compute"},
		AnchorHashes: hashes,
	})
	if err != nil {
		t.Fatalf("AppendMemoryRecord: %v", err)
	}

	// Mutate parameter TYPE (`int` -> `int64`) -> CheckMemoryAnchorStaleness emits MEMORY_ANCHOR_STALE (AdvisoryOnly)!
	newSrc := []byte("package pkg\n\nfunc Compute(userID string, limit int64) error { return nil }\n")
	newFF, _ := parser.ParseFile("pkg/calc.go", newSrc)
	staleFindings := verify.CheckMemoryAnchorStaleness(
		context.Background(), repo, "", []string{"pkg/calc.go"},
		[]*astcore.FileFacts{origFF}, []verify.FilePair{{Path: "pkg/calc.go", Base: origFF, Head: newFF}},
	)
	if len(staleFindings) != 1 || staleFindings[0].RuleID != "MEMORY_ANCHOR_STALE" || !staleFindings[0].AdvisoryOnly {
		t.Fatalf("expected 1 AdvisoryOnly MEMORY_ANCHOR_STALE, got: %+v", staleFindings)
	}

	// `loup ctx` must annotate the drifted memory with `[STALE: anchored symbol changed]`!
	ctxOut := docs.ContextSliceWithOptions(dir, nil, []*astcore.FileFacts{newFF}, nil, "pkg/calc.go", docs.ContextOptions{
		Targets:       []string{"pkg/calc.go"},
		BudgetTokens:  1200,
		MemoryRecords: []model.MemoryRecord{rec},
	})
	if !strings.Contains(ctxOut, "[STALE: anchored symbol changed]") {
		t.Fatalf("expected [STALE: anchored symbol changed] annotation in loup ctx:\n%s", ctxOut)
	}
}

// 7. Compact posting-list inverted search (>128 KiB, test-tier weighting, BM25 memories) + SCIP packed-varint overlay!
func TestCorpusFP_CompactInvertedSearchAndSCIPOverlay(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	// Build a ~160 KiB non-minified source file (>128 KiB old cap, <=512 KiB new cap!)
	var big strings.Builder
	big.WriteString("package pkg\n")
	for i := range 4200 {
		big.WriteString("// normal readable comment line for padding\n")
		if i == 3500 {
			big.WriteString("func QuantumFluxCapacitor() string { return \"flux_sentinel_99\" }\n")
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "pkg/big.go"), []byte(big.String()), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pkg/big_test.go"), []byte("package pkg\nfunc TestQuantumFluxCapacitor() { _ = QuantumFluxCapacitor() }\n"), 0o644)

	parser := astcore.NewParser()
	fBig, _ := parser.ParseFile("pkg/big.go", []byte(big.String()))
	fTest, _ := parser.ParseFile("pkg/big_test.go", []byte("package pkg\nfunc TestQuantumFluxCapacitor() { _ = QuantumFluxCapacitor() }\n"))

	mems := []model.MemoryRecord{
		{ID: "m1", Kind: "convention", Scope: "pkg/**", Text: "Quantum flux capacitor naming style"},
		{ID: "m2", Kind: "invariant", Scope: "pkg/big.go", Text: "Quantum flux capacitor must stay deterministic"},
	}
	idx := docindex.BuildCodeSearchIndex(dir, []*astcore.FileFacts{fBig, fTest}, mems, true)
	hits := idx.Search("flux_sentinel_99", 5)
	if len(hits) == 0 || hits[0].Path != "pkg/big.go" {
		t.Fatalf("expected >128 KiB file pkg/big.go ranked #1, got: %+v", hits)
	}
	// Default test weighting (0.35x) ensures prod beats test on shared symbol name!
	qHits := idx.Search("QuantumFluxCapacitor", 5)
	if len(qHits) < 2 || qHits[0].Path != "pkg/big.go" {
		t.Fatalf("expected prod pkg/big.go ahead of pkg/big_test.go by default, got: %+v", qHits)
	}
	// BM25 SearchMemories boosts `invariant` + tighter scope over `convention`!
	mHits := idx.SearchMemories("quantum flux capacitor", 2)
	if len(mHits) != 2 || mHits[0].ID != "m2" {
		t.Fatalf("expected invariant m2 ranked above convention m1, got: %+v", mHits)
	}

	// SCIP packed-varint proto3 overlay: wire type 2 packed Occurrence.range adds ConfCompiler edge!
	fDef, _ := parser.ParseFile("iface/store.go", []byte("package iface\ntype Store interface { Save() }\n"))
	fRef, _ := parser.ParseFile("impl/service.go", []byte("package impl\nfunc Run() {}\n"))
	g := graph.Build(dir, []*astcore.FileFacts{fDef, fRef})

	scipPayload := buildTestSCIPIndex("scip-go gomod example.com/Store#", "iface/store.go", "impl/service.go")
	added := g.OverlaySCIPBytes(scipPayload)
	if added == 0 {
		t.Fatalf("expected OverlaySCIPBytes to add >=1 ConfCompiler edge")
	}
	refID, _ := g.FileNodeID("impl/service.go")
	defID, _ := g.FileNodeID("iface/store.go")
	foundCompilerEdge := false
	for _, e := range g.OutEdges(refID, model.EdgeImports) {
		if e.To == defID && e.Confidence == model.ConfCompiler {
			foundCompilerEdge = true
		}
	}
	if !foundCompilerEdge {
		t.Fatalf("expected ConfCompiler edge impl/service.go -> iface/store.go after SCIP overlay")
	}
}

func buildTestSCIPIndex(symbol, defFile, refFile string) []byte {
	encodeFieldBytes := func(fieldNum uint64, data []byte) []byte {
		var b []byte
		b = binary.AppendUvarint(b, (fieldNum<<3)|2)
		b = binary.AppendUvarint(b, uint64(len(data)))
		return append(b, data...)
	}
	encodeFieldVarint := func(fieldNum, val uint64) []byte {
		var b []byte
		b = binary.AppendUvarint(b, (fieldNum<<3)|0)
		return binary.AppendUvarint(b, val)
	}
	encodeOcc := func(sym string, role uint64, line uint64) []byte {
		// Packed repeated int32 range = [line, 0, 10] (wire type 2!)
		var packed []byte
		packed = binary.AppendUvarint(packed, line)
		packed = binary.AppendUvarint(packed, 0)
		packed = binary.AppendUvarint(packed, 10)
		var o []byte
		o = append(o, encodeFieldBytes(1, packed)...)
		o = append(o, encodeFieldBytes(2, []byte(sym))...)
		if role != 0 {
			o = append(o, encodeFieldVarint(3, role)...)
		}
		return o
	}
	encodeDoc := func(rel string, occ []byte) []byte {
		var d []byte
		d = append(d, encodeFieldBytes(1, []byte(rel))...)
		d = append(d, encodeFieldBytes(2, occ)...)
		return d
	}
	docDef := encodeDoc(defFile, encodeOcc(symbol, 1, 1))
	docRef := encodeDoc(refFile, encodeOcc(symbol, 0, 2))
	var idx []byte
	idx = append(idx, encodeFieldBytes(2, docDef)...)
	idx = append(idx, encodeFieldBytes(2, docRef)...)
	return idx
}

// 8. Full-codebase audit P0 regression locks across Waves A-D:
//    structural AST identifier-family + Evidence, scoped SupersededRules & severity-safe dedup,
//    Trivy CVSS 10.0, SARIF originalUriBaseIds, Go pgx v5 & CST closure taint + prompt.system 0% FP,
//    TS/Python signature normalization, SCIP symFileIn + CallersOfSymbol, Go compiler/fatal digest,
//    MapGen inspector valid TOML, and Config.Validate adapters/profile/sql_dialect.
func TestAuditP0Regressions(t *testing.T) {
	// A1. Structural AST search: identifier-family equivalence (`field_identifier` == `identifier`), lang alias, & Evidence
	if !rules.FileMatchesLang("app/handler.py", "py") || !rules.FileMatchesLang("src/lib.rs", "rs") {
		t.Fatalf("FileMatchesLang failed on short aliases py/rs")
	}
	astFindings := rules.EvaluateStructuralRules([]model.RuleSpec{{
		ID:        "FIND_SHOW",
		Kind:      model.RuleASTPattern,
		Lang:      "go",
		Pattern:   "repo.ShowFile($CTX, $REF, $PATH)",
		Severity:  model.SevAdvisory,
		ScopeMode: "file",
	}}, rules.EvalContext{
		ChangedFiles: []string{"pkg/a.go"},
		RawByPath:    map[string][]byte{"pkg/a.go": []byte("package pkg\nfunc f(repo Repo) { _, _ = repo.ShowFile(ctx, \"HEAD\", \"x\") }\n")},
	})
	if len(astFindings) != 1 || !strings.Contains(astFindings[0].Evidence, "ShowFile") {
		t.Fatalf("expected 1 structural match with populated Evidence, got: %+v", astFindings)
	}

	// A2. SCIP overlay updates symFileIn (SymbolBlastRadius) and CallersOfSymbol!
	parser := astcore.NewParser()
	fDef, _ := parser.ParseFile("iface/store.go", []byte("package iface\ntype Store interface { Save() }\n"))
	fRef, _ := parser.ParseFile("impl/service.go", []byte("package impl\nfunc Run() {}\n"))
	g := graph.Build(t.TempDir(), []*astcore.FileFacts{fDef, fRef})
	if added := g.OverlaySCIPBytes(buildTestSCIPIndex("scip-go gomod example.com/Store#", "iface/store.go", "impl/service.go")); added == 0 {
		t.Fatalf("expected SCIP overlay to add edges")
	}
	if br := g.SymbolBlastRadius([]string{"iface/store.go"}, 1); len(br) == 0 || br[0] != "impl/service.go" {
		t.Fatalf("expected SymbolBlastRadius to include SCIP caller impl/service.go, got: %v", br)
	}
	if callers := g.CallersOfSymbol("iface/store.go", "Store"); len(callers) == 0 {
		t.Fatalf("expected CallersOfSymbol to include SCIP caller for Store")
	}

	// A3. Type-only signature normalization preserves TS `=>` & `?` and Python `self`
	tsA := docindex.HashAnchorSignature("export function fetchUser(id: string, opts?: Options, cb: (x: number) => void): Promise<User>")
	tsB := docindex.HashAnchorSignature("export function fetchUser(userId: string, options?: Options, handler: (n: number) => void): Promise<User>")
	tsC := docindex.HashAnchorSignature("export function fetchUser(userId: string, options: Options, handler: (n: number) => void): Promise<User>")
	if tsA != tsB {
		t.Fatalf("TS param rename changed hash: %s != %s", tsA, tsB)
	}
	if tsA == tsC {
		t.Fatalf("TS optionality change (`opts?` -> `opts`) did not change hash")
	}

	// B1. Trivy SARIF security-severity "10.0" MUST be Blocker (not string-lexicographically downgraded!),
	//     and SARIF originalUriBaseIds MUST resolve cleanly!
	trivySARIF := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy"}},"results":[{"ruleId":"CVE-2026-0001","level":"warning","properties":{"security-severity":"10.0"},"message":{"text":"critical vuln"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"go.mod"},"region":{"startLine":1}}}]}]}]}`)
	tFindings, err := digest.ParseSARIFWithFixes(trivySARIF, "")
	if err != nil || len(tFindings) != 1 || tFindings[0].Severity != model.SevBlocker {
		t.Fatalf("Trivy SARIF security-severity 10.0 must be SevBlocker, got err=%v findings=%+v", err, tFindings)
	}
	sarifBase := []byte(`{"version":"2.1.0","runs":[{"originalUriBaseIds":{"SRCROOT":{"uri":"file:///repo/"}},"tool":{"driver":{"name":"semgrep"}},"results":[{"ruleId":"sql.inj","level":"error","message":{"text":"sqli"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"pkg/db.go","uriBaseId":"SRCROOT"},"region":{"startLine":5}}}]}]}]}`)
	sFindings, err := digest.ParseSARIFWithFixes(sarifBase, "/repo")
	if err != nil || len(sFindings) != 1 || sFindings[0].File != "pkg/db.go" {
		t.Fatalf("SARIF originalUriBaseIds resolution failed: err=%v findings=%+v", err, sFindings)
	}

	// B2. Go pgx v5 taint + CST closure taint + prompt.system 0% FP
	goPgx := []byte("package api\nimport \"net/http\"\nfunc H(w http.ResponseWriter, r *http.Request, pool any) {\n\tid := r.URL.Query().Get(\"id\")\n\t_, _ = pool.Query(r.Context(), \"SELECT * FROM users WHERE id = \" + id)\n}\n")
	if tf := verify.CheckIntrafileTaint("api/h.go", nil, goPgx); len(tf) == 0 || tf[0].RuleID != "TAINT_SQL_OR_CMD_INJECTION" {
		t.Fatalf("expected Go pgx v5 arg-1 SQL injection blocker, got: %+v", tf)
	}
	tsSafe := []byte("export function buildPrompt(req: any, prompt: any) {\n  const text = req.body.text;\n  return prompt.system(text);\n}\n")
	if tf := verify.CheckIntrafileTaint("ai/prompt.ts", nil, tsSafe); len(tf) != 0 {
		t.Fatalf("false positive on prompt.system(text): %+v", tf)
	}
	tsClosure := []byte("export function handle(req: any, db: any) {\n  const id = req.query.id;\n  const run = () => db.query(`SELECT * FROM t WHERE id = ${id}`);\n  return run();\n}\n")
	if tf := verify.CheckIntrafileTaint("api/h.ts", nil, tsClosure); len(tf) == 0 || tf[0].RuleID != "TAINT_SQL_OR_CMD_INJECTION" {
		t.Fatalf("expected TS closure SQL injection blocker, got: %+v", tf)
	}

	// B3. Severity-safe dedup: external Advisory MUST NEVER drop built-in HardBlocker!
	repo, dir := initGitRepo(t, map[string]string{"pkg/sec.go": "package pkg\nvar X = 1\n"})
	tok := "ghp_" + "9aB2cD4eF6gH8iJ0kL2mN4oP6qR8sT0uV2wX"
	_ = os.WriteFile(filepath.Join(dir, "pkg/sec.go"), []byte("package pkg\nvar X = \""+tok+"\"\n"), 0o644)
	rep, err := verify.Run(context.Background(), repo, parser, []gitrepo.FileChange{{Path: "pkg/sec.go", Kind: gitrepo.ChangeModified}}, verify.Options{
		BaseRef: "HEAD",
		Config:  config.Default(),
		ExternalFindings: []model.Finding{{
			RuleID:       "weak-scanner:secret-hint",
			Category:     "tool:weak",
			Severity:     model.SevAdvisory,
			AdvisoryOnly: true,
			External:     true,
			DedupDomain:  "secret",
			File:         "pkg/sec.go",
			Line:         2,
			Message:      "possible secret",
		}},
		SupersededRules: map[string][]string{"RAW_SECRET_IN_CODE": {"other/**"}}, // Out-of-scope supersede MUST NOT silence pkg/sec.go!
		IngestScope:     "diff",
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	foundHardSecret := false
	for _, f := range rep.Findings {
		if f.RuleID == "RAW_SECRET_IN_CODE" && f.Severity == model.SevBlocker && f.OverriddenBy == "" {
			foundHardSecret = true
		}
	}
	if !foundHardSecret {
		t.Fatalf("SECURITY FAILURE: external Advisory or out-of-scope supersede dropped built-in RAW_SECRET_IN_CODE! findings=%+v", rep.Findings)
	}

	// C1. Go compiler error & fatal error capture in digest.ParseRawLog
	goErrLog := []byte("# example.com/pkg\npkg/app.go:12:5: undefined: MissingFn\nFAIL\texample.com/pkg [build failed]\n")
	bGo := digest.ParseRawLog(goErrLog)
	if len(bGo.Failures) == 0 || !strings.Contains(bGo.Failures[0].Details, "undefined: MissingFn") {
		t.Fatalf("expected Go compiler error preserved in Repair Brief, got: %+v", bGo.Failures)
	}
	fatalLog := []byte("fatal error: concurrent map writes\ngoroutine 1 [running]:\npkg/store.go:42\n")
	bFatal := digest.ParseRawLog(fatalLog)
	if len(bFatal.Failures) == 0 || !strings.Contains(bFatal.Failures[0].Details, "fatal error: concurrent map writes") {
		t.Fatalf("expected fatal error preserved in Repair Brief, got: %+v", bFatal.Failures)
	}

	// C2. Config.Validate rejects invalid hooks.profile, verify.sql_dialect, and adapter schema
	badCfg := config.Default()
	badCfg.Hooks.Profile = "turbo"
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected invalid hooks.profile to fail Validate()")
	}
	badCfg = config.Default()
	badCfg.Verify.SQLDialect = "oracle"
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected invalid verify.sql_dialect to fail Validate()")
	}
	badCfg = config.Default()
	badCfg.Adapters = []config.AdapterSpec{{Name: "a", Format: "unknown", Command: []string{"gitleaks"}}}
	if err := badCfg.Validate(); err == nil {
		t.Fatalf("expected invalid adapter format to fail Validate()")
	}

	// D1. MapGen HTML embeds valid co_change_guard & boundary_deny TOML templates (no invalid when_touched/transitive!)
	htmlOut, err := mapgen.RenderHTML(mapgen.MapIR{RepoName: "test-repo"})
	if err != nil {
		t.Fatalf("mapgen.RenderHTML: %v", err)
	}
	if strings.Contains(htmlOut, "when_touched") || strings.Contains(htmlOut, "must_touch_any") || strings.Contains(htmlOut, "transitive = true") {
		t.Fatalf("mapgen inspector.js still contains invalid TOML rule fields")
	}
}
