package polyglotgraph_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

// TestWave40_MultiLangSCIPFixturesAndStaleness validates compact real-format SCIP payloads
// mirroring scip-go, scip-typescript, rust-analyzer scip, scip-dotnet, and scip-java,
// including multi-unit `.loup/scip/*.scip` merging, cross-unit caller edges, and `.scip.sha` staleness.
func TestWave40_MultiLangSCIPFixturesAndStaleness(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("go/auth/token.go", "package auth\nfunc VerifyToken(tok string) bool { return tok != \"\" }\n")
	mustWrite("web/src/api.ts", "export function fetchOrders(): Promise<void> { return Promise.resolve(); }\n")
	mustWrite("crates/core/src/lib.rs", "pub struct Ledger;\nimpl Ledger {\n    pub fn post(&self) -> bool {\n        true\n    }\n}\n")
	mustWrite("dotnet/BillingService.cs", "public class BillingService {\n    public bool Charge() {\n        return true;\n    }\n}\n")
	mustWrite("java/InvoiceController.java", "public class InvoiceController {\n    public void create() {\n        return;\n    }\n}\n")

	scipGo := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "go/auth/token.go",
		occs: []evalSCIPOcc{
			{line: 1, sym: "scip-go gomod example.com/app 0.1.0 go/auth/VerifyToken().", isDef: true, encEndLine: 1},
		},
	}})
	scipTS := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "web/src/api.ts",
		occs: []evalSCIPOcc{
			{line: 0, sym: "scip-typescript npm web 1.0.0 src/`api.ts`/fetchOrders().", isDef: true, encEndLine: 0},
		},
	}})
	scipRust := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "crates/core/src/lib.rs",
		occs: []evalSCIPOcc{
			{line: 2, sym: "rust-analyzer cargo core 0.1.0 Ledger#post().", isDef: true, encEndLine: 4},
		},
	}})
	scipDotnet := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "dotnet/BillingService.cs",
		occs: []evalSCIPOcc{
			{line: 1, sym: "scip-dotnet nuget App 1.0 App/BillingService#Charge().", isDef: true, encEndLine: 3},
			{line: 2, sym: "rust-analyzer cargo core 0.1.0 Ledger#post().", isDef: false},
		},
	}})
	scipJava := evalSCIPIndex([]evalSCIPDoc{{
		relPath: "java/InvoiceController.java",
		occs: []evalSCIPOcc{
			{line: 1, sym: "scip-java maven com.acme 1.0 com/acme/InvoiceController#create().", isDef: true, encEndLine: 3},
			{line: 2, sym: "scip-dotnet nuget App 1.0 App/BillingService#Charge().", isDef: false},
		},
	}})

	// Write multi-unit SCIP files under `.loup/scip/*.scip` with matching & stale `.scip.sha` sidecars.
	scipDir := filepath.Join(dir, ".loup", "scip")
	if err := os.MkdirAll(scipDir, 0o755); err != nil {
		t.Fatal(err)
	}
	units := map[string][]byte{
		"go.scip":     scipGo,
		"ts.scip":     scipTS,
		"rust.scip":   scipRust,
		"dotnet.scip": scipDotnet,
		"java.scip":   scipJava,
	}
	for name, raw := range units {
		if err := os.WriteFile(filepath.Join(scipDir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
		if name == "java.scip" {
			sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n" // intentionally stale unit!
		}
		if err := os.WriteFile(filepath.Join(scipDir, name+".sha"), []byte(sha), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	totalUnits, staleUnits := graph.InspectSCIPFreshness(dir, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if totalUnits != 5 || staleUnits != 1 {
		t.Fatalf("InspectSCIPFreshness expected 5 units / 1 stale, got %d / %d", totalUnits, staleUnits)
	}

	// 1. Verify graph.Build(dir, nil) auto-discovers and merges `.loup/scip/*.scip` on disk.
	g := graph.Build(dir, []*astcore.FileFacts{})

	// 2. Also verify direct OverlaySCIPMultiBytes on an empty in-memory graph returns >= 2 cross-unit edges.
	gMem := graph.Build("", []*astcore.FileFacts{})
	added := gMem.OverlaySCIPMultiBytes([][]byte{scipGo, scipTS, scipRust, scipDotnet, scipJava})
	if added < 2 {
		t.Fatalf("expected >= 2 cross-unit compiler edges from 5-language SCIP overlay, got %d", added)
	}

	// Verify cross-unit compiler edges and symbol nodes across all 5 SCIP languages
	for name, gg := range map[string]*graph.Graph{"disk_auto": g, "mem_multi": gMem} {
		foundRustCaller := false
		for _, n := range gg.FindSymbolNodes("crates/core/src/lib.rs", "Ledger.post") {
			for _, e := range gg.InEdges(n.ID, model.EdgeCalls) {
				if int(e.From) < len(gg.Nodes) && gg.Nodes[e.From].File == "dotnet/BillingService.cs" && e.Confidence == model.ConfCompiler {
					foundRustCaller = true
				}
			}
		}
		if !foundRustCaller {
			t.Fatalf("[%s] expected ConfCompiler caller edge dotnet/BillingService.cs -> crates/core/src/lib.rs#Ledger.post", name)
		}
		foundDotnetCaller := false
		for _, n := range gg.FindSymbolNodes("dotnet/BillingService.cs", "BillingService.Charge") {
			for _, e := range gg.InEdges(n.ID, model.EdgeCalls) {
				if int(e.From) < len(gg.Nodes) && gg.Nodes[e.From].File == "java/InvoiceController.java" && e.Confidence == model.ConfCompiler {
					foundDotnetCaller = true
				}
			}
		}
		if !foundDotnetCaller {
			t.Fatalf("[%s] expected ConfCompiler caller edge java/InvoiceController.java -> dotnet/BillingService.cs#BillingService.Charge", name)
		}
		if len(gg.FindSymbolNodes("go/auth/token.go", "VerifyToken")) == 0 {
			t.Fatalf("[%s] expected scip-go symbol node go/auth/token.go#VerifyToken", name)
		}
		if len(gg.FindSymbolNodes("web/src/api.ts", "fetchOrders")) == 0 {
			t.Fatalf("[%s] expected scip-typescript symbol node web/src/api.ts#fetchOrders", name)
		}
	}
}
