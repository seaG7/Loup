package graph

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave27_FindPairedTestsTiered_HubAndHelperExclusion(t *testing.T) {
	p := astcore.NewParser()
	var files []*astcore.FileFacts
	var working []string

	add := func(rel, src string) {
		working = append(working, rel)
		ff, err := p.ParseFile(rel, []byte(src))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		files = append(files, ff)
	}

	// Direct target + test + test helper
	add("pkg/billing/invoice.go", "package billing\nfunc ComputeInvoiceTotal(x int) int { return x }\n")
	add("pkg/billing/invoice_test.go", "package billing\nimport \"testing\"\nfunc TestComputeInvoiceTotal(t *testing.T) { _ = ComputeInvoiceTotal(1) }\n")
	add("pkg/billing/test_helpers.go", "package billing\nimport \"testing\"\nfunc helperInvoice(t *testing.T) { _ = ComputeInvoiceTotal(1) }\n")

	// Transitive low-fan-in target + its test + unrelated sibling test in same dir
	add("pkg/orders/order.go", "package orders\nfunc PlaceOrder() int { return 1 }\n")
	add("pkg/orders/order_test.go", "package orders\nimport \"testing\"\nfunc TestPlaceOrder(t *testing.T) { _ = PlaceOrder() }\n")
	add("pkg/orders/unrelated_test.go", "package orders\nimport \"testing\"\nfunc TestUnrelated(t *testing.T) {}\n")

	// High-fan-in hub (>= 15 prod dependents) + its test
	add("pkg/hub/core.go", "package hub\nfunc CoreHubType() int { return 1 }\n")
	add("pkg/hub/core_test.go", "package hub\nimport \"testing\"\nfunc TestCoreHubType(t *testing.T) { _ = CoreHubType() }\n")
	for i := range 16 {
		rel := fmt.Sprintf("pkg/consumer%02d/use.go", i)
		add(rel, fmt.Sprintf("package consumer%02d\nimport \"example.com/app/pkg/hub\"\nfunc Use%d() int { return hub.CoreHubType() }\n", i, i))
	}

	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n"), 0o644)
	g := Build(tmp, files)

	paired := FindPairedTestsTiered(g, files, working,
		[]string{"pkg/billing/invoice.go"},
		[]string{"pkg/orders/order.go", "pkg/hub/core.go"},
	)

	if len(paired) == 0 || paired[0] != "pkg/billing/invoice_test.go" {
		t.Fatalf("expected Tier-1 invoice_test.go FIRST, got %v", paired)
	}
	if slices.Contains(paired, "pkg/billing/test_helpers.go") {
		t.Fatalf("expected test helper file excluded directly by FindPairedTestsTiered, got %v", paired)
	}
	if !slices.Contains(paired, "pkg/orders/order_test.go") {
		t.Fatalf("expected Tier-2 stem/sym matched order_test.go included, got %v", paired)
	}
	if slices.Contains(paired, "pkg/orders/unrelated_test.go") {
		t.Fatalf("expected Tier-2 NOT to trigger sameDir fallback for unrelated_test.go, got %v", paired)
	}
	if slices.Contains(paired, "pkg/hub/core_test.go") {
		t.Fatalf("expected high-fan-in hub (>=15 dependents) excluded from Tier-2, got %v", paired)
	}
}

func TestWave27_RustTraitImplAndModPath(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "Cargo.toml"), []byte("[package]\nname = \"demo\"\nversion = \"0.1.0\"\n"), 0o644)

	p := astcore.NewParser()
	srcFiles := map[string]string{
		"src/lib.rs": `pub struct RootConfig;
#[path = "custom/util_impl.rs"]
mod util;
pub mod traits;
pub mod stripe;
pub mod service;
`,
		"src/custom/util_impl.rs": `use super::RootConfig;
pub fn use_root(_c: RootConfig) {}
`,
		"src/traits.rs": `pub trait PaymentGateway {
    fn charge_card(&self, cents: u64) -> bool;
}
`,
		"src/stripe.rs": `use crate::traits::PaymentGateway;
pub struct StripeGateway;
impl PaymentGateway for StripeGateway {
    fn charge_card(&self, _cents: u64) -> bool { true }
}
`,
		"src/service.rs": `use crate::traits::PaymentGateway;
pub fn checkout(gw: &dyn PaymentGateway) -> bool {
    gw.charge_card(500)
}
`,
	}
	var facts []*astcore.FileFacts
	for rel, src := range srcFiles {
		ff, err := p.ParseFile(rel, []byte(src))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		facts = append(facts, ff)
	}
	g := Build(tmp, facts)

	// 1. #[path = "custom/util_impl.rs"] mod util; must link src/lib.rs -> src/custom/util_impl.rs!
	deps := g.DirectDependencies("src/lib.rs")
	if !slices.Contains(deps, "src/custom/util_impl.rs") {
		t.Fatalf("expected #[path] mod to resolve src/custom/util_impl.rs, got %v", deps)
	}

	// 2. `impl PaymentGateway for StripeGateway` must populate ImplementorsOf!
	impls := g.ImplementorsOf("src/traits.rs", "PaymentGateway")
	foundStripe := false
	for _, im := range impls {
		if im.File == "src/stripe.rs" && im.Name == "StripeGateway" {
			foundStripe = true
		}
	}
	if !foundStripe {
		t.Fatalf("expected StripeGateway in ImplementorsOf(PaymentGateway), got %+v", impls)
	}

	// 3. Callers of PaymentGateway::charge_card must propagate to StripeGateway.charge_card!
	callers := g.CallersOfSymbol("src/stripe.rs", "StripeGateway.charge_card")
	foundService := false
	for _, c := range callers {
		if c.CallerFile == "src/service.rs" {
			foundService = true
		}
	}
	if !foundService {
		t.Fatalf("expected src/service.rs propagated as caller of StripeGateway.charge_card, got %+v", callers)
	}
}

func TestWave27_TSHeritageAndPackageExportsSourcePriority(t *testing.T) {
	// 1. pickPackageJSONTarget must prefer "source" -> "import" over "types"!
	got := pickPackageJSONTarget(map[string]any{
		"types":  "./dist/index.d.ts",
		"import": "./dist/index.mjs",
		"source": "./src/index.ts",
	})
	if got != "src/index.ts" {
		t.Fatalf("expected source priority -> src/index.ts, got %q", got)
	}
	got2 := pickPackageJSONTarget(map[string]any{
		"types":  "./dist/index.d.ts",
		"import": "./dist/index.mjs",
	})
	if got2 != "dist/index.mjs" {
		t.Fatalf("expected import before types -> dist/index.mjs, got %q", got2)
	}

	// 2. TS interface extends generic (`extends_type_clause`) + class extends generic!
	p := astcore.NewParser()
	baseFF, _ := p.ParseFile("src/base.ts", []byte(`export interface BaseRepo<T> { find(id: string): T; }
export class AbstractStore<T> { save(v: T): void {} }
export interface Order { id: string; }
`))
	childFF, _ := p.ParseFile("src/order_repo.ts", []byte(`import { BaseRepo, AbstractStore, Order } from "./base";
export interface OrderRepo extends BaseRepo<Order> {}
export class SqlOrderStore extends AbstractStore<Order> {}
`))
	g := Build("", []*astcore.FileFacts{baseFF, childFF})
	if impls := g.ImplementorsOf("src/base.ts", "BaseRepo"); len(impls) != 1 || impls[0].Name != "OrderRepo" {
		t.Fatalf("expected OrderRepo extending BaseRepo<Order>, got %+v", impls)
	}
	if impls := g.ImplementorsOf("src/base.ts", "AbstractStore"); len(impls) != 1 || impls[0].Name != "SqlOrderStore" {
		t.Fatalf("expected SqlOrderStore extending AbstractStore<Order>, got %+v", impls)
	}
}

func TestWave27_PythonRelativeInitCommentsAndSubscript(t *testing.T) {
	p := astcore.NewParser()
	files := []*astcore.FileFacts{}
	add := func(rel, src string) {
		ff, err := p.ParseFile(rel, []byte(src))
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		files = append(files, ff)
	}
	add("pkg/__init__.py", "from .models import Order\n")
	add("pkg/models.py", "class Order:\n    pass\nclass BaseRepo:\n    pass\n")
	add("pkg/sub.py", "def helper():\n    return 1\n")
	add("pkg/service.py", `from . import (
    sub, # inline comment must not break bindings!
    Order,
)
from .models import BaseRepo

class OrderRepo(BaseRepo[Order]):
    def fetch(self, item: Order) -> Order:
        helper_val = sub.helper()
        return item
`)
	g := Build("", files)

	// Relative import must link BOTH pkg/sub.py AND pkg/__init__.py!
	deps := g.DirectDependencies("pkg/service.py")
	if !slices.Contains(deps, "pkg/sub.py") || !slices.Contains(deps, "pkg/__init__.py") {
		t.Fatalf("expected pkg/service.py to depend on both pkg/sub.py and pkg/__init__.py, got %v", deps)
	}
	// Subscript superclass `BaseRepo[Order]` must emit EdgeExtends to BaseRepo!
	impls := g.ImplementorsOf("pkg/models.py", "BaseRepo")
	if len(impls) != 1 || impls[0].Name != "OrderRepo" {
		t.Fatalf("expected OrderRepo extending BaseRepo[Order], got %+v", impls)
	}
	// Type annotation `item: Order` must record caller of Order!
	orderCallers := g.CallersOfSymbol("pkg/models.py", "Order")
	found := false
	for _, c := range orderCallers {
		if c.CallerFile == "pkg/service.py" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected pkg/service.py type annotation ref on Order, got %+v", orderCallers)
	}
}

func TestWave27_GoEmbeddedStructAndZeroParamArity(t *testing.T) {
	p := astcore.NewParser()
	ff, _ := p.ParseFile("pkg/store/store.go", []byte(`package store

type Runner interface {
	ExecuteJob() error
}

type BaseRunner struct{}
func (b *BaseRunner) ExecuteJob() error { return nil }

type DerivedRunner struct {
	BaseRunner
}

type WrongArityRunner struct{}
func (w *WrongArityRunner) ExecuteJob(n int) error { return nil }
`))
	g := Build("", []*astcore.FileFacts{ff})
	impls := g.ImplementorsOf("pkg/store/store.go", "Runner")
	names := make([]string, 0, len(impls))
	for _, im := range impls {
		names = append(names, im.Name)
	}
	if !slices.Contains(names, "BaseRunner") || !slices.Contains(names, "DerivedRunner") {
		t.Fatalf("expected BaseRunner and embedded DerivedRunner to implement Runner, got %v", names)
	}
	if slices.Contains(names, "WrongArityRunner") {
		t.Fatalf("expected 1-param WrongArityRunner NOT to match 0-param Runner interface, got %v", names)
	}
}

func TestWave27_CrossLangPartitionCSharpAndSCIPUpgrades(t *testing.T) {
	p := astcore.NewParser()
	// 1. Cross-language globalByLangName partition: TS call must NEVER heuristically match Go symbol!
	goFF, _ := p.ParseFile("internal/pay/unique_go.go", []byte("package pay\nfunc UniqueCrossLangSymbol() {}\n"))
	tsFF, _ := p.ParseFile("web/app.ts", []byte("export function boot() { UniqueCrossLangSymbol(); }\n"))
	g1 := Build("", []*astcore.FileFacts{goFF, tsFF})
	if callers := g1.CallersOfSymbol("internal/pay/unique_go.go", "UniqueCrossLangSymbol"); len(callers) != 0 {
		t.Fatalf("expected 0 cross-lang heuristic callers from TS to Go, got %+v", callers)
	}

	// 2. C# generic invocation (`svc.Resolve<Order>()`) & `static readonly` field indexing
	csDef, _ := p.ParseFile("src/OrderService.cs", []byte(`namespace Demo {
  public class OrderService {
    public static readonly string DefaultCurrency = "USD";
    public T Resolve<T>() { return default; }
  }
}
`))
	foundRO := false
	for _, s := range csDef.Symbols {
		if s.Name == "DefaultCurrency" {
			foundRO = true
		}
	}
	if !foundRO {
		t.Fatalf("expected C# `static readonly` field DefaultCurrency indexed, got %+v", csDef.Symbols)
	}
	csUse, _ := p.ParseFile("src/Runner.cs", []byte(`namespace Demo {
  public class Runner {
    private OrderService _svc;
    public void Go() { _svc.Resolve<int>(); }
  }
}
`))
	gCS := Build("", []*astcore.FileFacts{csDef, csUse})
	csCallers := gCS.CallersOfSymbol("src/OrderService.cs", "OrderService.Resolve")
	if len(csCallers) == 0 {
		t.Fatalf("expected C# generic invocation _svc.Resolve<int>() to link to OrderService.Resolve")
	}

	// 3. SCIP multi-caller same-file preservation + project_root prefix + post-SCIP interface propagation + stale file-only!
	tmp := t.TempDir()
	fIface := filepath.Join(tmp, "apps", "web", "src", "iface.ts")
	fImpl := filepath.Join(tmp, "apps", "web", "src", "impl.ts")
	fUse := filepath.Join(tmp, "apps", "web", "src", "use.ts")
	_ = os.MkdirAll(filepath.Dir(fIface), 0o755)
	ifaceSrc := "export interface Signer {\n  signToken(x: string): string;\n}\n"
	implSrc := "export class HmacSigner {\n  signToken(x: string): string { return x; }\n}\n"
	useSrc := "export function callerA(s: any) {\n  return s.signToken('a');\n}\nexport function callerB(s: any) {\n  return s.signToken('b');\n}\n"
	_ = os.WriteFile(fIface, []byte(ifaceSrc), 0o644)
	_ = os.WriteFile(fImpl, []byte(implSrc), 0o644)
	_ = os.WriteFile(fUse, []byte(useSrc), 0o644)

	ffIface, _ := p.ParseFile("apps/web/src/iface.ts", []byte(ifaceSrc))
	ffImpl, _ := p.ParseFile("apps/web/src/impl.ts", []byte(implSrc))
	ffUse, _ := p.ParseFile("apps/web/src/use.ts", []byte(useSrc))
	gSCIP := Build(tmp, []*astcore.FileFacts{ffIface, ffImpl, ffUse})

	// Build minimal proto3 SCIP Index with project_root = file:///<tmp>/apps/web,
	// two callers in src/use.ts (callerA L2, callerB L4) -> Signer.signToken, AND HmacSigner implements Signer!
	projURI := "file:///" + filepath.ToSlash(filepath.Join(tmp, "apps", "web"))
	rawSCIP := buildTestSCIPIndex(projURI, []testSCIPDoc{
		{
			rel: "src/iface.ts",
			occs: []testSCIPOcc{
				{line0: 0, sym: "scip-ts npm web 1.0 Signer#", roles: scipRoleDefinition},
				{line0: 1, sym: "scip-ts npm web 1.0 Signer#signToken().", roles: scipRoleDefinition},
			},
		},
		{
			rel: "src/impl.ts",
			occs: []testSCIPOcc{
				{line0: 0, sym: "scip-ts npm web 1.0 HmacSigner#", roles: scipRoleDefinition},
				{line0: 1, sym: "scip-ts npm web 1.0 HmacSigner#signToken().", roles: scipRoleDefinition},
			},
			impls: [][2]string{{"scip-ts npm web 1.0 HmacSigner#", "scip-ts npm web 1.0 Signer#"}},
		},
		{
			rel: "src/use.ts",
			occs: []testSCIPOcc{
				{line0: 1, sym: "scip-ts npm web 1.0 Signer#signToken().", roles: 0},
				{line0: 3, sym: "scip-ts npm web 1.0 Signer#signToken().", roles: 0},
			},
		},
	})

	added := gSCIP.overlaySCIPBytesWithStaleness(rawSCIP, tmp, time.Now().Add(time.Minute), false)
	if added == 0 {
		t.Fatalf("expected SCIP overlay with project_root prefix to add edges")
	}
	// Both callerA AND callerB in the same file MUST be preserved!
	useCallers := gSCIP.CallersOfSymbol("apps/web/src/iface.ts", "Signer.signToken")
	if len(useCallers) < 2 {
		t.Fatalf("expected BOTH callerA and callerB preserved in SCIP symCallers, got %+v", useCallers)
	}
	// Post-SCIP interface propagation MUST propagate callers to HmacSigner.signToken!
	implCallers := gSCIP.CallersOfSymbol("apps/web/src/impl.ts", "HmacSigner.signToken")
	if len(implCallers) < 2 {
		t.Fatalf("expected post-SCIP interface propagation to copy callers to HmacSigner.signToken, got %+v", implCallers)
	}

	// Stale SCIP (`shaMismatch = true`): MUST emit file-level EdgeImports ONLY, NOT symbol callers!
	gStale := Build(tmp, []*astcore.FileFacts{ffIface, ffImpl, ffUse})
	gStale.overlaySCIPBytesWithStaleness(rawSCIP, tmp, time.Now(), true)
	if staleCallers := gStale.CallersOfSymbol("apps/web/src/iface.ts", "Signer.signToken"); len(staleCallers) != 0 {
		t.Fatalf("expected stale SCIP NOT to emit symbol-level callers, got %+v", staleCallers)
	}
	if !slices.Contains(gStale.DirectDependencies("apps/web/src/use.ts"), "apps/web/src/iface.ts") {
		t.Fatalf("expected stale SCIP to still emit file-level EdgeImports")
	}
	_ = model.ConfCompiler
}

type testSCIPOcc struct {
	line0 int32
	sym   string
	roles int32
}

type testSCIPDoc struct {
	rel   string
	occs  []testSCIPOcc
	impls [][2]string
}

func w27AppendProtoBytes(dst []byte, fieldNum uint64, payload []byte) []byte {
	dst = binary.AppendUvarint(dst, (fieldNum<<3)|2)
	dst = binary.AppendUvarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

func w27AppendProtoVarint(dst []byte, fieldNum uint64, val uint64) []byte {
	dst = binary.AppendUvarint(dst, (fieldNum<<3)|0)
	return binary.AppendUvarint(dst, val)
}

func buildTestSCIPIndex(projectRoot string, docs []testSCIPDoc) []byte {
	var out []byte
	if projectRoot != "" {
		var meta []byte
		meta = w27AppendProtoBytes(meta, 3, []byte(projectRoot))
		out = w27AppendProtoBytes(out, 1, meta)
	}
	for _, d := range docs {
		var db []byte
		db = w27AppendProtoBytes(db, 1, []byte(d.rel))
		for _, o := range d.occs {
			var ob []byte
			var rng []byte
			rng = binary.AppendUvarint(rng, uint64(o.line0))
			rng = binary.AppendUvarint(rng, 0)
			rng = binary.AppendUvarint(rng, 4)
			ob = w27AppendProtoBytes(ob, 1, rng)
			ob = w27AppendProtoBytes(ob, 2, []byte(o.sym))
			if o.roles != 0 {
				ob = w27AppendProtoVarint(ob, 3, uint64(o.roles))
			}
			db = w27AppendProtoBytes(db, 2, ob)
		}
		for _, im := range d.impls {
			var relB []byte
			relB = w27AppendProtoBytes(relB, 1, []byte(im[1]))
			relB = w27AppendProtoVarint(relB, 3, 1)
			var symInfo []byte
			symInfo = w27AppendProtoBytes(symInfo, 1, []byte(im[0]))
			symInfo = w27AppendProtoBytes(symInfo, 4, relB)
			db = w27AppendProtoBytes(db, 3, symInfo)
		}
		out = w27AppendProtoBytes(out, 2, db)
	}
	return out
}
