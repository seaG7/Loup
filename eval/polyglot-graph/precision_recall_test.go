package polyglotgraph

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

type prMetrics struct {
	tp, fp, fn int
}

func (m *prMetrics) add(got, want []string) {
	gotSet := make(map[string]bool, len(got))
	for _, g := range got {
		gotSet[filepath.ToSlash(g)] = true
	}
	wantSet := make(map[string]bool, len(want))
	for _, w := range want {
		wantSet[filepath.ToSlash(w)] = true
	}
	for g := range gotSet {
		if wantSet[g] {
			m.tp++
		} else {
			m.fp++
		}
	}
	for w := range wantSet {
		if !gotSet[w] {
			m.fn++
		}
	}
}

func (m prMetrics) precision() float64 {
	if m.tp+m.fp == 0 {
		return 1.0
	}
	return float64(m.tp) / float64(m.tp+m.fp)
}

func (m prMetrics) recall() float64 {
	if m.tp+m.fn == 0 {
		return 1.0
	}
	return float64(m.tp) / float64(m.tp+m.fn)
}

func (m prMetrics) f1() float64 {
	p, r := m.precision(), m.recall()
	if p+r == 0 {
		return 0
	}
	return 2 * p * r / (p + r)
}

func (m prMetrics) String() string {
	return fmt.Sprintf("P=%.2f R=%.2f F1=%.2f (tp=%d fp=%d fn=%d)", m.precision(), m.recall(), m.f1(), m.tp, m.fp, m.fn)
}

type stackEvalResult struct {
	name     string
	enforced bool
	callers  prMetrics
	blast    prMetrics
	paired   prMetrics
}

func callerFiles(refs []graph.SymbolCaller) []string {
	seen := make(map[string]bool, len(refs))
	var out []string
	for _, r := range refs {
		if !seen[r.CallerFile] {
			seen[r.CallerFile] = true
			out = append(out, r.CallerFile)
		}
	}
	slices.Sort(out)
	return out
}

func assertNoTestFilesInBlast(t *testing.T, label string, blast []string) []string {
	t.Helper()
	for _, p := range blast {
		if astcore.IsTestFile(p) {
			t.Errorf("%s: SymbolBlastRadius leaked test file %q (got %v)", label, p, blast)
		}
	}
	return blast
}

// TestEvalWave4_PolyglotGraphPrecisionRecall measures honest Precision/Recall/F1 across all 4 Tier-1 stacks
// (Go, TS/JS, Python, C#/Unity) for CallersOfSymbol, SymbolBlastRadius, and FindPairedTests,
// including negative anti-noise queries (`want: []`).
// Strict Wave 4 Exit Gate thresholds:
//   - CallersOfSymbol:   P >= 0.90, R >= 0.85
//   - SymbolBlastRadius: P >= 0.90, R >= 0.85 (0 test files, 0 barrel/using explosions)
//   - FindPairedTests:   P >= 0.85, R >= 0.90
func TestEvalWave4_PolyglotGraphPrecisionRecall(t *testing.T) {
	results := []stackEvalResult{
		evalGoStack(t),
		evalTSStack(t),
		evalPythonStack(t),
		evalCSharpUnityStack(t),
	}

	var sb strings.Builder
	sb.WriteString("\n=== Wave 4 Polyglot Graph Precision / Recall / F1 ===\n")
	for _, r := range results {
		tag := "baseline"
		if r.enforced {
			tag = "GATED"
		}
		fmt.Fprintf(&sb, "  %-9s [%s] | Callers: %s | Blast: %s | PairedTests: %s\n",
			r.name, tag, r.callers, r.blast, r.paired)
	}
	t.Log(sb.String())

	for _, r := range results {
		if r.callers.tp+r.callers.fn == 0 || r.blast.tp+r.blast.fn == 0 || r.paired.tp+r.paired.fn == 0 {
			t.Fatalf("stack %s has empty ground truth", r.name)
		}
		if !r.enforced {
			continue
		}
		if r.callers.precision() < 0.90 || r.callers.recall() < 0.85 {
			t.Errorf("%s CallersOfSymbol failed Wave 4 Exit Gate (want P>=0.90 R>=0.85): %s", r.name, r.callers)
		}
		if r.blast.precision() < 0.90 || r.blast.recall() < 0.85 {
			t.Errorf("%s SymbolBlastRadius failed Wave 4 Exit Gate (want P>=0.90 R>=0.85): %s", r.name, r.blast)
		}
		if r.paired.precision() < 0.85 || r.paired.recall() < 0.90 {
			t.Errorf("%s FindPairedTests failed Wave 4 Exit Gate (want P>=0.85 R>=0.90): %s", r.name, r.paired)
		}
	}
}

func evalGoStack(t *testing.T) stackEvalResult {
	t.Helper()
	root := t.TempDir()
	fixtures := map[string]string{
		"go.mod": "module example.com/shop\n\ngo 1.24\n",
		"internal/store/store.go": `package store

type Order struct {
	ID    string
	Total int
}

type OrderStore interface {
	SaveOrder(o Order) error
	LoadOrder(id string) (Order, error)
}

type Repo[T any] struct {
	items map[string]T
}

func (r *Repo[T]) FindByID(id string) (T, bool) {
	v, ok := r.items[id]
	return v, ok
}
`,
		"internal/store/pg.go": `package store

type PgStore struct{}

func (p *PgStore) SaveOrder(o Order) error { return nil }
func (p *PgStore) LoadOrder(id string) (Order, error) { return Order{ID: id}, nil }
`,
		"internal/store/mem.go": `package store

type MemStore struct{}

func (m *MemStore) SaveOrder(o Order) error { return nil }
func (m *MemStore) LoadOrder(id string) (Order, error) { return Order{ID: id}, nil }
`,
		// Unrelated sibling in `package store` + common 1-method Closer decoy (anti-noise!)
		"internal/store/metrics.go": `package store

type MetricsSink struct{}

func (m *MetricsSink) Close() error { return nil }
func RecordStoreHit(n int) int { return n + 1 }
`,
		"internal/billing/tax.go": `package billing

func ComputeTax(cents int) int {
	return cents * 10 / 100
}
`,
		"internal/billing/discount.go": `package billing

func ApplyDiscount(cents int) int {
	return cents - 50
}
`,
		"internal/billing/currency.go": `package billing

func FormatUSD(cents int) string {
	return "$"
}
`,
		"internal/billing/invoice.go": `package billing

import "example.com/shop/internal/store"

type InvoiceService struct {
	repo  *store.Repo[store.Order]
	store store.OrderStore
}

func (s *InvoiceService) Checkout(id string) error {
	ord, _ := s.repo.FindByID(id)
	ord.Total += ComputeTax(ord.Total)
	return s.store.SaveOrder(ord)
}
`,
		"internal/api/handler.go": `package api

import "example.com/shop/internal/billing"

type Closer interface {
	Close() error
}

func Shutdown(c Closer) error { return c.Close() }

func HandleCheckout(svc *billing.InvoiceService, id string) error {
	return svc.Checkout(id)
}
`,
		// Large package with 7 test files (anti-noise check for FindPairedTests!)
		"internal/billing/tax_test.go":      "package billing\nimport \"testing\"\nfunc TestComputeTax(t *testing.T) { _ = ComputeTax(100) }\n",
		"internal/billing/discount_test.go": "package billing\nimport \"testing\"\nfunc TestApplyDiscount(t *testing.T) { _ = ApplyDiscount(100) }\n",
		"internal/billing/currency_test.go": "package billing\nimport \"testing\"\nfunc TestFormatUSD(t *testing.T) { _ = FormatUSD(100) }\n",
		"internal/billing/invoice_test.go":  "package billing\nimport \"testing\"\nfunc TestInvoiceCheckout(t *testing.T) { var s InvoiceService; _ = s.Checkout(\"1\") }\n",
		"internal/billing/misc1_test.go":    "package billing\nimport \"testing\"\nfunc TestMisc1(t *testing.T) {}\n",
		"internal/billing/misc2_test.go":    "package billing\nimport \"testing\"\nfunc TestMisc2(t *testing.T) {}\n",
		"internal/billing/misc3_test.go":    "package billing\nimport \"testing\"\nfunc TestMisc3(t *testing.T) {}\n",
	}
	var rels []string
	for rel, body := range fixtures {
		writeFixture(t, root, rel, body)
		if strings.HasSuffix(rel, ".go") {
			rels = append(rels, rel)
		}
	}
	slices.Sort(rels)
	files, g := buildRepoGraph(t, root, rels)

	res := stackEvalResult{name: "Go", enforced: true}
	// 1. Callers of generic method Repo[T].FindByID
	res.callers.add(callerFiles(g.CallersOfSymbol("internal/store/store.go", "FindByID")), []string{"internal/billing/invoice.go"})
	// 2. Callers of interface method OrderStore.SaveOrder AND structural impl PgStore.SaveOrder
	res.callers.add(callerFiles(g.CallersOfSymbol("internal/store/store.go", "SaveOrder")), []string{"internal/billing/invoice.go"})
	res.callers.add(callerFiles(g.CallersOfSymbol("internal/store/pg.go", "SaveOrder")), []string{"internal/billing/invoice.go"})
	// 3. Callers of InvoiceService.Checkout & ComputeTax
	res.callers.add(callerFiles(g.CallersOfSymbol("internal/billing/invoice.go", "Checkout")), []string{"internal/api/handler.go", "internal/billing/invoice_test.go"})
	res.callers.add(callerFiles(g.CallersOfSymbol("internal/billing/tax.go", "ComputeTax")), []string{"internal/billing/invoice.go", "internal/billing/tax_test.go"})
	// 4. Negative anti-noise: unrelated RecordStoreHit & 1-method generic Closer `MetricsSink.Close` must have 0 callers
	res.callers.add(callerFiles(g.CallersOfSymbol("internal/store/metrics.go", "RecordStoreHit")), nil)
	res.callers.add(callerFiles(g.CallersOfSymbol("internal/store/metrics.go", "Close")), nil)

	// Blast radius: ComputeTax -> invoice.go -> handler.go (NOT discount.go / currency.go)
	res.blast.add(assertNoTestFilesInBlast(t, "Go/tax", g.SymbolBlastRadius([]string{"internal/billing/tax.go"}, 2)),
		[]string{"internal/billing/invoice.go", "internal/api/handler.go"})
	// Blast radius: store.go (Order + OrderStore + Repo) -> pg.go, mem.go, invoice.go, handler.go (NOT metrics.go!)
	res.blast.add(assertNoTestFilesInBlast(t, "Go/store", g.SymbolBlastRadius([]string{"internal/store/store.go"}, 2)),
		[]string{"internal/store/pg.go", "internal/store/mem.go", "internal/billing/invoice.go", "internal/api/handler.go"})
	// Negative anti-noise: unused metrics.go has 0 blast
	res.blast.add(assertNoTestFilesInBlast(t, "Go/metrics", g.SymbolBlastRadius([]string{"internal/store/metrics.go"}, 1)), nil)

	// Paired tests in 7-test-file package: editing tax.go MUST pair tax_test.go (NOT misc1/2/3/discount/currency!)
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"internal/billing/tax.go"}), []string{"internal/billing/tax_test.go"})
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"internal/billing/discount.go"}), []string{"internal/billing/discount_test.go"})
	return res
}

func evalTSStack(t *testing.T) stackEvalResult {
	t.Helper()
	root := t.TempDir()
	fixtures := map[string]string{
		"package.json":  `{"name":"web-mono","workspaces":["packages/*"]}`,
		"tsconfig.json": `{"compilerOptions":{"baseUrl":".","paths":{"@/*":["./src/*"]}}}`,
		// 10-component barrel (anti-noise barrel explosion test!)
		"src/ui/Button.tsx":  "export function Button() { return <button />; }\n",
		"src/ui/Modal.tsx":   "export function Modal() { return <div />; }\n",
		"src/ui/Input.tsx":   "export function Input() { return <input />; }\n",
		"src/ui/Table.tsx":   "export function Table() { return <table />; }\n",
		"src/ui/Badge.tsx":   "export function Badge() { return <span />; }\n",
		"src/ui/Tabs.tsx":    "export function Tabs() { return <div />; }\n",
		"src/ui/Alert.tsx":   "export function Alert() { return <div />; }\n",
		"src/ui/Card.tsx":    "export function Card() { return <section />; }\n",
		"src/ui/Avatar.tsx":  "export function Avatar() { return <img />; }\n",
		"src/ui/Tooltip.tsx": "export function Tooltip() { return <div />; }\n",
		"src/ui/index.ts": `export { Button } from "./Button";
export { Modal } from "./Modal";
export { Input } from "./Input";
export { Table } from "./Table";
export { Badge } from "./Badge";
export { Tabs } from "./Tabs";
export { Alert } from "./Alert";
export { Card } from "./Card";
export { Avatar } from "./Avatar";
export { Tooltip } from "./Tooltip";
`,
		// 2-step barrel + export * as ns + export default
		"src/pricing/calc.ts": `export function formatPrice(cents: number): string { return "$" + cents; }
export default function computeTotal(items: number[]): number { return items.reduce((a, b) => a + b, 0); }
`,
		"src/pricing/barrel.ts": `import { formatPrice } from "./calc";
export { formatPrice };
export * as calcNS from "./calc";
`,
		"src/pages/CheckoutPage.tsx": `import { Button } from "@/ui";
import computeOrderTotal from "@/pricing/calc";
import { formatPrice, calcNS } from "@/pricing/barrel";

export function CheckoutPage(prices: number[]) {
  const labels = prices.map(formatPrice);
  const sum = computeOrderTotal(prices);
  const direct = calcNS.formatPrice(sum);
  return <Button />;
}
`,
		// Unrelated consumers importing ONLY Modal/Table/Badge from the 10-component barrel (MUST NOT appear in Button blast!)
		"src/pages/SettingsPage.tsx": `import { Modal } from "@/ui";
export function SettingsPage() { return <Modal />; }
`,
		"src/pages/ReportPage.tsx": `import { Table, Badge } from "@/ui";
export function ReportPage() { return <><Table /><Badge /></>; }
`,
		// Workspace package pointing to dist/ that maps back to src/
		"packages/shared/package.json": `{"name":"@acme/shared","main":"./dist/index.js"}`,
		"packages/shared/src/index.ts": `export function slugify(s: string): string { return s.toLowerCase(); }\n`,
		"src/util/link.ts":             `import { slugify } from "@acme/shared";\nexport function makeLink(t: string) { return "/" + slugify(t); }\n`,
		// CJS require()
		"src/legacy/hash.js":   "function quickHash(s) { return s.length; }\nmodule.exports = { quickHash };\n",
		"src/legacy/runner.js": "const { quickHash } = require('./hash');\nfunction runHash(x) { return quickHash(x); }\nmodule.exports = { runHash };\n",
		// Tests (including barrel-importing test!)
		"src/pricing/calc.test.ts":   "import { formatPrice } from './calc';\ntest('fmt', () => { expect(formatPrice(10)).toBe('$10'); });\n",
		"src/ui/Button.test.tsx":     "import { Button } from './Button';\ntest('btn', () => { expect(Button()).toBeTruthy(); });\n",
		"src/pages/Settings.test.ts": "import { SettingsPage } from './SettingsPage';\ntest('set', () => { expect(SettingsPage()).toBeTruthy(); });\n",
		"src/pages/BarrelBtn.test.tsx": "import { Button } from '@/ui';\ntest('barrel btn', () => { expect(Button()).toBeTruthy(); });\n",
	}
	var rels []string
	for rel, body := range fixtures {
		writeFixture(t, root, rel, body)
		ext := filepath.Ext(rel)
		if ext == ".ts" || ext == ".tsx" || ext == ".js" {
			rels = append(rels, rel)
		}
	}
	slices.Sort(rels)
	files, g := buildRepoGraph(t, root, rels)

	res := stackEvalResult{name: "TS/JS", enforced: true}
	// 1. Callback value-ref (`prices.map(formatPrice)`) + 2-step barrel + `calcNS.formatPrice`
	res.callers.add(callerFiles(g.CallersOfSymbol("src/pricing/calc.ts", "formatPrice")), []string{"src/pages/CheckoutPage.tsx", "src/pricing/calc.test.ts"})
	// 2. Default export renamed import (`import computeOrderTotal from "@/pricing/calc"`)
	res.callers.add(callerFiles(g.CallersOfSymbol("src/pricing/calc.ts", "computeTotal")), []string{"src/pages/CheckoutPage.tsx"})
	// 3. Workspace dist/ -> src/ fallback
	res.callers.add(callerFiles(g.CallersOfSymbol("packages/shared/src/index.ts", "slugify")), []string{"src/util/link.ts"})
	// 4. CJS require()
	res.callers.add(callerFiles(g.CallersOfSymbol("src/legacy/hash.js", "quickHash")), []string{"src/legacy/runner.js"})
	// 5. Negative anti-noise: unused Tooltip exported through 10-component barrel must have 0 callers
	res.callers.add(callerFiles(g.CallersOfSymbol("src/ui/Tooltip.tsx", "Tooltip")), nil)

	// Barrel explosion anti-noise: Button.tsx -> ui/index.ts -> CheckoutPage.tsx ONLY (NOT SettingsPage / ReportPage / test files!)
	res.blast.add(assertNoTestFilesInBlast(t, "TS/Button", g.SymbolBlastRadius([]string{"src/ui/Button.tsx"}, 2)),
		[]string{"src/ui/index.ts", "src/pages/CheckoutPage.tsx"})
	// Negative anti-noise: Tooltip.tsx -> ui/index.ts ONLY (0 unrelated barrel consumers!)
	res.blast.add(assertNoTestFilesInBlast(t, "TS/Tooltip", g.SymbolBlastRadius([]string{"src/ui/Tooltip.tsx"}, 2)),
		[]string{"src/ui/index.ts"})
	// Workspace dist/ -> src/ blast
	res.blast.add(assertNoTestFilesInBlast(t, "TS/shared", g.SymbolBlastRadius([]string{"packages/shared/src/index.ts"}, 1)),
		[]string{"src/util/link.ts"})

	// Paired tests (including non-trivial barrel-importing test!)
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"src/pricing/calc.ts"}), []string{"src/pricing/calc.test.ts"})
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"src/ui/Button.tsx"}), []string{"src/ui/Button.test.tsx", "src/pages/BarrelBtn.test.tsx"})
	return res
}

func evalPythonStack(t *testing.T) stackEvalResult {
	t.Helper()
	root := t.TempDir()
	fixtures := map[string]string{
		"services/api/pyproject.toml": `[project]
name = "api-svc"
[tool.setuptools.packages.find]
where = ["src"]
`,
		"services/api/src/core/__init__.py": `from .auth import TokenVerifier, get_current_user
from .decoy import unrelated_helper
__all__ = ["TokenVerifier", "get_current_user", "unrelated_helper"]
`,
		"services/api/src/core/auth.py": `class TokenVerifier:
    def verify(self, token: str) -> bool:
        return len(token) > 0

def get_current_user(token: str) -> str:
    return token
`,
		"services/api/src/core/models.py": `class OrderDTO:
    id: str
`,
		"services/api/src/core/crypto.py": `def sign_payload(raw: str) -> str:
    return raw
`,
		"services/api/src/core/billing.py": `class BillingService:
    def charge_card(self, amount: int) -> bool:
        return amount > 0
`,
		"services/api/src/core/decoy.py": `def unrelated_helper(x: int) -> int:
    return x + 1
`,
		"services/api/src/core/unused.py": `def dead_util(x: int) -> int:
    return x * 2
`,
		// FastAPI Depends(get_current_user) value-ref + TYPE_CHECKING import + intra-file varTypes
		"services/api/src/routes/orders.py": `from typing import TYPE_CHECKING
from core import auth, TokenVerifier, get_current_user
from core.billing import BillingService

if TYPE_CHECKING:
    from core.models import OrderDTO

def Depends(fn):
    return fn

def create_order(user=Depends(get_current_user)):
    v = TokenVerifier()
    ok = v.verify("tok")
    svc = BillingService()
    return ok and svc.charge_card(100)
`,
		// Imports unrelated_helper THROUGH `core/__init__.py` barrel (real Python barrel explosion anti-noise test!)
		"services/api/src/routes/health.py": `from core import unrelated_helper

def ping() -> int:
    return unrelated_helper(1)
`,
		"services/api/src/routes/webhooks.py": `import core.crypto

def handle_hook(body: str) -> str:
    return core.crypto.sign_payload(body)
`,
		// Tests
		"services/api/tests/test_auth.py": `from core.auth import TokenVerifier

def test_verify():
    assert TokenVerifier().verify("abc")
`,
		"services/api/tests/test_billing.py": `from core.billing import BillingService

def test_charge():
    assert BillingService().charge_card(10)
`,
		"services/api/tests/test_decoy.py": `from core.decoy import unrelated_helper

def test_decoy():
    assert unrelated_helper(1) == 2
`,
	}
	var rels []string
	for rel, body := range fixtures {
		writeFixture(t, root, rel, body)
		if strings.HasSuffix(rel, ".py") {
			rels = append(rels, rel)
		}
	}
	slices.Sort(rels)
	files, g := buildRepoGraph(t, root, rels)

	// Verify `if TYPE_CHECKING:` emitted EdgeTypeImports on orders.py -> models.py
	if oid, ok := g.FileNodeID("services/api/src/routes/orders.py"); ok {
		hasTypeEdge := false
		for _, e := range g.OutEdges(oid, model.EdgeTypeImports) {
			if g.Nodes[e.To].File == "services/api/src/core/models.py" {
				hasTypeEdge = true
				break
			}
		}
		if !hasTypeEdge {
			t.Errorf("Python: expected model.EdgeTypeImports from orders.py -> models.py under `if TYPE_CHECKING:`")
		}
	}

	res := stackEvalResult{name: "Python", enforced: true}
	// 1. FastAPI Depends(get_current_user) value-ref via __init__.py re-export
	res.callers.add(callerFiles(g.CallersOfSymbol("services/api/src/core/auth.py", "get_current_user")), []string{"services/api/src/routes/orders.py"})
	// 2. TokenVerifier.verify via intra-file varTypes (`v = TokenVerifier(); v.verify(...)`)
	res.callers.add(callerFiles(g.CallersOfSymbol("services/api/src/core/auth.py", "verify")), []string{"services/api/src/routes/orders.py", "services/api/tests/test_auth.py"})
	// 3. Intra-file varTypes (`svc = BillingService(); svc.charge_card(100)`)
	res.callers.add(callerFiles(g.CallersOfSymbol("services/api/src/core/billing.py", "charge_card")), []string{"services/api/src/routes/orders.py", "services/api/tests/test_billing.py"})
	// 4. `import core.crypto` dotted module call
	res.callers.add(callerFiles(g.CallersOfSymbol("services/api/src/core/crypto.py", "sign_payload")), []string{"services/api/src/routes/webhooks.py"})
	// 5. Negative anti-noise: unused dead_util must have 0 callers
	res.callers.add(callerFiles(g.CallersOfSymbol("services/api/src/core/unused.py", "dead_util")), nil)

	// Blast radius: auth.py -> __init__.py + orders.py ONLY (NOT health.py which ALSO imports from core/__init__.py!)
	res.blast.add(assertNoTestFilesInBlast(t, "Py/auth", g.SymbolBlastRadius([]string{"services/api/src/core/auth.py"}, 2)),
		[]string{"services/api/src/core/__init__.py", "services/api/src/routes/orders.py"})
	// Blast radius: crypto.py -> webhooks.py ONLY
	res.blast.add(assertNoTestFilesInBlast(t, "Py/crypto", g.SymbolBlastRadius([]string{"services/api/src/core/crypto.py"}, 1)),
		[]string{"services/api/src/routes/webhooks.py"})
	// Negative anti-noise: unused.py has 0 blast
	res.blast.add(assertNoTestFilesInBlast(t, "Py/unused", g.SymbolBlastRadius([]string{"services/api/src/core/unused.py"}, 1)), nil)

	// Paired tests
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"services/api/src/core/auth.py"}), []string{"services/api/tests/test_auth.py"})
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"services/api/src/core/billing.py"}), []string{"services/api/tests/test_billing.py"})
	return res
}

func evalCSharpUnityStack(t *testing.T) stackEvalResult {
	t.Helper()
	root := t.TempDir()
	fixtures := map[string]string{
		"ProjectSettings/ProjectVersion.txt": "m_EditorVersion: 6000.0.1f1\n",
		// Core assembly with GUID
		"Assets/Scripts/Core/Game.Core.asmdef":      `{"name":"Game.Core","references":[]}`,
		"Assets/Scripts/Core/Game.Core.asmdef.meta": "fileFormatVersion: 2\nguid: 11111111111111111111111111111111\n",
		"Assets/Scripts/Core/HealthConfig.cs": `namespace Game.Core {
    public enum DamageKind { Physical, Fire }
    public class SyncTagAttribute : System.Attribute {}
    public class HealthConfig {
        public const int MaxHP = 100;
        public static int ClampHP(int v) => v < 0 ? 0 : v;
    }
}
`,
		// Gameplay assembly referencing Game.Core via GUID: + global using + .asmref subfolder
		"Assets/Scripts/Gameplay/Game.Gameplay.asmdef": `{"name":"Game.Gameplay","references":["GUID:11111111111111111111111111111111"]}`,
		"Assets/Scripts/Gameplay/GlobalUsings.cs":      "global using Game.Core;\n",
		"Assets/Scripts/Gameplay/PlayerController.Move.cs": `namespace Game.Gameplay {
    [SyncTag]
    public partial class PlayerController {
        public void ApplyDamage(int dmg) {
            var kind = DamageKind.Fire;
            int hp = HealthConfig.ClampHP(HealthConfig.MaxHP - dmg);
            SyncHealth(hp);
        }
    }
}
`,
		"Assets/Scripts/Gameplay/PlayerController.Net.cs": `namespace Game.Gameplay {
    public partial class PlayerController {
        public void SyncHealth(int hp) {}
    }
}
`,
		// .asmref referencing Game.Gameplay + parent namespace implicit lookup (no explicit `using Game.Gameplay;`) + `is` + `typeof`
		"Assets/Scripts/Gameplay/Actions/Combat.asmref": `{"reference":"Game.Gameplay"}`,
		"Assets/Scripts/Gameplay/Actions/CombatResolver.cs": `using HC = Game.Core.HealthConfig;
namespace Game.Gameplay.Actions {
    public class CombatResolver {
        public void Hit(object target) {
            var t = typeof(HC);
            if (target is PlayerController pc) {
                pc.ApplyDamage(10);
            }
        }
    }
}
`,
		// UI Toolkit `.uxml` + `.uss` referencing custom C# HealthBarView
		"Assets/UI/Hud.uss":  `.hud-bar { width: 100%; }` + "\n",
		"Assets/UI/Hud.uxml": `<ui:UXML xmlns:ui="UnityEngine.UIElements"><Style src="Hud.uss" /><HealthBarView name="hp" /></ui:UXML>` + "\n",
		"Assets/Scripts/Gameplay/HealthBarView.cs": `namespace Game.Gameplay {
    public class HealthBarView {
        public void Refresh() {}
    }
}
`,
		// Unrelated file in same namespace `Game.Gameplay` (anti-noise C# using fan-out check!)
		"Assets/Scripts/Gameplay/AudioCue.cs": `using Game.Core;
namespace Game.Gameplay {
    public class AudioCue {
        public void Play() {}
    }
}
`,
		// Unreachable sibling assembly with same class name `HealthConfig` (MUST NOT receive edges from Gameplay!)
		"Assets/Scripts/Sandbox/Game.Sandbox.asmdef": `{"name":"Game.Sandbox","references":[]}`,
		"Assets/Scripts/Sandbox/HealthConfig.cs": `namespace Game.Core {
    public class HealthConfig {
        public static int ClampHP(int v) => v;
    }
}
`,
		// Tests
		"Assets/Tests/Game.Tests.asmdef": `{"name":"Game.Tests","references":["Game.Core","Game.Gameplay"]}`,
		"Assets/Tests/HealthConfigTests.cs": `using Game.Core;
namespace Game.Tests {
    public class HealthConfigTests {
        public void ClampsNegative() { var r = HealthConfig.ClampHP(-5); }
    }
}
`,
		"Assets/Tests/PlayerControllerTests.cs": `using Game.Gameplay;
namespace Game.Tests {
    public class PlayerControllerTests {
        public void AppliesDamage() { var p = new PlayerController(); p.ApplyDamage(5); }
    }
}
`,
	}
	var rels []string
	for rel, body := range fixtures {
		writeFixture(t, root, rel, body)
		ext := filepath.Ext(rel)
		if ext == ".cs" || ext == ".uxml" || ext == ".uss" {
			rels = append(rels, rel)
		}
	}
	slices.Sort(rels)
	files, g := buildRepoGraph(t, root, rels)

	// Verify `.asmref` resolves domain to `Game.Gameplay` and `.uxml` links both `Hud.uss` and `HealthBarView.cs`!
	if dom := g.FileDomain("Assets/Scripts/Gameplay/Actions/CombatResolver.cs"); dom != "Game.Gameplay" {
		t.Errorf("expected .asmref domain Game.Gameplay, got %q", dom)
	}
	if br := g.BlastRadius([]string{"Assets/UI/Hud.uss"}, 1); !slices.Contains(br, "Assets/UI/Hud.uxml") {
		t.Errorf("expected Hud.uxml -> Hud.uss edge in BlastRadius, got %v", br)
	}
	if cs := callerFiles(g.CallersOfSymbol("Assets/Scripts/Gameplay/HealthBarView.cs", "HealthBarView")); !slices.Contains(cs, "Assets/UI/Hud.uxml") {
		t.Errorf("expected Hud.uxml custom tag <HealthBarView/> to resolve caller of HealthBarView, got %v", cs)
	}

	res := stackEvalResult{name: "C#/Unity", enforced: true}
	// 1. Callers of HealthConfig.ClampHP via GUID: asmdef + global using (must NOT hit Sandbox/HealthConfig.cs!)
	res.callers.add(callerFiles(g.CallersOfSymbol("Assets/Scripts/Core/HealthConfig.cs", "ClampHP")),
		[]string{"Assets/Scripts/Gameplay/PlayerController.Move.cs", "Assets/Tests/HealthConfigTests.cs"})
	// 2. Callers of SyncTagAttribute via `[SyncTag]` attribute!
	res.callers.add(callerFiles(g.CallersOfSymbol("Assets/Scripts/Core/HealthConfig.cs", "SyncTagAttribute")),
		[]string{"Assets/Scripts/Gameplay/PlayerController.Move.cs"})
	// 3. Partial class cross-file call (Move.cs -> SyncHealth in Net.cs)
	res.callers.add(callerFiles(g.CallersOfSymbol("Assets/Scripts/Gameplay/PlayerController.Net.cs", "SyncHealth")),
		[]string{"Assets/Scripts/Gameplay/PlayerController.Move.cs"})
	// 4. Parent-namespace lookup + `is PlayerController` + `pc.ApplyDamage(10)`
	res.callers.add(callerFiles(g.CallersOfSymbol("Assets/Scripts/Gameplay/PlayerController.Move.cs", "ApplyDamage")),
		[]string{"Assets/Scripts/Gameplay/Actions/CombatResolver.cs", "Assets/Tests/PlayerControllerTests.cs"})
	// 5. Negative anti-noise: unreachable Sandbox/HealthConfig.cs MUST have 0 callers & 0 blast!
	res.callers.add(callerFiles(g.CallersOfSymbol("Assets/Scripts/Sandbox/HealthConfig.cs", "ClampHP")), nil)

	// Blast radius: HealthConfig.cs -> PlayerController.Move.cs + CombatResolver.cs (NOT AudioCue.cs, NOT Sandbox!)
	res.blast.add(assertNoTestFilesInBlast(t, "CS/HealthConfig", g.SymbolBlastRadius([]string{"Assets/Scripts/Core/HealthConfig.cs"}, 2)),
		[]string{"Assets/Scripts/Gameplay/PlayerController.Move.cs", "Assets/Scripts/Gameplay/Actions/CombatResolver.cs"})
	// Blast radius: Net.cs -> Move.cs -> CombatResolver.cs (NOT AudioCue.cs!)
	res.blast.add(assertNoTestFilesInBlast(t, "CS/Net", g.SymbolBlastRadius([]string{"Assets/Scripts/Gameplay/PlayerController.Net.cs"}, 2)),
		[]string{"Assets/Scripts/Gameplay/PlayerController.Move.cs", "Assets/Scripts/Gameplay/Actions/CombatResolver.cs"})
	// Negative anti-noise: Sandbox/HealthConfig.cs MUST NOT leak to Gameplay!
	res.blast.add(assertNoTestFilesInBlast(t, "CS/Sandbox", g.SymbolBlastRadius([]string{"Assets/Scripts/Sandbox/HealthConfig.cs"}, 1)), nil)

	// Paired tests
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"Assets/Scripts/Core/HealthConfig.cs"}), []string{"Assets/Tests/HealthConfigTests.cs"})
	res.paired.add(graph.FindPairedTests(g, files, rels, []string{"Assets/Scripts/Gameplay/PlayerController.Move.cs"}), []string{"Assets/Tests/PlayerControllerTests.cs"})
	return res
}

// TestEvalWave4_MixedMonorepoTopology exercises a mixed Unity + Go + .NET monorepo.
func TestEvalWave4_MixedMonorepoTopology(t *testing.T) {
	root := t.TempDir()
	fixtures := map[string]string{
		"client/ProjectSettings/ProjectVersion.txt":           "m_EditorVersion: 6000.0.1f1\n",
		"client/Assets/Scripts/Net/Client.Net.asmdef":         `{"name":"Client.Net","references":[]}`,
		"client/Assets/Scripts/Net/NetClient.cs":              "namespace Client.Net { public class NetClient { public void Send() {} } }\n",
		"client/Assets/Tests/NetClientTests.cs":               "namespace Client.Tests { public class NetClientTests { public void TestSend() {} } }\n",
		"server/go.mod":                                       "module example.com/game/server\n\ngo 1.24\n",
		"server/match/match.go":                               "package match\nfunc Join(id string) bool { return id != \"\" }\n",
		"server/match/match_test.go":                          "package match\nimport \"testing\"\nfunc TestJoin(t *testing.T) { if !Join(\"1\") { t.Fatal() } }\n",
		"tools/sim/Sim.csproj":                                "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>\n",
		"tools/sim/Engine.cs":                                 "namespace Sim { public class Engine { public int Step() => 1; } }\n",
		"tools/sim/EngineTests.cs":                            "namespace Sim { public class EngineTests { public void TestStep() {} } }\n",
	}
	var rels []string
	for rel, body := range fixtures {
		writeFixture(t, root, rel, body)
		ext := filepath.Ext(rel)
		if ext == ".go" || ext == ".cs" {
			rels = append(rels, rel)
		}
	}
	slices.Sort(rels)
	_, g := buildRepoGraph(t, root, rels)

	if dom := g.FileDomain("client/Assets/Scripts/Net/NetClient.cs"); dom != "Client.Net" {
		t.Fatalf("expected asmdef domain Client.Net for Unity client unit, got %q", dom)
	}
	if dom := g.FileDomain("server/match/match.go"); dom != "server/match" {
		t.Fatalf("expected per-unit domain server/match for Go server unit, got %q", dom)
	}
	// Unity C# test must NOT emit `dotnet test`, while Go server emits Dir="server" and .NET emits Dir="tools/sim"
	cmds := graph.InferTestCommandSpecs(root, []string{
		"client/Assets/Tests/NetClientTests.cs",
		"server/match/match_test.go",
		"tools/sim/EngineTests.cs",
	})
	hasGoServer := false
	hasDotnetSim := false
	for _, c := range cmds {
		if c.Bin == "go" && c.Dir == "server" {
			hasGoServer = true
		}
		if c.Bin == "dotnet" {
			if c.Dir != "tools/sim" {
				t.Errorf("expected dotnet test Dir=tools/sim in mixed monorepo, got %+v", c)
			}
			hasDotnetSim = true
			if strings.Contains(strings.Join(c.Args, " "), "NetClientTests") {
				t.Errorf("Unity test NetClientTests leaked into dotnet test: %+v", c)
			}
		}
	}
	if !hasGoServer || !hasDotnetSim {
		t.Errorf("expected both Go (Dir=server) and dotnet (Dir=tools/sim) test commands in mixed monorepo, got %+v", cmds)
	}
}

// TestEvalWave4E_FileRoleMinifiedExcludedCentralityZeroAndSCIPUpgrades verifies all Wave 4E Exit Gate invariants:
//   - `.min.js` / `.bundle.js` yield 0 nodes in the graph (excluded pre-parse)
//   - `*.pb.go` gets 0.0 weight in FileCentrality (never enters top centrality)
//   - `[tool.uv.workspace]` & multi-project `.sln` detect as ArchetypeMonorepo
//   - SCIP: test isolation in `symTestFileIn`, pruning unconfirmed `ConfHeuristic` on fresh SCIP files,
//     `is_implementation` -> `EdgeExtends`, and multi-unit `.loup/scip/*.scip` discovery!
func TestEvalWave4E_FileRoleMinifiedExcludedCentralityZeroAndSCIPUpgrades(t *testing.T) {
	// 1. Pre-parse exclusion of .min.js / .bundle.js + FileRole classification
	p := astcore.NewParser()
	for _, excluded := range []string{"web/dist/app.min.js", "web/static/vendor.bundle.js", "web/app.js.map", "src/__snapshots__/a.snap"} {
		if _, ok := p.Supports(excluded); ok {
			t.Errorf("expected %q excluded pre-parse by astcore.Parser.Supports", excluded)
		}
	}
	for _, gen := range []string{"proto/orders_pb2.py", "ui/MainWindow.g.i.cs", "api/v1/types.pb.go"} {
		if got := config.ClassifyFileRole(gen); got != config.RoleGenerated {
			t.Errorf("ClassifyFileRole(%q) = %v, want RoleGenerated", gen, got)
		}
	}
	for _, vend := range []string{"Assets/ThirdParty/DOTween/Tween.cs", ".venv/lib/site.py"} {
		if got := config.ClassifyFileRole(vend); got != config.RoleVendored {
			t.Errorf("ClassifyFileRole(%q) = %v, want RoleVendored", vend, got)
		}
	}

	// 2. `[tool.uv.workspace]` and multi-project `.sln` workspace detection
	uvDir := t.TempDir()
	writeFixture(t, uvDir, "pyproject.toml", "[tool.uv.workspace]\nmembers = [\"packages/*\"]\n")
	if info := config.DetectArchetype(uvDir); info.Kind != config.ArchetypeMonorepo {
		t.Errorf("expected [tool.uv.workspace] to detect ArchetypeMonorepo, got %+v", info)
	}
	slnDir := t.TempDir()
	writeFixture(t, slnDir, "Suite.sln", "Project(\"{FAE0}\") = \"Api\", \"Api.csproj\", \"{1}\"\nEndProject\nProject(\"{FAE0}\") = \"Core\", \"Core.csproj\", \"{2}\"\nEndProject\n")
	if info := config.DetectArchetype(slnDir); info.Kind != config.ArchetypeMonorepo {
		t.Errorf("expected multi-project .sln to detect ArchetypeMonorepo, got %+v", info)
	}

	// 3. `*.pb.go` has 0.0 weight in FileCentrality even when heavily imported!
	pbDir := t.TempDir()
	writeFixture(t, pbDir, "go.mod", "module example.com/pbtest\n\ngo 1.24\n")
	writeFixture(t, pbDir, "api/types.pb.go", "package api\ntype Msg struct { ID string }\n")
	writeFixture(t, pbDir, "core/engine.go", "package core\nimport \"example.com/pbtest/api\"\nfunc Run(m api.Msg) string { return m.ID }\n")
	writeFixture(t, pbDir, "cmd/a.go", "package main\nimport (\"example.com/pbtest/api\"; \"example.com/pbtest/core\")\nfunc main() { _ = core.Run(api.Msg{}) }\n")
	_, pbG := buildRepoGraph(t, pbDir, []string{"api/types.pb.go", "core/engine.go", "cmd/a.go"})
	cent := pbG.FileCentrality()
	if cent["api/types.pb.go"] != 0.0 {
		t.Errorf("expected RoleGenerated api/types.pb.go FileCentrality == 0.0, got %f", cent["api/types.pb.go"])
	}
	if cent["core/engine.go"] <= 0.0 {
		t.Errorf("expected first-party core/engine.go FileCentrality > 0, got %f", cent["core/engine.go"])
	}

	// 4. SCIP: test isolation in symTestFileIn, pruning unconfirmed ConfHeuristic, is_implementation -> EdgeExtends, and .loup/scip/*.scip
	scipRoot := t.TempDir()
	writeFixture(t, scipRoot, "go.mod", "module example.com/sciptest\n\ngo 1.24\n")
	writeFixture(t, scipRoot, "iface/store.go", "package iface\ntype Store interface { Save() error }\n")
	writeFixture(t, scipRoot, "impl/pg.go", "package impl\ntype PgStore struct{}\nfunc (p *PgStore) Save() error { return nil }\n")
	writeFixture(t, scipRoot, "decoy/other.go", "package decoy\nfunc UniqueGhostHelper() int { return 1 }\n")
	writeFixture(t, scipRoot, "app/svc.go", "package app\nfunc Run() { _ = UniqueGhostHelper() }\n")
	writeFixture(t, scipRoot, "app/svc_test.go", "package app\nimport \"testing\"\nfunc TestRun(t *testing.T) { Run() }\n")

	// Build a valid SCIP proto3 binary in `.loup/scip/unit.scip`:
	// - Defines `Store` in `iface/store.go` (line 2), `PgStore` in `impl/pg.go` (line 2) with `is_implementation` -> `Store`
	// - Defines `Run` in `app/svc.go` (line 2) with NO ref to `decoy/other.go` (so heuristic ref to UniqueGhostHelper MUST be pruned!)
	// - Test file `app/svc_test.go` references `Run` (MUST land in symTestFileIn, NOT symFileIn / SymbolBlastRadius!)
	scipBytes := buildTestSCIPIndex([]testSCIPDoc{
		{
			relPath: "iface/store.go",
			occs:    []testSCIPOcc{{line0: 1, sym: "scip Store#", roles: 0x1}},
		},
		{
			relPath: "impl/pg.go",
			occs:    []testSCIPOcc{{line0: 1, sym: "scip PgStore#", roles: 0x1}},
			impls:   []testSCIPImpl{{sym: "scip PgStore#", iface: "scip Store#"}},
		},
		{
			relPath: "app/svc.go",
			occs:    []testSCIPOcc{{line0: 1, sym: "scip Run().", roles: 0x1}},
		},
		{
			relPath: "app/svc_test.go",
			occs:    []testSCIPOcc{{line0: 2, sym: "scip Run().", roles: 0x0}},
		},
	})
	scipPath := filepath.Join(scipRoot, ".loup", "scip", "unit.scip")
	if err := os.MkdirAll(filepath.Dir(scipPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scipPath, scipBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	_, sg := buildRepoGraph(t, scipRoot, []string{"iface/store.go", "impl/pg.go", "decoy/other.go", "app/svc.go", "app/svc_test.go"})

	// 4a. Test isolation: svc_test.go MUST appear in SymbolTestDependents("app/svc.go") and MUST NOT appear in SymbolBlastRadius("app/svc.go")!
	if td := sg.SymbolTestDependents("app/svc.go"); !slices.Contains(td, "app/svc_test.go") {
		t.Errorf("SCIP: expected app/svc_test.go in SymbolTestDependents, got %v", td)
	}
	assertNoTestFilesInBlast(t, "SCIP/svc", sg.SymbolBlastRadius([]string{"app/svc.go"}, 1))

	// 4b. Unconfirmed ConfHeuristic edge from fresh SCIP file `app/svc.go` -> `decoy/other.go#UniqueGhostHelper` MUST be pruned!
	if ghostCallers := callerFiles(sg.CallersOfSymbol("decoy/other.go", "UniqueGhostHelper")); len(ghostCallers) != 0 {
		t.Errorf("SCIP: expected unconfirmed ConfHeuristic caller pruned on fresh SCIP file, got %v", ghostCallers)
	}

	// 4c. `is_implementation` decoded -> `EdgeExtends` from PgStore -> Store!
	hasExtends := false
	for _, e := range sg.Edges {
		if e.Kind == model.EdgeExtends && sg.Nodes[e.From].Name == "PgStore" && sg.Nodes[e.To].Name == "Store" {
			hasExtends = true
			break
		}
	}
	if !hasExtends {
		t.Errorf("SCIP: expected EdgeExtends(PgStore -> Store) decoded from is_implementation relationship")
	}
}

type testSCIPOcc struct {
	line0 uint64
	sym   string
	roles uint64
}
type testSCIPImpl struct {
	sym   string
	iface string
}
type testSCIPDoc struct {
	relPath string
	occs    []testSCIPOcc
	impls   []testSCIPImpl
}

func appendProtoVarint(b []byte, fieldNum uint64, val uint64) []byte {
	b = binary.AppendUvarint(b, (fieldNum<<3)|0)
	return binary.AppendUvarint(b, val)
}

func appendProtoBytes(b []byte, fieldNum uint64, payload []byte) []byte {
	b = binary.AppendUvarint(b, (fieldNum<<3)|2)
	b = binary.AppendUvarint(b, uint64(len(payload)))
	return append(b, payload...)
}

func buildTestSCIPIndex(docs []testSCIPDoc) []byte {
	var idx []byte
	for _, d := range docs {
		var db []byte
		db = appendProtoBytes(db, 1, []byte(d.relPath))
		for _, o := range d.occs {
			var ob []byte
			var rng []byte
			rng = binary.AppendUvarint(rng, o.line0)
			rng = binary.AppendUvarint(rng, 0)
			rng = binary.AppendUvarint(rng, 1)
			ob = appendProtoBytes(ob, 1, rng)
			ob = appendProtoBytes(ob, 2, []byte(o.sym))
			if o.roles != 0 {
				ob = appendProtoVarint(ob, 3, o.roles)
			}
			db = appendProtoBytes(db, 2, ob)
		}
		for _, im := range d.impls {
			var rel []byte
			rel = appendProtoBytes(rel, 1, []byte(im.iface))
			rel = appendProtoVarint(rel, 3, 1) // is_implementation = true
			var si []byte
			si = appendProtoBytes(si, 1, []byte(im.sym))
			si = appendProtoBytes(si, 4, rel)
			db = appendProtoBytes(db, 3, si)
		}
		idx = appendProtoBytes(idx, 2, db)
	}
	return idx
}
