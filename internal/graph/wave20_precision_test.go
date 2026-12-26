package graph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
)

func TestWave20TSThisFieldPythonSelfAndNominalInterfaceDispatch(t *testing.T) {
	p := astcore.NewParser()

	// 1. TS NestJS constructor parameter property (`this.pricing.calculate()`) + interface dispatch
	tsIface := `export interface IPricing {
  calculateTotal(qty: number): number;
}
`
	tsImpl := `import { IPricing } from './ipricing';
export class PricingService implements IPricing {
  calculateTotal(qty: number): number { return qty * 10; }
}
`
	tsCtrl := `import { PricingService } from './pricing.service';
export class OrderController {
  constructor(private readonly pricing: PricingService) {}
  checkout() {
    return this.pricing.calculateTotal(3);
  }
}
`
	tsIfaceCaller := `import { IPricing } from './ipricing';
export function quoteOrder(p: IPricing) {
  return p.calculateTotal(5);
}
`
	fIface, err := p.ParseFile("src/ipricing.ts", []byte(tsIface))
	if err != nil {
		t.Fatal(err)
	}
	fImpl, err := p.ParseFile("src/pricing.service.ts", []byte(tsImpl))
	if err != nil {
		t.Fatal(err)
	}
	fCtrl, err := p.ParseFile("src/order.controller.ts", []byte(tsCtrl))
	if err != nil {
		t.Fatal(err)
	}
	fCaller, err := p.ParseFile("src/quote.ts", []byte(tsIfaceCaller))
	if err != nil {
		t.Fatal(err)
	}

	g := Build("", []*astcore.FileFacts{fIface, fImpl, fCtrl, fCaller})
	callers := g.CallersOfSymbol("src/pricing.service.ts", "PricingService.calculateTotal")
	var sawCtrl, sawQuote bool
	for _, c := range callers {
		if c.CallerFile == "src/order.controller.ts" {
			sawCtrl = true
		}
		if c.CallerFile == "src/quote.ts" {
			sawQuote = true
		}
	}
	if !sawCtrl {
		t.Fatalf("expected OrderController this.pricing.calculateTotal() to resolve to PricingService.calculateTotal, got %+v", callers)
	}
	if !sawQuote {
		t.Fatalf("expected IPricing.calculateTotal() caller in quote.ts to propagate to PricingService.calculateTotal, got %+v", callers)
	}

	// Verify ImplementorsOf returns PricingService for IPricing!
	impls := g.ImplementorsOf("src/ipricing.ts", "IPricing")
	if len(impls) != 1 || impls[0].Name != "PricingService" {
		t.Fatalf("expected ImplementorsOf(IPricing) = [PricingService], got %+v", impls)
	}

	// 2. Python `self.pricing.compute()` resolved via `self.pricing = BillingEngine()`
	pySvc := `class BillingEngine:
    def compute_fee(self, amount: int) -> int:
        return amount * 2
`
	pyUse := `from .billing import BillingEngine

class CheckoutFlow:
    def __init__(self):
        self.engine = BillingEngine()

    def run(self):
        return self.engine.compute_fee(10)
`
	fPySvc, _ := p.ParseFile("app/billing.py", []byte(pySvc))
	fPyUse, _ := p.ParseFile("app/checkout.py", []byte(pyUse))
	gPy := Build("", []*astcore.FileFacts{fPySvc, fPyUse})
	pyCallers := gPy.CallersOfSymbol("app/billing.py", "BillingEngine.compute_fee")
	if len(pyCallers) == 0 || pyCallers[0].CallerFile != "app/checkout.py" {
		t.Fatalf("expected Python self.engine.compute_fee() to resolve to BillingEngine.compute_fee, got %+v", pyCallers)
	}
}

func TestWave20TSConfigExactAndCppHeaderImplAndScopedTestPairing(t *testing.T) {
	tmp := t.TempDir()
	// 1. tsconfig exact path (`"@cfg": ["./src/config.ts"]` MUST NOT match `"@cfg/other"`)
	if err := os.WriteFile(filepath.Join(tmp, "tsconfig.json"), []byte(`{
  "compilerOptions": {
    "paths": {
      "@cfg": ["./src/config.ts"]
    }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p := astcore.NewParser()
	fCfg, _ := p.ParseFile("src/config.ts", []byte(`export const ENV = "prod";`))
	fUse, _ := p.ParseFile("src/app.ts", []byte(`import { ENV } from '@cfg'; export const x = ENV;`))
	gTS := Build(tmp, []*astcore.FileFacts{fCfg, fUse})
	if deps := gTS.DirectDependents("src/config.ts"); len(deps) != 1 || deps[0] != "src/app.ts" {
		t.Fatalf("expected exact tsconfig @cfg path to resolve to src/config.ts, got %+v", deps)
	}

	// 2. C++ `#include "math.h"` pairs with sibling `math.cpp`
	fH, _ := p.ParseFile("native/math.h", []byte(`int add_values(int a, int b);`))
	fCpp, _ := p.ParseFile("native/math.cpp", []byte(`#include "math.h"
int add_values(int a, int b) { return a + b; }`))
	fMain, _ := p.ParseFile("native/main.cpp", []byte(`#include "math.h"
int main() { return add_values(1, 2); }`))
	gCpp := Build("", []*astcore.FileFacts{fH, fCpp, fMain})
	if deps := gCpp.DirectDependents("native/math.cpp"); len(deps) == 0 || deps[0] != "native/main.cpp" {
		t.Fatalf("expected main.cpp #include math.h to link native/math.cpp too, got %+v", deps)
	}

	// 3. Generic stem `service` in `apps/billing/service.ts` MUST NOT drag `apps/auth/service.test.ts`!
	fBill, _ := p.ParseFile("apps/billing/service.ts", []byte(`export function run() { return 1; }`))
	fAuthT, _ := p.ParseFile("apps/auth/service.test.ts", []byte(`import { it, expect } from 'vitest'; it('ok', () => expect(1).toBe(1));`))
	gPair := Build("", []*astcore.FileFacts{fBill, fAuthT})
	paired := FindPairedTests(gPair, []*astcore.FileFacts{fBill, fAuthT}, []string{"apps/billing/service.ts", "apps/auth/service.test.ts"}, []string{"apps/billing/service.ts"})
	if len(paired) != 0 {
		t.Fatalf("generic stem `service` across different domains must NOT cross-pair unrelated tests, got %+v", paired)
	}
}
