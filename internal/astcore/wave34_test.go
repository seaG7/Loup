package astcore

import (
	"slices"
	"testing"
)

func TestWave34_GoASTDepth(t *testing.T) {
	p := NewParser()

	// 1. Package-qualified receivers, block-scoped varTypes, dot-import, generic TypeParams, type alias,
	//    cross-file interface check, unexported callback, multiline ValueSpec.EndLine, and Chi/Gin Group routes.
	src := `package app

import (
	. "example.com/repo/dsl"
	"net/http"
	"example.com/repo/billing"
)

type ServiceAlias = billing.Service

var _ billing.Charger = (*LocalCharger)(nil)

var (
	MultiLineMap = map[string]int{
		"a": 1,
		"b": 2,
	}
)

type Handler struct {
	svc *billing.Service
}

func MapGeneric[T any, U comparable](items []T, fn func(T) U) []U {
	return nil
}

func handleLogin(w http.ResponseWriter, r *http.Request) {}

func (h *Handler) Register(r chi.Router) {
	if true {
		var x *billing.Service
		x.Charge()
	}
	var x *LocalCharger
	x.Charge()
	h.svc.Charge()
	http.HandleFunc("/login", handleLogin)
	r.Group(func(g chi.Router) {
		g.Route("/api/v1", func(sub chi.Router) {
			sub.Get("/orders", handleLogin)
		})
	})
	_ = HelperFromDot()
}
`
	ff, err := p.ParseFile("internal/app/handler.go", []byte(src))
	if err != nil || ff == nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	// Dot-import captured with LocalName == "."
	hasDotImp := false
	for _, imp := range ff.Imports {
		if imp.Target == "example.com/repo/dsl" {
			for _, b := range imp.Bindings {
				if b.LocalName == "." && b.IsNamespace {
					hasDotImp = true
				}
			}
		}
	}
	if !hasDotImp {
		t.Errorf("expected dot-import binding LocalName=\".\", got %+v", ff.Imports)
	}

	// Multiline ValueSpec EndLine must cover the full literal (> StartLine)
	for _, s := range ff.Symbols {
		if s.Name == "MultiLineMap" && s.EndLine <= s.StartLine {
			t.Errorf("MultiLineMap EndLine=%d <= StartLine=%d", s.EndLine, s.StartLine)
		}
	}

	// StructFields preserves package-qualified receiver type `billing.Service`
	if got := ff.StructFields["Handler"]["svc"]; got != "billing.Service" {
		t.Errorf("Handler.svc = %q, want billing.Service", got)
	}

	// Refs assertions:
	// - No bogus type refs for generic type params T / U on MapGeneric
	// - ServiceAlias -> billing.Service `extends` ref
	// - var _ billing.Charger = (*LocalCharger)(nil) -> `go_implements` ref
	// - unexported callback `handleLogin` -> `value` ref
	// - block-scoped `x.Charge()` resolves to BOTH `billing.Service` (inner block) AND `LocalCharger` (outer block)
	var hasAliasExtends, hasGoImpl, hasCallbackVal, hasPkgRecvCall, hasOuterRecvCall bool
	for _, r := range ff.Refs {
		if r.Kind == "type" && (r.Name == "T" || r.Name == "U") {
			t.Errorf("generic type parameter leaked as type ref: %+v", r)
		}
		if r.Kind == "extends" && r.Qualifier == "billing" && r.Name == "Service" {
			hasAliasExtends = true
		}
		if r.Kind == "go_implements" && r.Qualifier == "LocalCharger" && r.Name == "billing.Charger" {
			hasGoImpl = true
		}
		if r.Kind == "value" && r.Name == "handleLogin" {
			hasCallbackVal = true
		}
		if r.Kind == "call" && r.Name == "Charge" && r.Qualifier == "billing.Service" {
			hasPkgRecvCall = true
		}
		if r.Kind == "call" && r.Name == "Charge" && r.Qualifier == "LocalCharger" {
			hasOuterRecvCall = true
		}
	}
	if !hasAliasExtends {
		t.Errorf("missing extends ref for type ServiceAlias = billing.Service; refs=%+v", ff.Refs)
	}
	if !hasGoImpl {
		t.Errorf("missing go_implements ref for var _ billing.Charger = (*LocalCharger)(nil); refs=%+v", ff.Refs)
	}
	if !hasCallbackVal {
		t.Errorf("missing value ref for unexported same-package callback handleLogin")
	}
	if !hasPkgRecvCall || !hasOuterRecvCall {
		t.Errorf("block-scoped Go receiver resolution failed: pkgRecv=%v outerRecv=%v", hasPkgRecvCall, hasOuterRecvCall)
	}

	// RouteDecl.Handler + Chi Route prefix
	var hasLoginRoute, hasOrdersRoute bool
	for _, rt := range ff.Routes {
		if rt.Path == "/login" && rt.Handler == "handleLogin" {
			hasLoginRoute = true
		}
		if rt.Method == "GET" && rt.Path == "/api/v1/orders" && rt.Handler == "handleLogin" {
			hasOrdersRoute = true
		}
	}
	if !hasLoginRoute || !hasOrdersRoute {
		t.Errorf("routes missing handler/prefix: login=%v orders=%v routes=%+v", hasLoginRoute, hasOrdersRoute, ff.Routes)
	}

	// Build tags: "other" is NOT a GOOS, and multiple // +build lines combine with &&
	if isKnownGoOS("other") {
		t.Error(`isKnownGoOS("other") must be false`)
	}
	bt := extractGoBuildTag("foo_other.go", []byte("// +build linux\n// +build amd64\n\npackage foo\n"))
	if bt != "linux && amd64" {
		t.Errorf("multi // +build tag = %q, want linux && amd64", bt)
	}
}

func TestWave34_TSVuePrismaDrizzleDepth(t *testing.T) {
	p := NewParser()

	// 1. Deferred/hoisted exports, React.memo, anonymous default class, arrow class fields,
	//    Radix <Dialog.Content />, this.method(), super.method(), skip type_parameter, Auth.Session,
	//    utility type unwrapping, AST import bindings, dynamic import Deferred:true, Fastify/Express routes, Drizzle.
	tsSrc := `
import type { Session } from './auth';
import * as Auth from './auth';
import * as Dialog from '@radix-ui/react-dialog';
import { pgTable, serial } from 'drizzle-orm/pg-core';
export type * from './types';
export { default as PrimaryBtn } from './Button';

export { hoistedFn };
function hoistedFn<TParam>(svc: Promise<OrderService>, auth: Auth.Session): TParam {
  svc.submit();
  return null as any;
}

const Card = React.memo(() => <Dialog.Content />);
export default Card;

export class ChildSvc extends BaseSvc {
  runArrow = (x: number) => {
    this.helper();
    super.boot();
  };
  helper() {}
}

export async function loadLazy() {
  const { computeTax } = await import('./tax');
  return computeTax();
}

export const ordersTable = pgTable('orders', { id: serial('id') });
`
	ff, err := p.ParseFile("src/Card.tsx", []byte(tsSrc))
	if err != nil || ff == nil {
		t.Fatalf("ParseFile tsx failed: %v", err)
	}

	symByName := make(map[string]SymbolDecl)
	for _, s := range ff.Symbols {
		key := s.Name
		if s.ParentSym != "" {
			key = s.ParentSym + "." + s.Name
		}
		symByName[key] = s
	}
	if !symByName["hoistedFn"].Exported {
		t.Errorf("hoistedFn should be Exported=true")
	}
	if !symByName["Card"].Exported || !symByName["Card"].IsDefaultExport {
		t.Errorf("Card (React.memo + export default Card) should be Exported+IsDefaultExport, got %+v", symByName["Card"])
	}
	if symByName["ChildSvc.runArrow"].Kind != "method" || !symByName["ChildSvc.runArrow"].Exported {
		t.Errorf("arrow class field ChildSvc.runArrow should be exported method, got %+v", symByName["ChildSvc.runArrow"])
	}

	// Dynamic import has Deferred=true and binding computeTax
	var hasDynImp, hasDefaultReExp, hasTypeStar bool
	for _, imp := range ff.Imports {
		if imp.Target == "./tax" && imp.Deferred {
			for _, b := range imp.Bindings {
				if b.LocalName == "computeTax" {
					hasDynImp = true
				}
			}
		}
		if imp.Target == "./Button" {
			for _, b := range imp.Bindings {
				if b.IsReExport && b.IsDefault && b.LocalName == "PrimaryBtn" {
					hasDefaultReExp = true
				}
			}
		}
		if imp.Target == "./types" && imp.TypeOnly {
			for _, b := range imp.Bindings {
				if b.IsReExport && b.IsNamespace && b.ImportedName == "*" {
					hasTypeStar = true
				}
			}
		}
	}
	if !hasDynImp || !hasDefaultReExp || !hasTypeStar {
		t.Errorf("TS AST import bindings failed: dyn=%v defReExp=%v typeStar=%v", hasDynImp, hasDefaultReExp, hasTypeStar)
	}

	// Refs: Dialog.Content, ChildSvc.helper, BaseSvc.boot, OrderService.submit, Auth.Session, NO TParam
	var hasJSX, hasThis, hasSuper, hasUtilUnwrap, hasNestedType bool
	for _, r := range ff.Refs {
		if r.Kind == "type" && r.Name == "TParam" {
			t.Errorf("type_parameter TParam leaked as type ref: %+v", r)
		}
		if r.Kind == "call" && r.Qualifier == "Dialog" && r.Name == "Content" {
			hasJSX = true
		}
		if r.Kind == "call" && r.Qualifier == "ChildSvc" && r.Name == "helper" {
			hasThis = true
		}
		if r.Kind == "call" && r.Qualifier == "BaseSvc" && r.Name == "boot" {
			hasSuper = true
		}
		if r.Kind == "call" && r.Qualifier == "OrderService" && r.Name == "submit" {
			hasUtilUnwrap = true
		}
		if r.Kind == "type" && r.Qualifier == "Auth" && r.Name == "Session" {
			hasNestedType = true
		}
	}
	if !hasJSX || !hasThis || !hasSuper || !hasUtilUnwrap || !hasNestedType {
		t.Errorf("TS refs check failed: jsx=%v this=%v super=%v utilUnwrap=%v nestedType=%v", hasJSX, hasThis, hasSuper, hasUtilUnwrap, hasNestedType)
	}

	// Drizzle table extracted via AST
	if len(ff.Tables) != 1 || ff.Tables[0].Name != "orders" || !slices.Contains(ff.Tables[0].Columns, "id") {
		t.Errorf("Drizzle table extraction failed: %+v", ff.Tables)
	}

	// 2. Anonymous `export default class {}`
	anonFF, _ := p.ParseFile("src/Anon.ts", []byte(`export default class { run() {} }`))
	foundAnonDefault := false
	for _, s := range anonFF.Symbols {
		if s.Name == "default" && s.Kind == "class" && s.Exported {
			foundAnonDefault = true
		}
	}
	if !foundAnonDefault {
		t.Errorf("expected anonymous export default class as symbol 'default', got %+v", anonFF.Symbols)
	}

	// 3. Fastify route, chained Express route, root Next.js app/route.ts
	routeFF, _ := p.ParseFile("src/routes.ts", []byte(`
import fastify from 'fastify';
fastify.route({ method: ['GET', 'POST'], url: '/items', handler: handleItems });
app.route('/users').get(listUsers).post(createUser);
`))
	gotRoutes := make(map[string]string)
	for _, rt := range routeFF.Routes {
		gotRoutes[rt.Method+" "+rt.Path] = rt.Handler
	}
	if gotRoutes["GET /items"] != "handleItems" || gotRoutes["POST /items"] != "handleItems" ||
		gotRoutes["GET /users"] != "listUsers" || gotRoutes["POST /users"] != "createUser" {
		t.Errorf("TS Fastify/chained routes failed: %+v", gotRoutes)
	}

	nextRootFF, _ := p.ParseFile("app/route.ts", []byte(`export async function GET() { return Response.json({}); }`))
	if len(nextRootFF.Routes) != 1 || nextRootFF.Routes[0].Method != "GET" || nextRootFF.Routes[0].Path != "/" || nextRootFF.Routes[0].Handler != "GET" {
		t.Errorf("Next.js root app/route.ts failed: %+v", nextRootFF.Routes)
	}

	// 4. Vue/Svelte ParseCST + <template> component refs
	vueSrc := []byte(`<script setup lang="ts">
import MyButton from './MyButton.vue';
import UserCard from './UserCard.vue';
const count = 1;
</script>
<template>
  <div><MyButton /><user-card /></div>
</template>
`)
	cst := ParseCST("src/App.vue", vueSrc)
	if cst == nil {
		t.Fatal("ParseCST returned nil for .vue")
	}
	cst.Release()
	vueFF, _ := p.ParseFile("src/App.vue", vueSrc)
	var hasMyBtn, hasUserCard bool
	for _, r := range vueFF.Refs {
		if r.Name == "MyButton" {
			hasMyBtn = true
		}
		if r.Name == "UserCard" {
			hasUserCard = true
		}
	}
	if !hasMyBtn || !hasUserCard {
		t.Errorf("Vue <template> component refs missing: MyButton=%v UserCard=%v refs=%+v", hasMyBtn, hasUserCard, vueFF.Refs)
	}

	// 5. Prisma schema.prisma table extraction (including named `name:` + spaces!)
	prismaFF, _ := p.ParseFile("prisma/schema.prisma", []byte(`
model UserAccount {
  id    Int    @id @default(autoincrement())
  email String @unique
  @@map( name: "user_accounts" )
}
`))
	if prismaFF == nil || len(prismaFF.Tables) != 1 || prismaFF.Tables[0].Name != "user_accounts" {
		t.Errorf("Prisma table extraction failed: %+v", prismaFF)
	}

	// 5b. Deferred-exported class public methods + comment in `export default /* comment */` + no Array<Order> FP!
	defClsFF, _ := p.ParseFile("src/deferred.ts", []byte(`
class DeferredSvc {
  publicRun(items: Array<OrderItem>, raw: OrderItem[]) {
    items.push(raw[0]);
  }
  private secret() {}
}
export default /* memo */ DeferredSvc;
`))
	defSyms := make(map[string]SymbolDecl)
	for _, s := range defClsFF.Symbols {
		k := s.Name
		if s.ParentSym != "" {
			k = s.ParentSym + "." + s.Name
		}
		defSyms[k] = s
	}
	if !defSyms["DeferredSvc"].Exported || !defSyms["DeferredSvc"].IsDefaultExport || !defSyms["DeferredSvc.publicRun"].Exported || defSyms["DeferredSvc.secret"].Exported {
		t.Errorf("deferred class method export failed: %+v", defSyms)
	}
	for _, r := range defClsFF.Refs {
		if r.Qualifier == "OrderItem" && r.Name == "push" {
			t.Errorf("Array<OrderItem> falsely unwrapped to OrderItem.push: %+v", r)
		}
	}

	// 6. Playwright test.fixme and Node test { todo: true }
	testFF, _ := p.ParseFile("tests/e2e.spec.ts", []byte(`
test.fixme('broken flow', () => { expect(1).toBe(1); });
test('node todo', { todo: true }, () => { expect(1).toBe(1); });
test('body fixme', () => { test.fixme(); expect(1).toBe(1); });
`))
	if len(testFF.Tests) != 3 {
		t.Fatalf("expected 3 tests, got %d", len(testFF.Tests))
	}
	for _, tc := range testFF.Tests {
		if !tc.HasUncondSkip {
			t.Errorf("test %q should have HasUncondSkip=true", tc.Name)
		}
	}
}

func TestWave34_PythonDepth(t *testing.T) {
	p := NewParser()

	pySrc := `from .models import (
    Order as Order,  # PEP-484 explicit re-export
)
from fastapi import APIRouter

type OrderId = int
MAX_RETRIES = 3

__all__ = ["OrderService"]
__all__ += ["MAX_RETRIES"]
__all__.extend(["OrderId"])

router = APIRouter(prefix="/v1/orders")

class BaseService:
    def audit(self):
        pass

class OrderService(BaseService):
    __tablename__ = "orders"

    def process(self, items: list[Order]):
        items.append(None)
        self.validate()
        super().audit()
        def nested_helper():
            return 1
        return nested_helper()

    def validate(self):
        pass

class DjangoUser:
    class Meta:
        db_table = "auth_users"

class PlainDjangoModel:
    pass

@router.get("/list")
async def list_orders():
    return []
`
	ff, err := p.ParseFile("app/orders.py", []byte(pySrc))
	if err != nil || ff == nil {
		t.Fatalf("ParseFile python failed: %v", err)
	}

	// Normalized 1-line ImportSpec.Target + PEP-484 explicit re-export `Order as Order`
	if len(ff.Imports) == 0 || ff.Imports[0].Target != ".models import Order as Order" {
		t.Errorf("expected normalized ImportSpec.Target, got %+v", ff.Imports)
	}
	pep484 := false
	for _, b := range ff.Imports[0].Bindings {
		if b.LocalName == "Order" && b.ImportedName == "Order" && b.IsReExport {
			pep484 = true
		}
	}
	if !pep484 {
		t.Errorf("PEP-484 `Order as Order` should set IsReExport=true, got %+v", ff.Imports[0].Bindings)
	}

	// Symbols: MAX_RETRIES const exported, OrderId type exported, nested_helper NOT exported, BaseService NOT exported (excluded by __all__)
	symMap := make(map[string]SymbolDecl)
	for _, s := range ff.Symbols {
		symMap[s.Name] = s
	}
	if symMap["MAX_RETRIES"].Kind != "const" || !symMap["MAX_RETRIES"].Exported {
		t.Errorf("MAX_RETRIES should be exported const, got %+v", symMap["MAX_RETRIES"])
	}
	if symMap["OrderId"].Kind != "type" || !symMap["OrderId"].Exported {
		t.Errorf("OrderId (Python 3.12 type alias) should be exported type, got %+v", symMap["OrderId"])
	}
	if symMap["nested_helper"].Exported || symMap["nested_helper"].ParentSym != "" {
		t.Errorf("nested def inside method must have Exported=false and ParentSym=\"\", got %+v", symMap["nested_helper"])
	}
	if symMap["BaseService"].Exported || symMap["audit"].Exported {
		t.Errorf("BaseService and its methods should be Exported=false because __all__ excludes BaseService")
	}

	// Dynamic `__all__ = sub.__all__` must NOT wipe exports!
	dynAllFF, _ := p.ParseFile("app/dyn_all.py", []byte("from . import sub\n__all__ = sub.__all__\ndef KeepMe(): return 1\n"))
	keptExported := false
	for _, s := range dynAllFF.Symbols {
		if s.Name == "KeepMe" && s.Exported {
			keptExported = true
		}
	}
	if !keptExported {
		t.Errorf("dynamic __all__ falsely wiped KeepMe.Exported")
	}

	// Refs: self.validate -> OrderService.validate, super().audit -> BaseService.audit, NO false Order.append!
	var hasSelf, hasSuper bool
	for _, r := range ff.Refs {
		if r.Qualifier == "Order" && r.Name == "append" {
			t.Errorf("list[Order] falsely unwrapped into Order.append: %+v", r)
		}
		if r.Qualifier == "OrderService" && r.Name == "validate" {
			hasSelf = true
		}
		if r.Qualifier == "BaseService" && r.Name == "audit" {
			hasSuper = true
		}
	}
	if !hasSelf || !hasSuper {
		t.Errorf("Python self/super resolution failed: self=%v super=%v refs=%+v", hasSelf, hasSuper, ff.Refs)
	}

	// ORM tables: SQLAlchemy `__tablename__` + Django explicit `Meta.db_table` (NO guessed table for PlainDjangoModel!)
	gotTables := make([]string, 0, len(ff.Tables))
	for _, tbl := range ff.Tables {
		gotTables = append(gotTables, tbl.Name)
	}
	if !slices.Contains(gotTables, "orders") || !slices.Contains(gotTables, "auth_users") || len(gotTables) != 2 {
		t.Errorf("Python ORM tables mismatch: got %v, want [orders auth_users]", gotTables)
	}

	// FastAPI APIRouter prefix + RouteDecl.Handler
	if len(ff.Routes) != 1 || ff.Routes[0].Method != "GET" || ff.Routes[0].Path != "/v1/orders/list" || ff.Routes[0].Handler != "list_orders" {
		t.Errorf("FastAPI APIRouter route mismatch: %+v", ff.Routes)
	}
}
