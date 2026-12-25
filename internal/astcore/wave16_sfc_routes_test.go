package astcore

import "testing"

func TestCycle3Wave16VueSvelteSFCAndFrameworkRoutes(t *testing.T) {
	// 1. Zero-grammar .vue <script setup lang="ts"> extraction with exact line numbers.
	vueSrc := []byte("<template>\n  <div>{{ price }}</div>\n</template>\n<script setup lang=\"ts\">\nimport { formatPrice } from './pricing';\nexport function computeTotal(x: number) {\n  return formatPrice(x);\n}\n</script>\n")
	p := NewParser()
	if _, ok := p.Supports("src/components/Cart.vue"); !ok {
		t.Fatalf("expected .vue to be supported")
	}
	ff, err := p.ParseFile("src/components/Cart.vue", vueSrc)
	if err != nil || ff == nil {
		t.Fatalf("ParseFile(.vue) failed: %v", err)
	}
	if len(ff.Imports) != 1 || ff.Imports[0].Target != "./pricing" {
		t.Fatalf("expected ./pricing import from .vue, got %+v", ff.Imports)
	}
	foundSym := false
	for _, s := range ff.Symbols {
		if s.Name == "computeTotal" && s.StartLine == 6 {
			foundSym = true
		}
	}
	if !foundSym {
		t.Fatalf("expected computeTotal at line 6 in .vue, got %+v", ff.Symbols)
	}

	// 2. Next.js App Router route groups `(dashboard)` stripped cleanly.
	nextSrc := []byte("export async function GET() { return Response.json({ ok: true }); }\n")
	nff, err := p.ParseFile("app/(dashboard)/api/orders/route.ts", nextSrc)
	if err != nil || nff == nil || len(nff.Routes) != 1 || nff.Routes[0].Path != "/api/orders" {
		t.Fatalf("expected Next.js route /api/orders (group stripped), got %+v (err=%v)", nff, err)
	}

	// 3. ASP.NET [Route("api/[controller]")] and case-insensitive [CONTROLLER] resolve from OrdersController.
	csSrc := []byte("[Route(\"api/[CONTROLLER]\")]\npublic class OrdersController {\n  [HttpGet(\"{id}\")]\n  public void Get(int id) {}\n}\n")
	cff, err := p.ParseFile("Controllers/OrdersController.cs", csSrc)
	if err != nil || cff == nil || len(cff.Routes) != 1 || cff.Routes[0].Path != "/api/orders/{id}" {
		t.Fatalf("expected ASP.NET route /api/orders/{id}, got %+v (err=%v)", cff, err)
	}

	// 4. SFC hardening: Unicode İ/K, HTML comment, Vue 3.3 generic="T extends Array<string>",
	// self-closing <script src="..."/>, lang="tsx", and CRLF line numbers.
	trickyVue := []byte("<template>\r\n  <div>İstanbul Kelvin</div>\r\n  <!-- <script>export function commentedOut() {}</script> -->\r\n</template>\r\n<script src=\"./external.js\" />\r\n<script setup lang=\"tsx\" generic=\"T extends Array<string>\">\r\nexport function renderItem(x: T) {\r\n  return <div>{x.length}</div>;\r\n}\r\n</script>\r\n")
	tff, err := p.ParseFile("src/components/List.vue", trickyVue)
	if err != nil || tff == nil {
		t.Fatalf("ParseFile(tricky .vue) failed: %v", err)
	}
	if tff.Lang != LangTSX {
		t.Fatalf("expected LangTSX for lang=\"tsx\", got %q", tff.Lang)
	}
	foundRender := false
	for _, s := range tff.Symbols {
		if s.Name == "commentedOut" {
			t.Fatalf("commented-out <script> should not be parsed")
		}
		if s.Name == "renderItem" && s.StartLine == 7 {
			foundRender = true
		}
	}
	if !foundRender {
		t.Fatalf("expected renderItem at line 7 in tricky .vue, got %+v", tff.Symbols)
	}
}
