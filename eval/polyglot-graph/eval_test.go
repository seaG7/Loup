package polyglotgraph

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/graph"
	"github.com/seaG7/Loup/internal/model"
)

func writeFixture(t *testing.T, root, rel, body string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func buildRepoGraph(t *testing.T, root string, rels []string) ([]*astcore.FileFacts, *graph.Graph) {
	t.Helper()
	p := astcore.NewParserWithRepo(root)
	var files []*astcore.FileFacts
	for _, rel := range rels {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		ff, err := p.ParseFile(rel, raw)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		files = append(files, ff)
	}
	return files, graph.Build(root, files)
}

func TestEvalPolyglotGoGenericsAndInternalSymbols(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module example.com/poly\n\ngo 1.24\n")
	writeFixture(t, root, "pkg/cache/cache.go", `package cache

type Cache[K comparable, V any] struct {
	data map[K]V
}

func computeSlot(raw string) int {
	return len(raw) % 16
}

func (c *Cache[K, V]) Get(k K) V {
	_ = computeSlot("k")
	return c.data[k]
}
`)
	files, g := buildRepoGraph(t, root, []string{"pkg/cache/cache.go"})

	foundGenericMethod := false
	for _, s := range files[0].Symbols {
		if (s.Name == "Get" || s.Name == "Cache.Get") && s.ParentSym == "Cache" {
			foundGenericMethod = true
		}
	}
	if !foundGenericMethod {
		t.Fatalf("expected Go multi-type-param generic receiver Cache[K, V] -> ParentSym=Cache, got symbols=%+v", files[0].Symbols)
	}

	foundInternal := false
	for _, n := range g.Nodes {
		if n.Name == "computeSlot" {
			if n.Kind == model.NodeExportedSymbol {
				t.Fatalf("unexported computeSlot must NOT be indexed as NodeExportedSymbol")
			}
			if n.Kind == model.NodeInternalSymbol {
				foundInternal = true
			}
		}
	}
	if !foundInternal {
		t.Fatalf("expected unexported computeSlot to be indexed as NodeInternalSymbol")
	}
	callers := g.CallersOfSymbol("pkg/cache/cache.go", "computeSlot")
	if len(callers) == 0 {
		t.Fatalf("expected intra-file caller Get -> computeSlot in CallersOfSymbol, got none")
	}
}

func TestEvalPolyglotTypeScriptMonorepoScopedTSConfigAndTypeImports(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "package.json", `{"name":"mono","workspaces":["apps/*"]}`)
	writeFixture(t, root, "tsconfig.json", `{"compilerOptions":{"baseUrl":".","paths":{"@/*":["./wrong-root/*"]}}}`)
	writeFixture(t, root, "apps/web/tsconfig.base.json", `{"compilerOptions":{"baseUrl":".","paths":{"@/*":["./src/*"]}}}`)
	writeFixture(t, root, "apps/web/tsconfig.json", `{"extends":["./tsconfig.base.json"]}`)
	writeFixture(t, root, "wrong-root/types.ts", `export interface UserDTO { id: string; }`)
	writeFixture(t, root, "apps/web/src/types.ts", `export interface UserDTO { id: string; email: string; }`)
	writeFixture(t, root, "apps/web/src/components/Card.tsx", `import type { UserDTO } from "@/types";
export function UserCard(props: { user: UserDTO }) {
  return <div>{props.user.email}</div>;
}
`)
	writeFixture(t, root, "apps/web/src/pages/Home.tsx", `import { UserCard } from "@/components/Card";
export function HomePage() {
  return <UserCard user={{ id: "1", email: "a@b.c" }} />;
}
`)
	rels := []string{
		"wrong-root/types.ts",
		"apps/web/src/types.ts",
		"apps/web/src/components/Card.tsx",
		"apps/web/src/pages/Home.tsx",
	}
	_, g := buildRepoGraph(t, root, rels)

	// 1. Nested apps/web/tsconfig.json (with TS 5.0 array extends!) MUST override root tsconfig.json
	blast := g.BlastRadius([]string{"apps/web/src/types.ts"}, 2)
	if !slices.Contains(blast, "apps/web/src/components/Card.tsx") {
		t.Fatalf("expected apps/web/tsconfig.json @/* to resolve to apps/web/src/types.ts (EdgeTypeImports in BlastRadius), got blast=%v", blast)
	}
	if !slices.Contains(blast, "apps/web/src/pages/Home.tsx") {
		t.Fatalf("expected 2-hop blast from types.ts -> Card.tsx -> Home.tsx, got blast=%v", blast)
	}

	// 2. Verify EdgeTypeImports was emitted for `import type`
	cardID, ok := g.FileNodeID("apps/web/src/components/Card.tsx")
	if !ok {
		t.Fatalf("missing Card.tsx file node")
	}
	typeEdges := g.OutEdges(cardID, model.EdgeTypeImports)
	if len(typeEdges) == 0 {
		t.Fatalf("expected model.EdgeTypeImports from Card.tsx -> types.ts")
	}

	// 3. Verify JSX <UserCard /> resolved a symbol call edge to UserCard
	callers := g.CallersOfSymbol("apps/web/src/components/Card.tsx", "UserCard")
	if len(callers) == 0 {
		t.Fatalf("expected JSX <UserCard /> in Home.tsx to resolve caller of UserCard")
	}
}

func TestEvalPolyglotPythonFastAPISourceRootsAndDocstrings(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "pyproject.toml", `
[project]
name = "orders-api"

[tool.pytest.ini_options]
pythonpath = ["backend"]
`)
	writeFixture(t, root, "backend/core/__init__.py", "")
	writeFixture(t, root, "backend/core/auth.py", `class TokenVerifier:
    """Verifies JWT bearer tokens."""
    def verify(self, token: str) -> bool:
        """Checks signature validity."""
        return len(token) > 0
`)
	writeFixture(t, root, "backend/api/__init__.py", "")
	writeFixture(t, root, "backend/api/orders.py", `from core.auth import TokenVerifier

def create_order(token: str) -> bool:
    v = TokenVerifier()
    return v.verify(token)
`)
	files, g := buildRepoGraph(t, root, []string{
		"backend/core/__init__.py",
		"backend/core/auth.py",
		"backend/api/__init__.py",
		"backend/api/orders.py",
	})

	// Check Python ParentSym & docstring extraction
	var authFile *astcore.FileFacts
	for _, f := range files {
		if f.Path == "backend/core/auth.py" {
			authFile = f
		}
	}
	if authFile == nil {
		t.Fatalf("missing auth.py facts")
	}
	foundMethod := false
	for _, s := range authFile.Symbols {
		if s.Name == "verify" && s.ParentSym == "TokenVerifier" {
			foundMethod = true
			if !strings.Contains(s.DocSummary, "signature") {
				t.Errorf("expected Python docstring on verify(), got %q", s.DocSummary)
			}
		}
	}
	if !foundMethod {
		t.Fatalf("expected verify method with ParentSym=TokenVerifier, got %+v", authFile.Symbols)
	}

	// Check pyproject.toml source root resolution (`core.auth` -> `backend/core/auth.py`)
	blast := g.BlastRadius([]string{"backend/core/auth.py"}, 1)
	if !slices.Contains(blast, "backend/api/orders.py") {
		t.Fatalf("expected backend/api/orders.py in BlastRadius of backend/core/auth.py, got %v", blast)
	}
}

func TestEvalCore3VueSFCAndPureGoSQLTables(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "src/pricing.ts", `export function formatPrice(cents: number): string { return "$" + cents; }`)
	writeFixture(t, root, "src/Cart.vue", "<template><div>{{ total }}</div></template>\n<script setup lang=\"ts\">\nimport { formatPrice } from './pricing';\nexport function renderCart(cents: number) { return formatPrice(cents); }\n</script>\n")
	writeFixture(t, root, "migrations/001_orders.sql", "CREATE TABLE orders (id BIGINT PRIMARY KEY, total_cents INT NOT NULL);\n")

	files, g := buildRepoGraph(t, root, []string{"src/pricing.ts", "src/Cart.vue", "migrations/001_orders.sql"})
	blast := g.BlastRadius([]string{"src/pricing.ts"}, 1)
	if !slices.Contains(blast, "src/Cart.vue") {
		t.Fatalf("expected src/Cart.vue in BlastRadius of src/pricing.ts, got %v", blast)
	}
	var sqlFF *astcore.FileFacts
	for _, f := range files {
		if f.Path == "migrations/001_orders.sql" {
			sqlFF = f
		}
	}
	if sqlFF == nil || len(sqlFF.Tables) != 1 || sqlFF.Tables[0].Name != "orders" {
		t.Fatalf("expected pure-Go SQL table orders extracted, got %+v", sqlFF)
	}
}
