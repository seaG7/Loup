package graph

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/config"
	"github.com/seaG7/Loup/internal/model"
)

func protoVarintField(fieldNum uint64, val uint64) []byte {
	var b []byte
	b = binary.AppendUvarint(b, (fieldNum<<3)|0)
	b = binary.AppendUvarint(b, val)
	return b
}

func protoBytesField(fieldNum uint64, payload []byte) []byte {
	var b []byte
	b = binary.AppendUvarint(b, (fieldNum<<3)|2)
	b = binary.AppendUvarint(b, uint64(len(payload)))
	b = append(b, payload...)
	return b
}

func makeSCIPOcc(line0 uint64, sym string, roles uint64) []byte {
	var rangeBuf []byte
	rangeBuf = binary.AppendUvarint(rangeBuf, line0)
	rangeBuf = binary.AppendUvarint(rangeBuf, 0)
	rangeBuf = binary.AppendUvarint(rangeBuf, 10)
	var occ []byte
	occ = append(occ, protoBytesField(1, rangeBuf)...)
	occ = append(occ, protoBytesField(2, []byte(sym))...)
	if roles != 0 {
		occ = append(occ, protoVarintField(3, roles)...)
	}
	return occ
}

func makeSCIPDoc(relPath string, occs [][]byte, symInfos [][]byte) []byte {
	var d []byte
	d = append(d, protoBytesField(1, []byte(relPath))...)
	for _, o := range occs {
		d = append(d, protoBytesField(2, o)...)
	}
	for _, si := range symInfos {
		d = append(d, protoBytesField(3, si)...)
	}
	return d
}

func TestWave30_P0A1_SCIPStandaloneSlimBinarySynthesis(t *testing.T) {
	// Simulate a Rust repo under slim Core-3 build tags: astcore produces 0 FileFacts for `.rs` files,
	// yet `.loup/index.scip` must synthesize NodeFile + NodeExportedSymbol + EdgeImports + EdgeCalls + symCallers!
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, ".loup"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "src", "auth.rs"), []byte("pub fn verify() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "src", "main.rs"), []byte("fn main() { verify(); helper(); }\nfn helper() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	verifySym := "rust-analyzer cargo app 0.1.0 auth/verify()."
	mainSym := "rust-analyzer cargo app 0.1.0 main/main()."
	helperSym := "rust-analyzer cargo app 0.1.0 main/helper()."

	authInfo := append(protoBytesField(1, []byte(verifySym)), protoBytesField(6, []byte("verify"))...)
	authDoc := makeSCIPDoc("src/auth.rs", [][]byte{
		makeSCIPOcc(0, verifySym, scipRoleDefinition),
	}, [][]byte{authInfo})

	mainDoc := makeSCIPDoc("src/main.rs", [][]byte{
		makeSCIPOcc(0, mainSym, scipRoleDefinition),
		makeSCIPOcc(3, verifySym, 0),  // cross-file call on line 4 of multi-line main()!
		makeSCIPOcc(4, helperSym, 0),  // intra-file call on line 5 of multi-line main()!
		makeSCIPOcc(7, helperSym, scipRoleDefinition),
	}, nil)

	var idx []byte
	idx = append(idx, protoBytesField(2, authDoc)...)
	idx = append(idx, protoBytesField(2, mainDoc)...)
	if err := os.WriteFile(filepath.Join(tmp, ".loup", "index.scip"), idx, 0o644); err != nil {
		t.Fatal(err)
	}

	// Build graph with ZERO astcore FileFacts (exact slim binary scenario for Rust/C#/Java/C++!)
	g := Build(tmp, nil)
	if _, ok := g.FileNodeID("src/auth.rs"); !ok {
		t.Fatalf("expected SCIP standalone synthesis to create NodeFile for src/auth.rs")
	}
	if _, ok := g.FileNodeID("src/main.rs"); !ok {
		t.Fatalf("expected SCIP standalone synthesis to create NodeFile for src/main.rs")
	}
	callers := g.CallersOfSymbol("src/auth.rs", "verify")
	if len(callers) == 0 || callers[0].CallerFile != "src/main.rs" {
		t.Fatalf("expected cross-file SCIP caller src/main.rs -> src/auth.rs#verify, got %+v", callers)
	}
	intraCallers := g.CallersOfSymbol("src/main.rs", "helper")
	if len(intraCallers) == 0 || intraCallers[0].CallerSym != "main" {
		t.Fatalf("expected intra-file SCIP caller main -> helper, got %+v", intraCallers)
	}
	blast := g.RankedBlastRadius([]string{"src/auth.rs"}, 1)
	if len(blast) == 0 || blast[0] != "src/main.rs" {
		t.Fatalf("expected blast radius for src/auth.rs to include src/main.rs, got %v", blast)
	}
}

func TestWave30_GoMultiFileStructAndVarIfaceAndStdlibEmbed(t *testing.T) {
	p := astcore.NewParser()
	f1, err := p.ParseFile("pkg/store.go", []byte(`package pkg
import "io"
type ReaderStore interface {
	io.Closer
	LoadData(id string) error
}
type SQLStore struct{}
func (s *SQLStore) Close() error { return nil }
func (s *SQLStore) LoadData(id string) error { return nil }
var _ ReaderStore = (*SQLStore)(nil)
`))
	if err != nil {
		t.Fatal(err)
	}
	f2, err := p.ParseFile("pkg/server.go", []byte(`package pkg
type Server struct {
	st *SQLStore
}
`))
	if err != nil {
		t.Fatal(err)
	}
	f3, err := p.ParseFile("pkg/handler.go", []byte(`package pkg
func (srv *Server) Handle() {
	_ = srv.st.LoadData("1")
}
`))
	if err != nil {
		t.Fatal(err)
	}

	g := Build("", []*astcore.FileFacts{f1, f2, f3})
	// 1. Multi-file Go struct field resolution (`srv.st.LoadData` in handler.go -> SQLStore.LoadData in store.go)
	callers := g.CallersOfSymbol("pkg/store.go", "SQLStore.LoadData")
	foundHandler := false
	for _, c := range callers {
		if c.CallerFile == "pkg/handler.go" {
			foundHandler = true
		}
	}
	if !foundHandler {
		t.Fatalf("expected cross-file struct field call pkg/handler.go -> SQLStore.LoadData, got %+v", callers)
	}
	// 2. Interface embedding `io.Closer` + `var _ ReaderStore = (*SQLStore)(nil)` resolves SQLStore as implementor!
	impls := g.ImplementorsOf("pkg/store.go", "ReaderStore")
	foundSQL := false
	for _, im := range impls {
		if im.Name == "SQLStore" {
			foundSQL = true
		}
	}
	if !foundSQL {
		t.Fatalf("expected SQLStore implementing ReaderStore (embedding io.Closer), got %+v", impls)
	}
}

func TestWave30_TSAbstractClassExportAliasAndPythonDecoratorsAnnotated(t *testing.T) {
	p := astcore.NewParser()

	// TS abstract class + `export { internalFn as publicApi }`
	tsFF, err := p.ParseFile("src/base.ts", []byte(`export abstract class BaseWorker {
  abstract run(): void;
}
function internalFn() { return 1; }
export { internalFn as publicApi };
`))
	if err != nil {
		t.Fatal(err)
	}
	hasAbstract, hasPublicAlias := false, false
	for _, s := range tsFF.Symbols {
		if s.Name == "BaseWorker" && s.Kind == "class" && s.Exported {
			hasAbstract = true
		}
		if s.Name == "publicApi" && s.Exported {
			hasPublicAlias = true
		}
	}
	if !hasAbstract || !hasPublicAlias {
		t.Fatalf("expected BaseWorker=%v publicApi=%v, got %+v", hasAbstract, hasPublicAlias, tsFF.Symbols)
	}

	// Python decorators included in StartLine + Annotated[Svc, Depends(...)] + self.svc = svc
	pyFF, err := p.ParseFile("app/api.py", []byte(`from typing import Annotated
from fastapi import Depends
from ..services import BillingService

@app.get("/charge")
def charge_endpoint(svc: Annotated[BillingService, Depends(get_billing)]):
    return svc.charge_card(10)

class Controller:
    def __init__(self, billing: BillingService):
        self.billing = billing
    def run(self):
        return self.billing.charge_card(20)
`))
	if err != nil {
		t.Fatal(err)
	}
	var epStart int
	var epSym *astcore.SymbolDecl
	for i := range pyFF.Symbols {
		if pyFF.Symbols[i].Name == "charge_endpoint" {
			epStart = pyFF.Symbols[i].StartLine
			epSym = &pyFF.Symbols[i]
		}
	}
	if epStart != 5 || epSym == nil || !epSym.HasArity || epSym.MinArgs != 1 || epSym.MaxArgs != 1 {
		t.Fatalf("expected charge_endpoint StartLine=5 and arity 1..1 (not decorator args), got start=%d sym=%+v", epStart, epSym)
	}
	resolvedBillingCalls := 0
	for _, r := range pyFF.Refs {
		if r.Name == "charge_card" && r.Qualifier == "BillingService" {
			resolvedBillingCalls++
		}
	}
	if resolvedBillingCalls < 2 {
		t.Fatalf("expected both Annotated[...] and self.billing = billing to resolve qualifier BillingService, got %+v", pyFF.Refs)
	}
}

func TestWave30_WarmGraphFingerprintShortCircuit(t *testing.T) {
	ff := &astcore.FileFacts{Path: "a.go", Lang: astcore.LangGo}
	oids := map[string]string{"a.go": "deadbeef1234"}
	dirty := map[string]bool{}
	defCfg := config.Default()
	fp1 := ComputeGraphFingerprintWithSnapshot("", "spec1", "", []*astcore.FileFacts{ff}, &defCfg, nil, oids, dirty)
	// Mutating OID changes fingerprint; keeping OID clean stays identical even with extra refs!
	ff.Refs = []astcore.SymbolRef{{Name: "Foo", Kind: "call"}}
	fp2 := ComputeGraphFingerprintWithSnapshot("", "spec1", "", []*astcore.FileFacts{ff}, &defCfg, nil, oids, dirty)
	if fp1 != fp2 {
		t.Fatalf("expected clean-file BlobOID short-circuit to produce identical fingerprint")
	}
	oids["a.go"] = "cafebabe5678"
	fp3 := ComputeGraphFingerprintWithSnapshot("", "spec1", "", []*astcore.FileFacts{ff}, &defCfg, nil, oids, dirty)
	if fp1 == fp3 {
		t.Fatalf("expected changed BlobOID to invalidate fingerprint")
	}
	_ = model.EdgeCalls
}
