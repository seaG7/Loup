package review

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/gitrepo"
	"github.com/seaG7/Loup/internal/model"
)

func TestWave38TSInterfaceTypeAndEnumContracts(t *testing.T) {
	p := astcore.NewParser()
	baseSrc := []byte(`
export interface User {
  id: string;
  name: string;
}
export type Role = "admin" | "member";
export enum Status { Active = 1, Disabled = 2 }
`)
	// Optional-only addition to User interface -> additive (non-breaking), Role & Status unchanged.
	optHeadSrc := []byte(`
export interface User {
  id: string;
  name: string;
  avatarUrl?: string;
}
export type Role = "admin" | "member";
export enum Status { Active = 1, Disabled = 2 }
`)
	// Required field added + Role union changed + Status enum changed -> breaking!
	brkHeadSrc := []byte(`
export interface User {
  id: string;
  name: string;
  orgId: string;
}
export type Role = "admin" | "owner";
export enum Status { Active = 1, Suspended = 3 }
`)
	bf, err := p.ParseFile("src/types.ts", baseSrc)
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	of, err := p.ParseFile("src/types.ts", optHeadSrc)
	if err != nil {
		t.Fatalf("parse opt head: %v", err)
	}
	kf, err := p.ParseFile("src/types.ts", brkHeadSrc)
	if err != nil {
		t.Fatalf("parse brk head: %v", err)
	}

	changes := []gitrepo.FileChange{{Path: "src/types.ts", Kind: gitrepo.ChangeModified}}
	optPkt := BuildWithOptions(changes, map[string]*astcore.FileFacts{"src/types.ts": bf}, map[string]*astcore.FileFacts{"src/types.ts": of}, nil, nil, BuildOptions{})
	if len(optPkt.SurfaceDelta) != 1 {
		t.Fatalf("expected 1 delta for optional TS property, got %+v", optPkt.SurfaceDelta)
	}
	if isBreakingSurfaceDelta(optPkt.SurfaceDelta[0]) {
		t.Fatalf("adding optional TS interface property `avatarUrl?: string` must NOT be breaking: %+v", optPkt.SurfaceDelta[0])
	}

	brkPkt := BuildWithOptions(changes, map[string]*astcore.FileFacts{"src/types.ts": bf}, map[string]*astcore.FileFacts{"src/types.ts": kf}, nil, nil, BuildOptions{})
	if len(brkPkt.SurfaceDelta) < 3 {
		t.Fatalf("expected >=3 deltas (interface + type + enum), got %+v", brkPkt.SurfaceDelta)
	}
	for _, d := range brkPkt.SurfaceDelta {
		if !isBreakingSurfaceDelta(d) {
			t.Errorf("expected breaking delta for %s, got non-breaking: %+v", d.Name, d)
		}
	}
}

func TestWave38PythonStructuredModels(t *testing.T) {
	p := astcore.NewParser()
	baseSrc := []byte(`
from dataclasses import dataclass
from pydantic import BaseModel

class Invoice(BaseModel):
    id: str
    amount: int

@dataclass
class LineItem:
    sku: str
    qty: int
`)
	headSrc := []byte(`
from dataclasses import dataclass
from pydantic import BaseModel

class Invoice(BaseModel):
    id: str
    amount: float

@dataclass
class LineItem:
    sku: str
    qty: int
    discount: float = 0.0
`)
	bf, _ := p.ParseFile("billing/models.py", baseSrc)
	hf, _ := p.ParseFile("billing/models.py", headSrc)
	changes := []gitrepo.FileChange{{Path: "billing/models.py", Kind: gitrepo.ChangeModified}}
	pkt := BuildWithOptions(changes, map[string]*astcore.FileFacts{"billing/models.py": bf}, map[string]*astcore.FileFacts{"billing/models.py": hf}, nil, nil, BuildOptions{})
	if len(pkt.SurfaceDelta) < 2 {
		t.Fatalf("expected BaseModel & @dataclass deltas, got %+v", pkt.SurfaceDelta)
	}
}

func TestWave38GoTailHashReformatAndBreakingInterface(t *testing.T) {
	p := astcore.NewParser()
	// >8 struct fields: changing 10th field MUST be detected via SHA-256 tail digest!
	baseGo := []byte(`package api

type BigConfig struct {
	F1 string
	F2 string
	F3 string
	F4 string
	F5 string
	F6 string
	F7 string
	F8 string
	F9 string
	F10 int
}

type Store interface {
	Get(id string) error
}

func Process(
	userID string,
	amount int,
) error {
	return nil
}
`)
	// Multiline reformat + param rename on Process -> ZERO FP!
	// 10th struct field retyped + Store interface method added -> BOTH detected as breaking!
	headGo := []byte(`package api

type BigConfig struct {
	F1 string
	F2 string
	F3 string
	F4 string
	F5 string
	F6 string
	F7 string
	F8 string
	F9 string
	F10 string
}

type Store interface {
	Get(id string) error
	Delete(id string) error
}

func Process(uid string, total int) error {
	return nil
}
`)
	bf, err := p.ParseFile("api/store.go", baseGo)
	if err != nil {
		t.Fatalf("parse base go: %v", err)
	}
	hf, err := p.ParseFile("api/store.go", headGo)
	if err != nil {
		t.Fatalf("parse head go: %v", err)
	}
	changes := []gitrepo.FileChange{{Path: "api/store.go", Kind: gitrepo.ChangeModified}}
	pkt := BuildWithOptions(changes, map[string]*astcore.FileFacts{"api/store.go": bf}, map[string]*astcore.FileFacts{"api/store.go": hf}, nil, nil, BuildOptions{})

	seen := make(map[string]SurfaceDeltaItem)
	for _, d := range pkt.SurfaceDelta {
		seen[d.Name] = d
	}
	if _, fp := seen["Process"]; fp {
		t.Errorf("param-rename + reformat on Go func Process produced false-positive delta: %+v", seen["Process"])
	}
	if d, ok := seen["BigConfig"]; !ok || !isBreakingSurfaceDelta(d) {
		t.Errorf("expected breaking delta for >8-field Go struct BigConfig (10th field retyped), got ok=%v d=%+v", ok, d)
	}
	if d, ok := seen["Store"]; !ok || !isBreakingSurfaceDelta(d) {
		t.Errorf("expected breaking delta for Go interface Store adding Delete method, got ok=%v d=%+v", ok, d)
	}
}

func TestWave38SQLAndOpenAPISchemaDeltas(t *testing.T) {
	baseSQL := []byte("-- old comment\nCREATE TABLE users (id INT PRIMARY KEY, email TEXT);\n")
	commentOnlySQL := []byte("-- updated explanatory comment\nCREATE TABLE users (id INT PRIMARY KEY, email TEXT);\n")
	changedSQL := []byte("CREATE TABLE users (id INT PRIMARY KEY, email TEXT);\nALTER TABLE users ADD COLUMN role TEXT;\nCREATE INDEX idx_users_role ON users(role);\n")

	if d := computeSchemaSurfaceDeltas(
		gitrepo.FileChange{Path: "migrations/001.sql", Kind: gitrepo.ChangeModified},
		baseSQL,
		commentOnlySQL,
	); len(d) != 0 {
		t.Errorf("comment-only SQL edit must produce 0 schema deltas, got %+v", d)
	}
	sqlDeltas := computeSchemaSurfaceDeltas(
		gitrepo.FileChange{Path: "migrations/001.sql", Kind: gitrepo.ChangeModified},
		baseSQL,
		changedSQL,
	)
	if len(sqlDeltas) < 2 {
		t.Fatalf("expected SQL column + index deltas, got %+v", sqlDeltas)
	}

	baseAPI := []byte("openapi: 3.0.0\npaths:\n  /v1/users:\n    get:\n      description: old desc\ncomponents:\n  schemas:\n    User:\n      type: object\n      properties:\n        id:\n          type: string\n")
	descOnlyAPI := []byte("openapi: 3.0.0\npaths:\n  /v1/users:\n    get:\n      description: brand new prose description\ncomponents:\n  schemas:\n    User:\n      type: object\n      properties:\n        id:\n          type: string\n")
	changedAPI := []byte("openapi: 3.0.0\npaths:\n  /v1/users:\n    get:\n      description: list\n    post:\n      description: create\ncomponents:\n  schemas:\n    User:\n      type: object\n      properties:\n        id:\n          type: string\n")

	if d := computeSchemaSurfaceDeltas(
		gitrepo.FileChange{Path: "api/openapi.yaml", Kind: gitrepo.ChangeModified},
		baseAPI,
		descOnlyAPI,
	); len(d) != 0 {
		t.Errorf("description-only OpenAPI edit must produce 0 schema deltas, got %+v", d)
	}
	apiDeltas := computeSchemaSurfaceDeltas(
		gitrepo.FileChange{Path: "api/openapi.yaml", Kind: gitrepo.ChangeModified},
		baseAPI,
		changedAPI,
	)
	if len(apiDeltas) != 1 || !strings.Contains(apiDeltas[0].Name, "POST /v1/users") {
		t.Fatalf("expected POST /v1/users delta, got %+v", apiDeltas)
	}
}

func TestWave38BehavioralLockRemovalErrCheckAndMarkdownCap(t *testing.T) {
	baseGo := []byte(`package worker

import (
	"context"
	"sync"
	"time"
)

type Worker struct{ mu sync.Mutex }

func (w *Worker) Run(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	vErr := doWork(ctx)
	if vErr != nil {
		return vErr
	}
	return nil
}
`)
	headGo := []byte(`package worker

import "context"

type Worker struct{}

func (w *Worker) Run(ctx context.Context) error {
	_ = doWork(ctx)
	return nil
}
`)
	p := astcore.NewParser()
	bf, _ := p.ParseFile("worker/run.go", baseGo)
	hf, _ := p.ParseFile("worker/run.go", headGo)
	changes := []gitrepo.FileChange{{Path: "worker/run.go", Kind: gitrepo.ChangeModified}}
	pkt := BuildWithOptions(changes, map[string]*astcore.FileFacts{"worker/run.go": bf}, map[string]*astcore.FileFacts{"worker/run.go": hf}, nil, nil, BuildOptions{
		BaseRawByPath: map[string][]byte{"worker/run.go": baseGo},
		HeadRawByPath: map[string][]byte{"worker/run.go": headGo},
	})
	hasErrRemoved := false
	hasSyncRemoved := false
	for _, b := range pkt.BehavioralDeltas {
		if b.Kind == "error_checks_decreased" {
			hasErrRemoved = true
		}
		if b.Kind == "sync_or_timeout_removed" {
			hasSyncRemoved = true
		}
	}
	if !hasErrRemoved {
		t.Errorf("expected error_checks_decreased for vErr != nil, got %+v", pkt.BehavioralDeltas)
	}
	if !hasSyncRemoved {
		t.Errorf("expected sync_or_timeout_removed for removed Lock()/WithTimeout, got %+v", pkt.BehavioralDeltas)
	}
	if len(pkt.DeliveryRiskReasons) == 0 {
		t.Errorf("expected explicit DeliveryRiskReasons, got empty")
	}
	if txt := pkt.FormatTextWithBudget(0); !strings.Contains(txt, pkt.DeliveryRiskReasons[0]) {
		t.Errorf("expected DeliveryRiskReasons rendered in text output, got:\n%s", txt)
	}

	// Verify UTF-8 & unclosed fence safety in CapMarkdownBytes + strict maxBytes cap even on tiny budgets.
	md := "# Заголовок\n```go\n" + strings.Repeat("привет мир\n", 40) + "```\n"
	capped := CapMarkdownBytes(md, 180, "\n> truncated\n")
	if !utf8.ValidString(capped) || len(capped) > 180 {
		t.Fatalf("CapMarkdownBytes violated UTF-8 or maxBytes (len=%d)", len(capped))
	}
	if strings.Count(capped, "```")%2 != 0 {
		t.Fatalf("CapMarkdownBytes left an unclosed code fence:\n%s", capped)
	}
	// Verify TS method overload deletion is classified as BREAKING!
	if isOptionalAdditiveTSInterfaceChange(
		"interface Parser { parse(x: string): number; parse(x: number): string }",
		"interface Parser { parse(x: number): string }",
	) {
		t.Errorf("deleting a TS interface method overload must NOT be classified as optional-additive")
	}
	// Verify OpenAPI enum change produces a delta & SQL quoted comma + NOT NULL preserved.
	enumBase := []byte("openapi: 3.0.0\ncomponents:\n  schemas:\n    Mode:\n      type: string\n      enum: [fast, safe]\n")
	enumHead := []byte("openapi: 3.0.0\ncomponents:\n  schemas:\n    Mode:\n      type: string\n      enum: [fast]\n")
	if d := computeSchemaSurfaceDeltas(gitrepo.FileChange{Path: "api/openapi.yaml", Kind: gitrepo.ChangeModified}, enumBase, enumHead); len(d) != 1 {
		t.Errorf("expected 1 delta for OpenAPI enum value removal, got %+v", d)
	}
	sqlBase := []byte("CREATE TABLE t (price DECIMAL(10, 2) DEFAULT 'a,b' NULL);")
	sqlHead := []byte("CREATE TABLE t (price DECIMAL(10, 2) DEFAULT 'a,b' NOT NULL);")
	if d := computeSchemaSurfaceDeltas(gitrepo.FileChange{Path: "migrations/002.sql", Kind: gitrepo.ChangeModified}, sqlBase, sqlHead); len(d) == 0 {
		t.Errorf("expected delta for SQL NULL -> NOT NULL on DECIMAL(10, 2) with quoted comma")
	}

	// Verify GitHub inline review --event COMMENT override & HumanReviewTier/SurfaceDelta body inclusion.
	gh := BuildGitHubInlineReviewWithOptions(
		[]model.Finding{{RuleID: "SEC", Severity: model.SevBlocker, File: "worker/run.go", Line: 5, Message: "unsafe"}},
		model.RiskSummary{Score: 60, Tier: "high"},
		1,
		map[string][]byte{"worker/run.go": headGo},
		map[string]map[int]bool{"worker/run.go": {5: true}},
		GitHubReviewOptions{EventOverride: "COMMENT", Packet: pkt},
	)
	if gh.Event != "COMMENT" {
		t.Fatalf("expected EventOverride=COMMENT, got %q", gh.Event)
	}
	if !strings.Contains(gh.Body, "Human Review Tier") {
		t.Errorf("expected Human Review Tier in GitHub review body, got:\n%s", gh.Body)
	}
}
