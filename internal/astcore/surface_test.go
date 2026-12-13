package astcore

import (
	"slices"
	"strings"
	"testing"
)

func TestWave3SurfaceExtractionSignaturesRoutesColumnsEnv(t *testing.T) {
	p := NewParser()

	// 1. Go struct/interface/const signatures + env keys
	goSrc := []byte(`package billing

import "os"

const CurrencyUSD = "USD"

type BillingStore interface {
	Save(id string) error
	Load(id string) (Invoice, error)
}

type Invoice struct {
	ID     string
	Amount int64
	secret string
}

func LoadConfig() string {
	return os.Getenv("BILLING_API_KEY")
}
`)
	gf, err := p.ParseFile("internal/billing/store.go", goSrc)
	if err != nil {
		t.Fatalf("parse go: %v", err)
	}
	var gotIface, gotStruct, gotConst string
	for _, s := range gf.Symbols {
		switch s.Name {
		case "BillingStore":
			if s.Kind != "interface" {
				t.Errorf("BillingStore kind = %q, want interface", s.Kind)
			}
			gotIface = s.Signature
		case "Invoice":
			if s.Kind != "struct" {
				t.Errorf("Invoice kind = %q, want struct", s.Kind)
			}
			gotStruct = s.Signature
		case "CurrencyUSD":
			gotConst = s.Signature
		}
	}
	if !strings.Contains(gotIface, "Save(id string) error") || !strings.Contains(gotIface, "Load(id string)") {
		t.Errorf("unexpected Go interface sig: %q", gotIface)
	}
	if !strings.Contains(gotStruct, "ID string") || !strings.Contains(gotStruct, "Amount int64") || strings.Contains(gotStruct, "secret") {
		t.Errorf("unexpected Go struct sig (should show exported fields only): %q", gotStruct)
	}
	if !strings.Contains(gotConst, `const CurrencyUSD = "USD"`) {
		t.Errorf("unexpected Go const sig: %q", gotConst)
	}
	if !slices.Contains(gf.EnvKeys, "BILLING_API_KEY") {
		t.Errorf("expected BILLING_API_KEY in Go EnvKeys, got %v", gf.EnvKeys)
	}

	// 2. Python FastAPI/Flask routes + env keys
	pySrc := []byte(`import os
from fastapi import FastAPI
app = FastAPI()

@app.get("/v1/users")
def list_users():
    key = os.getenv("USERS_SECRET")
    return os.environ["USERS_REGION"]

@app.route("/v1/orders", methods=["GET", "POST"])
def orders():
    pass
`)
	pf, err := p.ParseFile("app/api.py", pySrc)
	if err != nil {
		t.Fatalf("parse py: %v", err)
	}
	if len(pf.Routes) != 3 {
		t.Errorf("expected 3 Python routes (GET /v1/users, GET /v1/orders, POST /v1/orders), got %+v", pf.Routes)
	}
	if !slices.Contains(pf.EnvKeys, "USERS_SECRET") || !slices.Contains(pf.EnvKeys, "USERS_REGION") {
		t.Errorf("expected Python env keys, got %v", pf.EnvKeys)
	}

	// 3. Rust Actix + Axum routes + env keys
	rsSrc := []byte(`use actix_web::{get, post};

#[get("/v1/health")]
pub async fn health() {}

pub fn router() {
    let key = std::env::var("RUST_DB_URL").unwrap();
    app.route("/v1/items", get(list_items).post(create_item));
}
`)
	rf, err := p.ParseFile("src/api.rs", rsSrc)
	if err != nil {
		t.Fatalf("parse rust: %v", err)
	}
	if len(rf.Routes) != 3 {
		t.Errorf("expected 3 Rust routes, got %+v", rf.Routes)
	}
	if !slices.Contains(rf.EnvKeys, "RUST_DB_URL") {
		t.Errorf("expected RUST_DB_URL in Rust EnvKeys, got %v", rf.EnvKeys)
	}

	// 4. SQL table columns (CREATE TABLE + ALTER TABLE ADD COLUMN, skipping table constraints)
	sqlSrc := []byte(`-- CREATE TABLE commented_out (id INT);
CREATE TABLE users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT NOW(),
    CONSTRAINT users_email_uniq UNIQUE (email)
);
ALTER TABLE users ADD COLUMN role VARCHAR(32) NOT NULL;
`)
	sf, err := p.ParseFile("migrations/001_users.sql", sqlSrc)
	if err != nil {
		t.Fatalf("parse sql: %v", err)
	}
	if len(sf.Tables) != 1 || sf.Tables[0].Name != "users" {
		t.Fatalf("expected 1 users table, got %+v", sf.Tables)
	}
	cols := sf.Tables[0].Columns
	if len(cols) != 4 || !slices.Contains(cols, "email TEXT") || !slices.Contains(cols, "role VARCHAR(32)") {
		t.Errorf("unexpected SQL columns: %v", cols)
	}

	// 5. Wave 3 Red-Team regressions:
	//    - SQL: ALTER TABLE ADD CONSTRAINT must NOT become a column; NUMERIC(10, 2) must stay balanced; TEMP TABLE supported!
	sqlRT := []byte(`CREATE TEMP TABLE ledger (
    amount NUMERIC(10, 2) NOT NULL, -- note with ) inside comment
    tag TEXT DEFAULT 'a--b'
);
ALTER TABLE ledger ADD CONSTRAINT pk_ledger PRIMARY KEY (amount);
ALTER TABLE ledger ADD COLUMN fee NUMERIC(8, 4);
`)
	srf, err := p.ParseFile("migrations/002_ledger.sql", sqlRT)
	if err != nil {
		t.Fatalf("parse sql rt: %v", err)
	}
	if len(srf.Tables) != 1 || srf.Tables[0].Name != "ledger" {
		t.Fatalf("expected 1 ledger table, got %+v", srf.Tables)
	}
	if len(srf.Tables[0].Columns) != 3 || !slices.Contains(srf.Tables[0].Columns, "amount NUMERIC(10, 2)") || !slices.Contains(srf.Tables[0].Columns, "fee NUMERIC(8, 4)") {
		t.Errorf("unexpected SQL RT columns (constraint leaked or NUMERIC split?): %v", srf.Tables[0].Columns)
	}

	//    - Rust: inline #[cfg(test)] mod tests must NOT leak mock routes or test env vars into prod FileFacts!
	rsRT := []byte(`#[get("/v1/prod")]
pub fn prod() { let _ = std::env::var("PROD_KEY"); }

#[cfg(test)]
mod tests {
    #[get("/v1/mock-only")]
    fn mock_route() { let _ = std::env::var("TEST_ONLY_SECRET"); }
}
`)
	rrf, err := p.ParseFile("src/service.rs", rsRT)
	if err != nil {
		t.Fatalf("parse rust rt: %v", err)
	}
	if len(rrf.Routes) != 1 || rrf.Routes[0].Path != "/v1/prod" {
		t.Errorf("expected #[cfg(test)] route masked out, got %+v", rrf.Routes)
	}
	if slices.Contains(rrf.EnvKeys, "TEST_ONLY_SECRET") || !slices.Contains(rrf.EnvKeys, "PROD_KEY") {
		t.Errorf("expected TEST_ONLY_SECRET masked out and PROD_KEY kept, got %v", rrf.EnvKeys)
	}

	//    - Go generics preserved in TypeSpec signature & TS destructured process.env keys!
	goGen := []byte("package cache\ntype Box[K comparable, V any] struct { Items map[K]V }\n")
	ggf, _ := p.ParseFile("cache.go", goGen)
	if len(ggf.Symbols) != 1 || !strings.Contains(ggf.Symbols[0].Signature, "Box[K comparable, V any]") {
		t.Errorf("expected generic TypeParams preserved, got %+v", ggf.Symbols)
	}
	tsEnv := []byte("const { STRIPE_KEY, APP_URL = 'x' } = process.env; // process.env.COMMENTED_OUT\n")
	tf, _ := p.ParseFile("src/cfg.ts", tsEnv)
	if !slices.Contains(tf.EnvKeys, "STRIPE_KEY") || !slices.Contains(tf.EnvKeys, "APP_URL") || slices.Contains(tf.EnvKeys, "COMMENTED_OUT") {
		t.Errorf("unexpected TS destructured/commented EnvKeys: %v", tf.EnvKeys)
	}
}
