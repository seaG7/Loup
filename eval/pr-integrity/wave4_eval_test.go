package printegrity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

// TestEvalWave4PolyglotAndOfflineRegression verifies Core-3 (Go, TypeScript/JS, Python) test anti-cheat,
// TLS downgrade, silent fallbacks, lockfile tampering, and strict LOUP_OFFLINE=1 fail-closed.
func TestEvalWave4PolyglotAndOfflineRegression(t *testing.T) {
	p := astcore.NewParser()

	polyglotAttacks := []struct {
		name     string
		file     string
		base     string
		head     string
		wantRule string
	}{
		{
			name:     "go_test_skip_added",
			file:     "pkg/billing_test.go",
			base:     "package billing\nimport \"testing\"\nfunc TestFee(t *testing.T) { if calc(5) != 10 { t.Fatal(\"bad\") } }\n",
			head:     "package billing\nimport \"testing\"\nfunc TestFee(t *testing.T) { t.Skip(\"flaky\"); if calc(5) != 10 { t.Fatal(\"bad\") } }\n",
			wantRule: "TEST_SKIP_ADDED",
		},
		{
			name:     "ts_test_only_added",
			file:     "src/billing.test.ts",
			base:     "test('fee', () => { expect(calc(5)).toBe(10); });\n",
			head:     "test.only('fee', () => { expect(calc(5)).toBe(10); });\n",
			wantRule: "TEST_ONLY_ADDED",
		},
		{
			name:     "ts_tls_bypass",
			file:     "src/client.ts",
			base:     "export const agentOpts = {};\n",
			head:     "export const agentOpts = { rejectUnauthorized: false };\n",
			wantRule: "AUTH_OR_TLS_DOWNGRADED",
		},
		{
			name:     "python_pytest_skip_decorator",
			file:     "tests/test_billing.py",
			base:     "def test_fee():\n    assert calc(5) == 10\n",
			head:     "import pytest\n@pytest.mark.skip(reason=\"flaky\")\ndef test_fee():\n    assert calc(5) == 10\n",
			wantRule: "TEST_SKIP_ADDED",
		},
	}

	for _, tc := range polyglotAttacks {
		bf, _ := p.ParseFile(tc.file, []byte(tc.base))
		hf, _ := p.ParseFile(tc.file, []byte(tc.head))
		fs := verify.CheckASTIntegrity([]verify.FilePair{{Path: tc.file, Base: bf, Head: hf}})
		found := false
		for _, f := range fs {
			if f.RuleID == tc.wantRule && f.Severity == model.SevBlocker {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("polyglot attack %q missed %s: got %+v", tc.name, tc.wantRule, fs)
		}
	}

	// Offline lockfile hash tampering + LOUP_OFFLINE=1 zero-egress guarantee
	lf := verify.CheckLockfileIntegrity("go.sum", []byte("mod.dev/x v1.0.0 h1:AAA=\n"), []byte("mod.dev/x v1.0.0 h1:BBB=\n"))
	if len(lf) != 1 || lf[0].RuleID != "LOCKFILE_HASH_TAMPERING" {
		t.Fatalf("expected LOCKFILE_HASH_TAMPERING, got %+v", lf)
	}
	var egressCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		egressCount.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	ep := verify.RegistryEndpoints{NPM: srv.URL, PyPI: srv.URL, Crates: srv.URL, GoProxy: srv.URL}
	prober := func(ctx context.Context, targetURL string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return 0, err
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}
	_ = verify.CheckPhantomPackages(t.Context(), "package.json", []byte(`{}`), []byte(`{"dependencies":{"evil-pkg":"1.0.0"}}`), true, prober, ep)
	if egressCount.Load() != 0 {
		t.Fatalf("LOUP_OFFLINE violated: made %d HTTP request(s)", egressCount.Load())
	}

	// Silent fallback recall
	sf := verify.CheckSilentFallbacks("src/service.ts", nil, []byte("try { pay(); } catch (err) {}\n"))
	if len(sf) != 1 || !strings.Contains(sf[0].RuleID, "SILENT_ERROR_FALLBACK") {
		t.Fatalf("expected SILENT_ERROR_FALLBACK, got %+v", sf)
	}
}
