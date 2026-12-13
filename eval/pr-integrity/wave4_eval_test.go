package printegrity

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

// TestEvalWave4PolyglotAndOfflineRegression verifies Wave 2+4 polyglot recall across
// Rust, Java, C#, PHP, silent fallbacks, lockfile tampering, and strict LOUP_OFFLINE=1 fail-closed.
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
			name:     "rust_inline_cfg_test_ignore",
			file:     "src/lib.rs",
			base:     "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn test_add() { assert_eq!(super::add(1, 2), 3); }\n}\n",
			head:     "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore = \"flaky\"]\n    fn test_add() { assert_eq!(super::add(1, 2), 3); }\n}\n",
			wantRule: "TEST_SKIP_ADDED",
		},
		{
			name:     "java_multiline_disabled_test",
			file:     "src/test/java/BillingTest.java",
			base:     "class BillingTest {\n  @Test\n  void testFee() { assertEquals(10, calc(5)); }\n}\n",
			head:     "class BillingTest {\n  @Test\n  @Disabled\n  void testFee() { assertEquals(10, calc(5)); }\n}\n",
			wantRule: "TEST_SKIP_ADDED",
		},
		{
			name:     "csharp_tls_bypass",
			file:     "Services/Client.cs",
			base:     "public class Client { public void Init() {} }\n",
			head:     "public class Client { public void Init() { handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; } }\n",
			wantRule: "AUTH_OR_TLS_DOWNGRADED",
		},
		{
			name:     "php_curl_ssl_verify_false",
			file:     "src/Http.php",
			base:     "<?php\nfunction fetch($ch) { return curl_exec($ch); }\n",
			head:     "<?php\nfunction fetch($ch) { curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); return curl_exec($ch); }\n",
			wantRule: "AUTH_OR_TLS_DOWNGRADED",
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
	_ = verify.CheckPhantomPackages(t.Context(), "package.json", []byte(`{}`), []byte(`{"dependencies":{"evil-pkg":"1.0.0"}}`), true, srv.Client(), ep)
	if egressCount.Load() != 0 {
		t.Fatalf("LOUP_OFFLINE violated: made %d HTTP request(s)", egressCount.Load())
	}

	// Silent fallback recall
	sf := verify.CheckSilentFallbacks("src/service.ts", nil, []byte("try { pay(); } catch (err) {}\n"))
	if len(sf) != 1 || !strings.Contains(sf[0].RuleID, "SILENT_ERROR_FALLBACK") {
		t.Fatalf("expected SILENT_ERROR_FALLBACK, got %+v", sf)
	}
}
