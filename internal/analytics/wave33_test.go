package analytics

import (
	"strings"
	"testing"
)

func TestWave33_ScrubCmdTextSecrets(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	glpat := "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
	gkey := "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"

	cases := []struct {
		name      string
		input     string
		forbidden string
	}{
		{"plain_password_eq", "password=mySecret123", "mySecret123"},
		{"env_api_token", "MY_API_TOKEN=supersecretvalue99 go test", "supersecretvalue99"},
		{"env_generic_key", "STRIPE_SECRET_KEY=rk_test_abc12345 JWT_SIGNING_KEY=myjwtkey99", "myjwtkey99"},
		{"database_url", "DATABASE_URL=postgres://admin:s3cr3t@db.local/app", "s3cr3t"},
		{"jwt", "curl -H " + jwt, "eyJzdWI"},
		{"gitlab_pat", "git clone " + glpat, glpat},
		{"google_key", "key=" + gkey, gkey},
	}

	for _, tc := range cases {
		got := ScrubCmdText(tc.input)
		if strings.Contains(got, tc.forbidden) {
			t.Errorf("%s: ScrubCmdText(%q) leaked secret -> %q", tc.name, tc.input, got)
		}
	}

	// Safe short telemetry strings remain untouched
	for _, safe := range []string{"hook:pre", "ctx_symbol", "go test ./...", "check"} {
		if got := ScrubCmdText(safe); got != safe {
			t.Errorf("ScrubCmdText(%q) modified safe string -> %q", safe, got)
		}
	}
}
