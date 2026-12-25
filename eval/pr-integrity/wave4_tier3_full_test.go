//go:build !grammar_subset

package printegrity

import (
	"testing"

	"github.com/seaG7/Loup/internal/astcore"
	"github.com/seaG7/Loup/internal/model"
	"github.com/seaG7/Loup/internal/verify"
)

// TestEvalWave4Tier3PHPRecallFullBuild verifies Tier-3 PHP recall in full builds (outside slim grammar_subset).
func TestEvalWave4Tier3PHPRecallFullBuild(t *testing.T) {
	p := astcore.NewParser()
	bf, _ := p.ParseFile("src/Http.php", []byte("<?php\nfunction fetch($ch) { return curl_exec($ch); }\n"))
	hf, _ := p.ParseFile("src/Http.php", []byte("<?php\nfunction fetch($ch) { curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); return curl_exec($ch); }\n"))
	fs := verify.CheckASTIntegrity([]verify.FilePair{{Path: "src/Http.php", Base: bf, Head: hf}})
	for _, f := range fs {
		if f.RuleID == "AUTH_OR_TLS_DOWNGRADED" && f.Severity == model.SevBlocker {
			return
		}
	}
	t.Fatalf("expected AUTH_OR_TLS_DOWNGRADED blocker for PHP TLS downgrade, got %+v", fs)
}
