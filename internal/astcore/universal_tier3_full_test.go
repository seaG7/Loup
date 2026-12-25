//go:build !grammar_subset

package astcore

import "testing"

// TestUniversalTier3PHPFallbackFullBuild verifies Tier-3 PHP parsing in full builds (outside slim grammar_subset).
func TestUniversalTier3PHPFallbackFullBuild(t *testing.T) {
	p := NewParser()
	phpSrc := []byte(`<?php
use App\Pay\Gateway;

function sendRequest($ch) {
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
}
`)
	pf, err := p.ParseFile("src/Client.php", phpSrc)
	if err != nil || pf == nil {
		t.Fatalf("PHP parse failed: %v", err)
	}
	if len(pf.Imports) == 0 {
		t.Errorf("expected PHP use import extracted, got 0")
	}
	if len(pf.Signals) == 0 || pf.Signals[0].Kind != "auth_tls_downgrade" {
		t.Errorf("expected PHP TLS downgrade detected, got %+v", pf.Signals)
	}
}
