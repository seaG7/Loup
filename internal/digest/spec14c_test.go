package digest

import "testing"

func TestSpec14C_CompactStreamSkipsBinaryNUL(t *testing.T) {
	bin := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D}
	out, ok := CompactStream([]string{"git", "show", "HEAD:logo.png"}, bin, 2000, nil)
	if ok || out != "" {
		t.Fatalf("expected CompactStream to skip binary payload with NUL byte, got ok=%v out=%q", ok, out)
	}
}
