package graph

import "testing"

func FuzzDecodeSCIPProto(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x05, 0x0a, 0x03, 'a', '.', 'g'})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64*1024 {
			return
		}
		_, _, _ = decodeSCIPIndexWithMeta(raw)
	})
}
