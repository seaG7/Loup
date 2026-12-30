package gitrepo

import "testing"

func FuzzParsePorcelainV2WorkingStatus(f *testing.F) {
	f.Add([]byte("# branch.oid 0123456789abcdef0123456789abcdef01234567\x00# branch.head main\x001 .M N... 100644 100644 100644 aaa bbb src/a b.go\x00? untracked file.go\x00"))
	f.Add([]byte("2 R. N... 100644 100644 100644 aaa bbb R100 new path.go\x00old path.go\x00u UU N... 100644 100644 100644 100644 a b c conflict.go\x00"))
	f.Add([]byte("# branch.oid (initial)\x00# branch.head (detached)\x00! ignored.log\x00"))
	f.Add([]byte(" M src/a.go\x00?? new.go\x00R  new.go\x00old.go\x00"))
	f.Add([]byte{})

	tmp := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		deleted := make(map[string]bool)
		dirty := make(map[string]bool)
		var others []string
		_, _ = parsePorcelainV2WorkingStatus(tmp, data, deleted, &others, dirty)
		parsePorcelainWorkingStatus(tmp, data, deleted, &others, dirty)
	})
}

func FuzzParseRawDiffZ(f *testing.F) {
	f.Add([]byte(":100644 100644 1111111 2222222 M\x00pkg/app.go\x00"))
	f.Add([]byte(":100644 100644 1111111 2222222 R100\x00old/a.go\x00new/b.go\x00"))
	f.Add([]byte(":000000 100644 0000000 2222222 A\x00файл с пробелом.go\x00"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_ = parseRawDiffZ(data)
	})
}
