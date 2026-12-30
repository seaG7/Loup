package verify

import "testing"

func FuzzSecretsSQLAndLockfile(f *testing.F) {
	f.Add(uint8(0), []byte("CREATE TABLE users (id INT PRIMARY KEY);\n"), []byte("DROP TABLE users;\nALTER TABLE users DROP COLUMN email;\n"))
	f.Add(uint8(1), []byte(`{"packages":{"node_modules/a":{"version":"1.0.0","integrity":"sha512-aaa"}}}`), []byte(`{"packages":{"node_modules/a":{"version":"1.0.0","integrity":"sha512-bbb"}}}`))
	f.Add(uint8(2), []byte("mod.dev/a v1.0.0 h1:AAA=\n"), []byte("mod.dev/a v1.0.0 h1:BBB=\n"))
	f.Add(uint8(9), []byte(""), []byte("API_KEY=demo_value_1234567890\n"))

	paths := []string{
		"migrations/001.sql",
		"package-lock.json",
		"go.sum",
		"yarn.lock",
		"pnpm-lock.yaml",
		"Cargo.lock",
		"poetry.lock",
		"uv.lock",
		"bun.lock",
		"pdm.lock",
		"config/app.env",
	}
	f.Fuzz(func(t *testing.T, pathIdx uint8, baseSrc, headSrc []byte) {
		if len(baseSrc) > 16*1024 || len(headSrc) > 16*1024 {
			return
		}
		path := paths[int(pathIdx)%len(paths)]
		_ = CheckSQLMigrationSafety(path, baseSrc, headSrc, "", true)
		_ = CheckLockfileIntegrity(path, baseSrc, headSrc)
		_ = CheckSecretsOnly(path, baseSrc, headSrc)
	})
}
