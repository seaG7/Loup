//go:build !windows

package view

import "os"

func supportsUTF8Console() bool {
	return os.Getenv("NO_UTF8") != "1"
}
