package main

import "strings"

// reorderFlags moves flags appearing after positional arguments ahead of positionals
// so `loup check HEAD~1..HEAD --format json` works identically to `loup check --format json HEAD~1..HEAD`.
// Strictly stops at `--`, handles `--flag=val` without consuming the next token, and NEVER mutates `cmdWrap`!
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.ContainsRune(a, '=') {
				name := strings.TrimLeft(a, "-")
				if valueFlags[name] && i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		pos = append(pos, a)
	}
	out := make([]string, 0, len(args))
	out = append(out, flags...)
	out = append(out, pos...)
	return out
}
