// Package shellwrap holds the self-path resolution and POSIX shell
// quoting helpers shared by every harness adapter that wraps a command
// through `ctxcop run -- bash -c '<quoted>'`. Extracted from
// internal/harness/claudecode so the aider adapter (which builds its
// wrap at install time instead of hook time) doesn't duplicate it.
package shellwrap

import (
	"os"
	"strings"
)

// SelfPath returns the absolute path of the running binary, falling
// back to "ctxcop" on resolution failure.
func SelfPath() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "ctxcop"
}

// isBareWord reports whether s is safe as an unquoted POSIX shell word.
// An allowlist, not a denylist: any byte not listed (;&|<>(){}~*?[]#!
// and anything else) could end the word or expand, so it forces quoting.
func isBareWord(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', strings.IndexByte("._/:@%,+=-", c) >= 0:
		default:
			return false
		}
	}
	return s != ""
}

// Quote returns s as a single POSIX shell word, single-quoting only
// when necessary.
func Quote(s string) string {
	if isBareWord(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Unquote reverses Quote: given a string that Quote could have
// produced (either a bare unquoted word, or one or more single-quoted
// segments joined by the POSIX `'\”` escape), it returns the original
// value and true. It returns false if s is not fully consumed by a
// single shell word — no trailing content is tolerated, so a wrap
// can't be spoofed by appending unwrapped commands after a
// legitimate-looking quoted argument.
func Unquote(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if s[0] != '\'' {
		return s, isBareWord(s)
	}
	var b strings.Builder
	i := 0
	n := len(s)
	for i < n {
		if s[i] != '\'' {
			return "", false
		}
		i++
		start := i
		for i < n && s[i] != '\'' {
			i++
		}
		if i >= n {
			return "", false // unterminated quote
		}
		b.WriteString(s[start:i])
		i++ // consume closing quote
		if i == n {
			return b.String(), true
		}
		if i+1 < n && s[i] == '\\' && s[i+1] == '\'' {
			b.WriteByte('\'')
			i += 2
			continue
		}
		return "", false // trailing garbage after the quoted word
	}
	return "", false
}

// Wrap builds `<self> run [--stream] -- bash -c <cmd>`. Routing through
// `bash -c` keeps compound commands, env prefixes and heredocs intact.
func Wrap(self string, streaming bool, cmd string) string {
	subcmd := "run"
	if streaming {
		subcmd = "run --stream"
	}
	return Quote(self) + " " + subcmd + " -- bash -c " + Quote(cmd)
}

// ParseWrap recognizes a string Wrap produced and returns the inner
// command. It requires an exact structural match: the self token (the
// resolved path, its quoted form, or bare "ctxcop"), the run marker, then
// one shell word that consumes the rest. A prefix match is not enough:
// `ctxcop run -- true; cat creds` would run its tail outside the wrap.
func ParseWrap(s, self string) (inner string, streaming bool, ok bool) {
	trimmed := strings.TrimSpace(s)
	for _, cand := range []string{self, Quote(self), "ctxcop"} {
		if cand == "" {
			continue
		}
		for _, stream := range []bool{true, false} {
			marker := " run -- bash -c "
			if stream {
				marker = " run --stream -- bash -c "
			}
			if rest, found := strings.CutPrefix(trimmed, cand+marker); found {
				if inner, ok := Unquote(rest); ok {
					return inner, stream, true
				}
			}
		}
	}
	return "", false, false
}
