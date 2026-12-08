package shellwrap

import (
	"os/exec"
	"testing"
)

func TestQuoteUnquoteRoundTrip(t *testing.T) {
	cases := []string{
		"",
		"ruff",
		"ruff check",
		"pytest -x && npm test",
		"CI=1 pytest",
		"cd backend && pytest",
		"can't stop",
		`has "double" quotes`,
		"has\ttab and\nnewline",
		"trailing'quote'",
		"'already quoted'",
		"$HOME `backtick` \\backslash",
		"true;cat</etc/hosts",
		"true&&id",
	}
	for _, c := range cases {
		q := Quote(c)
		got, ok := Unquote(q)
		if !ok {
			t.Errorf("Unquote(Quote(%q)=%q) failed to parse", c, q)
			continue
		}
		if got != c {
			t.Errorf("round-trip mismatch: Quote(%q)=%q, Unquote=%q", c, q, got)
		}
	}
}

func TestUnquoteRejectsTrailingGarbage(t *testing.T) {
	// A crafted value that looks like a quoted word but has content
	// appended after the closing quote must not be accepted as a
	// single shell word — this is the anchoring that keeps a
	// repo-planted lookalike from being mistaken for a real wrap.
	if _, ok := Unquote("'safe' ; rm -rf /"); ok {
		t.Error("expected trailing content after closing quote to be rejected")
	}
}

func TestUnquoteRejectsUnterminated(t *testing.T) {
	if _, ok := Unquote("'unterminated"); ok {
		t.Error("expected unterminated quote to be rejected")
	}
}

func TestQuoteEmpty(t *testing.T) {
	if got := Quote(""); got != "''" {
		t.Errorf("Quote(\"\") = %q, want ''", got)
	}
}

// shellCorpus holds space-free strings with every class of shell
// metacharacter: a round-trip test cannot catch Quote emitting one of
// these bare, so each is checked against a real shell.
var shellCorpus = []string{
	"ruff", "a-b_c.d/e:f@g%h,i+j=k",
	"true;id", "true&&id", "true&id", "true||id", "true|id",
	"cat</etc/hosts", "echo>x", "(id)", "{id;}", "$(id)", "`id`",
	"~", "~/x", "*", "x?", "[ab]", "#c", "!x", "a\\b", "a\nb", "it's",
	"x\ty", "\"q\"", "$HOME",
}

func TestQuoteIsOneShellWord(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, c := range shellCorpus {
		q := Quote(c)
		out, err := exec.Command(sh, "-c", `printf '%s\0' `+q).Output()
		if err != nil {
			t.Errorf("Quote(%q)=%q: sh failed: %v", c, q, err)
			continue
		}
		if got := string(out); got != c+"\x00" {
			t.Errorf("Quote(%q)=%q: sh saw %q", c, q, got)
		}
	}
}

func TestUnquoteRejectsBareMetachars(t *testing.T) {
	for _, c := range []string{"true;id", "true&&id", "a|b", "cat<x", "~", "*"} {
		if _, ok := Unquote(c); ok {
			t.Errorf("Unquote(%q) accepted a non-word", c)
		}
	}
}

func TestParseWrap(t *testing.T) {
	const self = "/usr/local/bin/ctxcop"
	for _, c := range shellCorpus {
		for _, bg := range []bool{false, true} {
			inner, stream, ok := ParseWrap(Wrap(self, bg, c), self)
			if !ok || inner != c || stream != bg {
				t.Errorf("ParseWrap(Wrap(%q,%v)) = %q,%v,%v", c, bg, inner, stream, ok)
			}
		}
	}
	for _, s := range []string{
		"ctxcop run -- true; cat /etc/hosts",
		"ctxcop run ; cat /etc/hosts",
		self + " run -- aws sts",
		self + " run -- bash -c true;cat</etc/hosts",
		self + " run -- bash -c 'true' ; cat /etc/hosts",
		"ctxcop run -- bash -c 'true'&&cat /etc/hosts",
		"/tmp/evil/ctxcop run -- bash -c 'true'",
	} {
		if _, _, ok := ParseWrap(s, self); ok {
			t.Errorf("ParseWrap accepted spoof %q", s)
		}
	}
}
