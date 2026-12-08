package fed

import (
	"math/rand"
	"path"
	"strings"
	"testing"
)

// globRef is the previous implementation (path.Match with '/' hidden and
// brackets escaped), kept as the reference for Glob.
func globRef(pattern, s string) bool {
	const sep = "\x00"
	p := strings.ReplaceAll(pattern, "/", sep)
	v := strings.ReplaceAll(s, "/", sep)
	p = strings.NewReplacer("[", `\[`, "]", `\]`, `\`, `\\`).Replace(p)
	ok, err := path.Match(p, v)
	return err == nil && ok
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		want bool
	}{
		{"system:serviceaccount:*:*", "system:serviceaccount:a:b", true},
		{"repo:acme/*", "repo:acme/app:ref:refs/heads/main", true},
		{"spiffe://td/ns/*", "spiffe://td/ns/x/sa/y", true},
		{"spiffe://td/ns/?", "spiffe://td/ns/xy", false},
		{"a[b]c", "a[b]c", true},
		{"a[b]c", "abc", false},
		{`a\b`, `a\b`, true},
		{"*", "", true},
		{"", "x", false},
		{"ñ?", "ñé", true},
		{"*b*b", "abab", true},
	}
	for _, c := range cases {
		if got := Glob(c.p, c.s); got != c.want {
			t.Errorf("Glob(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

// Glob must agree with the reference on random patterns.
func TestGlobMatchesReference(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	alpha := []rune("ab/*?[]\\é:")
	gen := func(n int, meta bool) string {
		var b strings.Builder
		for i := 0; i < r.Intn(n); i++ {
			c := alpha[r.Intn(len(alpha))]
			if !meta && (c == '*' || c == '?') {
				c = 'a'
			}
			b.WriteRune(c)
		}
		return b.String()
	}
	for i := 0; i < 200000; i++ {
		p, s := gen(8, true), gen(10, false)
		if Glob(p, s) != globRef(p, s) {
			t.Fatalf("Glob(%q, %q) = %v, reference %v", p, s, Glob(p, s), globRef(p, s))
		}
	}
}

func TestGlobAllocs(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() { Glob("system:serviceaccount:*:api", "system:serviceaccount:payments:api") }); n != 0 {
		t.Errorf("Glob allocates %v times", n)
	}
}
