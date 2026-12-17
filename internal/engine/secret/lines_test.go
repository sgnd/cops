package secret

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestStaysInLine(t *testing.T) {
	for p, want := range map[string]bool{
		`a[ \t]+b`: true, `\bx\b`: true, `(?m)^x$`: true, `(a|b){2,3}.*`: true, `\B`: true, `[^\n]`: true,
		`a\s+b`: false, `a\nb`: false, `[^a]`: false, `(?s)a.b`: false, `^x`: false, `x$`: false, `\Ax`: false, `(x|(y\W)*)`: false,
	} {
		if got := staysInLine(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	// The slow built-in rule is one of them.
	rs, err := Load(defaultRules)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs.rules {
		if r.id == "generic-secret-assignment" && !r.byLine {
			t.Error("the generic rule is not run line by line")
		}
	}
}

func sameMatches(a, b [][]int) bool {
	return slices.EqualFunc(a, b, func(x, y []int) bool { return slices.Equal(x, y) })
}

// full is what the regex finds in the whole text, without the empty matches,
// which the engine passes over.
func full(ms [][]int) [][]int {
	return slices.DeleteFunc(ms, func(m []int) bool { return m[0] == m[1] })
}

// Line by line finds what the whole text gives, the second time too.
func FuzzFindByLine(f *testing.F) {
	rs, err := Load(defaultRules)
	if err != nil {
		f.Fatal(err)
	}
	extra, err := Load([]byte("[[rules]]\nid='a'\nregex='''(?m)^(a+)|(b*)$'''\n[[rules]]\nid='b'\nregex='''\\b(\\w{2,4})\\B(x)?'''\n"))
	if err != nil {
		f.Fatal(err)
	}
	rules := append(rs.rules, extra.rules...)
	var all strings.Builder
	for _, v := range fakes() {
		all.WriteString(fakeLine(v) + "\n\n" + fakeLine(v) + " " + fakeLine(v) + "\r\n")
	}
	f.Add([]byte(all.String()))
	f.Add([]byte("aab\nbb\n\nab\xff\nxxx"))
	f.Add([]byte("password =\n" + fakeGeneric()))
	f.Fuzz(func(t *testing.T, b []byte) {
		b = bytes.Clone(b)
		s := &tally{}
		for range 2 {
			for _, r := range rules {
				if !r.byLine {
					continue
				}
				if want, got := full(r.regex.FindAllSubmatchIndex(b, -1)), full(s.find(r, b)); !sameMatches(want, got) {
					t.Fatalf("rule %s: %v, want %v", r.id, got, want)
				}
			}
		}
	})
}
