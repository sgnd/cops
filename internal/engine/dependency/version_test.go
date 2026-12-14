package dependency

import (
	"strings"
	"testing"
)

func mustVersion(t *testing.T, s string) version {
	t.Helper()
	v, err := parseVersion(s)
	if err != nil {
		t.Fatalf("parseVersion(%q): %v", s, err)
	}
	return v
}

// Each row is a < b, by the semantic versioning order, with build
// metadata left out of the order.
func TestVersionOrder(t *testing.T) {
	for _, c := range []struct{ a, b string }{
		{"0", "0.0.0"}, // "0" is the lowest version there is
		{"0", "0.0.0-0"},
		{"1.0.0-alpha", "1.0.0"}, // prerelease < release
		{"1.0.0-alpha", "1.0.0-alpha.1"},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta"}, // numeric < alphanumeric
		{"1.0.0-alpha.beta", "1.0.0-beta"},
		{"1.0.0-beta", "1.0.0-beta.2"},
		{"1.0.0-beta.2", "1.0.0-beta.11"}, // numeric by value
		{"1.0.0-beta.11", "1.0.0-rc.1"},
		{"1.0.0-rc.1", "1.0.0"},
		{"1.9.0", "1.10.0"},
		{"1.10.0", "1.10.1"},
		{"1.10.1", "2.0.0"},
		{"9.0.0", "10.0.0"},
		{"1.0.0", "99999999999999999999999999.0.0"}, // past uint64, no overflow
		{"1.0.0-99999999999999999999", "1.0.0-100000000000000000000"},
		{"1.0.0-1", "1.0.0-a"},
		{"1.0.0-a.b", "1.0.0-a-b"}, // "a" < "a-b" in ASCII order
		// Go pseudo-versions sort before the release they precede and after
		// the one they follow, by time.
		{"v0.0.0-20200101000000-aaaaaaaaaaaa", "v0.0.0-20210101000000-aaaaaaaaaaaa"},
		{"v1.2.3", "v1.2.4-0.20220101000000-bbbbbbbbbbbb"},
		{"v1.2.4-0.20220101000000-bbbbbbbbbbbb", "v1.2.4"},
		{"v1.2.4-pre", "v1.2.4-pre.0.20220101000000-bbbbbbbbbbbb"},
		{"v1.2.4-pre.0.20220101000000-bbbbbbbbbbbb", "v1.2.4"},
	} {
		a, b := mustVersion(t, c.a), mustVersion(t, c.b)
		if got := compareVersion(a, b); got != -1 {
			t.Errorf("compare(%s, %s) = %d, want -1", c.a, c.b, got)
		}
		if got := compareVersion(b, a); got != 1 {
			t.Errorf("compare(%s, %s) = %d, want 1", c.b, c.a, got)
		}
	}
}

func TestVersionEqual(t *testing.T) {
	for _, c := range []struct{ a, b string }{
		{"1.0.0", "v1.0.0"},
		{"1.0.0+build.1", "1.0.0+build.2"}, // build metadata ignored
		{"v2.0.0+incompatible", "2.0.0"},
		{"01.002.0003", "1.2.3"}, // leading zeros read as numbers
		{"1.0.0-01", "1.0.0-1"},
	} {
		if got := compareVersion(mustVersion(t, c.a), mustVersion(t, c.b)); got != 0 {
			t.Errorf("compare(%s, %s) = %d, want 0", c.a, c.b, got)
		}
	}
}

func TestVersionRefused(t *testing.T) {
	for _, s := range []string{
		"", "v", "1", "1.0", "1.0.0.0", "1.0.x", "1.0.0-", "1.0.0+", "1.0.0-a..b",
		"1.0.0-a b", "^1.0.0", ">=1.0.0", "1.0.0\n", "1.0.0\x00", "\uFF11.0.0",
		"latest", "git+https://example.invalid/x.git", "-1.0.0", "1.-1.0",
		strings.Repeat("1", maxVersionLen) + ".0.0",
	} {
		if _, err := parseVersion(s); err == nil {
			t.Errorf("parseVersion(%q) = ok, want an error", s)
		}
	}
}

// The order is a total order: antisymmetric and transitive over any
// versions that parse.
func FuzzVersionOrder(f *testing.F) {
	f.Add("1.0.0", "1.0.0-a", "v0.0.0-2020-x")
	f.Add("0", "1.2.3+b", "1.2.3-0")
	f.Fuzz(func(t *testing.T, x, y, z string) {
		a, errA := parseVersion(x)
		b, errB := parseVersion(y)
		c, errC := parseVersion(z)
		if errA != nil || errB != nil || errC != nil {
			return
		}
		if compareVersion(a, b) != -compareVersion(b, a) {
			t.Fatalf("not antisymmetric: %q %q", x, y)
		}
		if compareVersion(a, b) <= 0 && compareVersion(b, c) <= 0 && compareVersion(a, c) > 0 {
			t.Fatalf("not transitive: %q %q %q", x, y, z)
		}
	})
}
