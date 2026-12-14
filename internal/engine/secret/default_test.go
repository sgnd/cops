package secret

import (
	"hash/crc32"
	"slices"
	"strings"
	"testing"
)

// Each built-in rule finds its fake value, and only that rule does.
func TestDefaultRulesFindTheirShape(t *testing.T) {
	for _, f := range fakes() {
		t.Run(f.rule, func(t *testing.T) {
			root := writeTree(t, map[string]string{"conf/app.txt": "first line\n" + fakeLine(f) + "\n"})
			fs, _ := scan(t, Config{}, root)
			want := []string{f.rule + "@conf/app.txt:2"}
			if got := where(fs); !slices.Equal(got, want) {
				t.Errorf("found %v, want %v", got, want)
			}
		})
	}
}

// Near misses: the shape is off by a little, or the value is a placeholder
// or not random.
func TestDefaultRulesSkipNearMisses(t *testing.T) {
	cases := map[string]string{
		"aws too short":         "AK" + "IA" + "FAKEFAKE",
		"aws lower case":        strings.ToLower(fakeAWS()),
		"github too short":      "gh" + "p_" + "FAKE",
		"github other prefix":   "gh" + "x_" + fakeOf("github-token").body,
		"key header only":       "-----BEGIN " + "TEST PRIVATE KEY-----",
		"public key block":      strings.ReplaceAll(fakeKeyBlock(), "PRIVATE", "PUBLIC"),
		"slack too short":       "xo" + "xb-" + "FAKE",
		"generic low entropy":   `api_key = "` + strings.Repeat("ab", 10) + `"`,
		"generic placeholder":   `api_key = "` + "example" + "Q9x2Lr7Vt4Mz8Kp3Wn6Yb1" + `"`,
		"generic no assignment": "api key " + fakeGeneric(),
		"generic short":         `password = "` + "Q9x2Lr7Vt4" + `"`,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"a.txt": text + "\n"})
			if fs, _ := scan(t, Config{}, root); len(fs) != 0 {
				t.Errorf("found %v, want none", where(fs))
			}
		})
	}
}

// The fake GitHub token must not carry a valid checksum: its last six
// characters are not the base-62 CRC-32 of the rest, so it cannot be a
// live token.
func TestFakeGitHubTokenHasNoValidChecksum(t *testing.T) {
	v := strings.TrimPrefix(fakeGitHub(), "gh"+"p_")
	body, sum := v[:30], v[30:]
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	n := crc32.ChecksumIEEE([]byte(body))
	var b [6]byte
	for i := 5; i >= 0; i-- {
		b[i] = digits[n%62]
		n /= 62
	}
	if string(b[:]) == sum {
		t.Error("the fake GitHub token has a valid checksum; change its text")
	}
}

func TestDefaultRulesLoad(t *testing.T) {
	rs, err := Load(defaultRules)
	if err != nil {
		t.Fatalf("the built-in rules do not load: %v", err)
	}
	if rs.Len() != 7 || rs.UnknownKeys() != 0 {
		t.Errorf("rules = %d, unknown keys = %d, want 7 and 0", rs.Len(), rs.UnknownKeys())
	}
}
