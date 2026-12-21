package secret

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/sgnd/cops/internal/finding"
)

// The fake values of the tests. They are built from parts when the tests
// run, so the source holds no whole value a scanner could take for a live
// one, and each says plainly that it is fake.

// pad fills s with fill up to n bytes.
func pad(s string, n int, fill byte) string {
	return s + strings.Repeat(string(fill), n-len(s))
}

// fake is one fake value: a public prefix that names its shape, a body
// that stands for the secret part, and a public suffix.
type fake struct {
	rule, prefix, body, suffix string
}

func (f fake) value() string { return f.prefix + f.body + f.suffix }

// fakes are one fake value for each built-in rule.
func fakes() []fake {
	return []fake{
		{"aws-access-key-id", "AK" + "IA", strings.Repeat("FAKE", 4), ""},
		{"gcp-api-key", "AI" + "za", pad("Fake_test_value_not_real_", 35, 'Z'), ""},
		{"github-token", "gh" + "p_", pad("FAKEtestTOKENnotREAL", 36, 'Z'), ""},
		{"github-fine-grained-token", "github" + "_pat_", pad("FAKE_test_value_not_real_", 82, 'Z'), ""},
		{"private-key", "-----BEGIN " + "TEST PRIVATE KEY-----\n",
			strings.Repeat("FAKEKEYxNOTxREALx0123456789abcdefFAKEKEY+/\n", 3), "-----END " + "TEST PRIVATE KEY-----"},
		{"slack-token", "xo" + "xb-", "0000000000-FAKEnotREALq7Wz9", ""},
		{"generic-secret-assignment", "", "fake" + "Q9x2Lr7Vt4Mz8Kp3Wn6Yb1", ""},
		{"generic-passphrase", "", strings.Join([]string{"Fake", "quiet", "river", "lantern", "hollow"}, "_"), ""},
		{"stripe-secret-key", "sk" + "_live_", pad("FAKEtestKEYnotREAL", 24, 'Z'), ""},
		{"database-url-password", "postgres" + "://app:", "FAKEpass7NOTreal9x", "@db.internal:5432/app"},
		{"openai-api-key", "sk-" + "proj-", "FAKE-test-KEY-not-REAL-" + "q7Wz9Lm2Xr4Vt6Kp8Nb3Yc5Hd", ""},
		{"npm-access-token", "npm" + "_", pad("FAKEtestTOKENnotREAL", 36, 'Z'), ""},
		{"authorization-bearer-jwt", "Authorization: Bearer " + "ey" + "J",
			"hbGciOiJub25lIn0." + "ey" + "JzdWIiOiJmYWtlIn0.FAKEsignatureNOTreal", ""},
		{"sendgrid-api-key", "SG" + ".", pad("FAKEtestKEYnotREAL", 22, 'Z') + "." + pad("FAKEtestVALUEnotREAL", 43, 'Z'), ""},
		{"twilio-api-key-sid", "", "S" + "K" + "0123456789abcdeffedcba9876543210", ""},
		{"azure-storage-account-key", "DefaultEndpointsProtocol=https;AccountName=fake;Account" + "Key=",
			pad("FAKEtestKEYnotREAL", 86, 'Z') + "==", ";EndpointSuffix=core.windows.net"},
	}
}

func fakeOf(rule string) fake {
	for _, f := range fakes() {
		if f.rule == rule {
			return f
		}
	}
	panic("no fake for the rule")
}

func fakeAWS() string      { return fakeOf("aws-access-key-id").value() }
func fakeGitHub() string   { return fakeOf("github-token").value() }
func fakeKeyBlock() string { return fakeOf("private-key").value() }
func fakeGeneric() string  { return fakeOf("generic-secret-assignment").value() }

// fakeLine is a line on which the rule of f finds f's value.
func fakeLine(f fake) string {
	switch f.rule {
	case "private-key":
		return f.value()
	case "generic-secret-assignment":
		return `api_key = "` + f.value() + `"`
	case "generic-passphrase":
		return `DB_PASSWORD="` + f.value() + `"`
	}
	return "value " + f.value()
}

var testKey = finding.SecretKey{1, 2, 3}

// testRules is a small rule file of the format, for the scan tests.
const testRules = `
[[rules]]
id = "test-token"
regex = '''tok_([a-z0-9]{12,})'''
keywords = ["tok_"]
`

// tok is a fake value test-token finds; n tells values apart.
func tok(n string) string { return "tok_" + "fakevalue" + n }

// utf16Of is s in UTF-16, big or little end first, with no byte-order mark.
func utf16Of(s string, big bool) string {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		if big {
			b = binary.BigEndian.AppendUint16(b, u)
		} else {
			b = binary.LittleEndian.AppendUint16(b, u)
		}
	}
	return string(b)
}

// utf32Of is s in UTF-32, big or little end first, with no byte-order mark.
func utf32Of(s string, big bool) string {
	var b []byte
	for _, r := range s {
		if big {
			b = binary.BigEndian.AppendUint32(b, uint32(r))
		} else {
			b = binary.LittleEndian.AppendUint32(b, uint32(r))
		}
	}
	return string(b)
}

// writeTree writes files (slash path -> content) under a new folder.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func scan(t *testing.T, cfg Config, root string) ([]finding.Finding, Summary) {
	t.Helper()
	if cfg.Key == (finding.SecretKey{}) {
		cfg.Key = testKey
	}
	fs, sum, err := New(cfg).Scan(context.Background(), root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, f := range fs {
		if err := f.Validate(); err != nil {
			t.Fatalf("a finding is not valid: %v", err)
		}
	}
	return fs, sum
}

// where lists the findings as rule@file:line for each place, sorted, so a
// failure message shows places and never a value.
func where(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		for _, l := range f.Locations {
			out = append(out, f.Rule+"@"+l.File+":"+strconv.Itoa(l.Line))
		}
	}
	slices.Sort(out)
	return out
}

// idOf is the ID finding gives the value at that place, to check which
// part of a match was taken as the value without printing it.
func idOf(t *testing.T, rule, file, value string) string {
	t.Helper()
	f, err := finding.NewSecret(testKey, rule, file, 1, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return f.ID
}

// leakAt returns the offset of the first 6-byte window of value found in
// out, or -1. A failure names the offset only, never the window.
func leakAt(value, out string) int {
	for i := 0; i+6 <= len(value); i++ {
		if strings.Contains(out, value[i:i+6]) {
			return i
		}
	}
	return -1
}
