package secret

import (
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/finding"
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
		"stripe publishable":    "pk" + "_live_" + fakeOf("stripe-secret-key").body,
		"stripe too short":      "sk" + "_live_" + "FAKE",
		"database no password":  "postgres" + "://app@db.internal:5432/app",
		"database variable":     "postgres" + "://app:${DB_PASSWORD}@db.internal/app",
		"database word":         "postgres" + "://postgres:postgres@localhost/app",
		"database placeholder":  "mysql" + "://root:your-password-here@localhost/app",
		"openai placeholder":    "sk-" + "proj-" + strings.Repeat("x", 48),
		"npm too short":         "npm" + "_" + "FAKEtestTOKEN",
		"bearer not a jwt":      "Authorization: Bearer " + "FAKEopaqueTOKENnotREAL",
		"jwt without header":    "token " + "ey" + "J" + fakeOf("authorization-bearer-jwt").body,
		"sendgrid short part":   "SG" + "." + "FAKE" + "." + pad("FAKEtestVALUEnotREAL", 43, 'Z'),
		"twilio account sid":    "TWILIO_SID = " + "A" + "C" + fakeOf("twilio-api-key-sid").body[2:],
		"twilio upper case":     "S" + "K" + strings.ToUpper(fakeOf("twilio-api-key-sid").body[2:]),
		"twilio low entropy":    "S" + "K" + strings.Repeat("0", 32),
		"azure short key":       "Account" + "Key=" + pad("FAKE", 40, 'Z') + "==",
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

// The generic rule does not report a value that is a name, a path or a word
// list (letters, each part with at most three digits at its end), nor a
// value whose name on the left is a file name, as a lockfile holds the hash
// of a file. Each is counted allowed.
func TestGenericRuleSkipsNamesAndFileHashes(t *testing.T) {
	hash := strings.Repeat("0123456789abcdef", 4)
	cases := map[string]string{
		"rule name constant":   `ruleSecretVariable = "dockerfile-secret-variable"`,
		"environment variable": `const authSecret = process.env.AUTH_SECRET_KEY`,
		"digit in a part":      `secretKey: process.env.AVATARS_S3_SECRET_KEY,`,
		"dotted field":         `token: "auth.session.refreshToken"`,
		"camel case":           `accessTokenExpiresAt: _accessTokenExpiresAt,`,
		"capitals before word": `const SESSION_OAUTH_PARAM = "userSessionOAuthParam"`,
		"digits in camel case": `token = parse5TokenizerState.dataState2`,
		"module member":        `token = auth_js_1.InvalidTokenError`,
		"path":                 `auth = "../packages/auth-core/SignIn.module.css"`,
		"word list password":   `password: "mighty-jungle-wombat-42"`,
		"name of a secret":     `secretName: app-postgres-credentials-prod`,
		"call under password":  `password = read_secret_from_file_now(path)`,
		"upper case words":     `PASSWORD_PREFIX = HASH_SHA1_PREFIX.toUpperCase`,
		"hash of a file":       `  "tokens.json": "` + hash + `",`,
		"hash of a lockfile":   `design-tokens.lock: ` + hash,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"a.ts": text + "\n"})
			fs, sum := scan(t, Config{}, root)
			if len(fs) != 0 || sum.Allowed == 0 {
				t.Errorf("found %v, allowed %d; want none found and some allowed", where(fs), sum.Allowed)
			}
		})
	}
}

// Random values stay, also in hex or in parts, under a name that says
// secret, and the generic rule reports them with low confidence. A named
// rule reports with medium confidence.
func TestGenericRuleKeepsRandomValues(t *testing.T) {
	hex := strings.Repeat("0123456789abcdef", 4)
	cases := map[string]string{
		"mixed case":            `api_key = "` + fakeGeneric() + `"`,
		"generated hex":         `SECRET_KEY_BASE=` + hex,
		"hex under a file name": `secret.json_key: ` + hex,
		"base64":                `aws_secret_access_key = FAKE` + "7q/Xr2Lm9Zt+4Kp8Wn3Yb6Vc1Hd5Js0Gf",
		"random last part":      `WEBHOOK_SECRET: "whsec-test-` + "f4K9q2Lx7Rz3Wm8N" + `"`,
		"digits then letters":   `client_secret: "` + "0123456789abcdef" + `"`,
		"base32 seed":           `TOTP_SECRET = "` + "FAKEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" + `"`,
		"one small letter each": `AUTH_TOKEN=` + "FakeQxLmTzRwKpVnJd42",
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			root := writeTree(t, map[string]string{"a.txt": text + "\n"})
			fs, _ := scan(t, Config{}, root)
			if got := where(fs); !slices.Equal(got, []string{"generic-secret-assignment@a.txt:1"}) {
				t.Fatalf("found %v, want the generic rule", got)
			}
			if fs[0].Confidence != finding.ConfidenceLow {
				t.Errorf("confidence %v, want low", fs[0].Confidence)
			}
		})
	}
	root := writeTree(t, map[string]string{"a.txt": "value " + fakeGitHub() + "\n"})
	if fs, _ := scan(t, Config{}, root); len(fs) != 1 || fs[0].Confidence != finding.ConfidenceMedium {
		t.Errorf("a named rule: %v, want one finding of medium confidence", where(fs))
	}
	// A run of small letters is one word of at most 15 letters, so a random
	// one of 16 or more is no name: every value the entropy keeps is found,
	// as it was before the names were let through.
	for _, c := range []struct {
		name, left string
		n          int
	}{
		{"24 small letters", "API_TOKEN=", 24},
		{"16 small letters", "SMTP_PASSWORD=", 16},
		{"16 capitals", "API_TOKEN=", -16},
		{"20 capitals", "API_TOKEN=", -20},
		{"24 capitals", "API_TOKEN=", -24},
		{"30 capitals", "API_TOKEN=", -30},
		{"32 capitals", "API_TOKEN=", -32},
	} {
		t.Run(c.name, func(t *testing.T) {
			// a negative length asks for capital letters
			n, first := c.n, byte('a')
			if n < 0 {
				n, first = -n, 'A'
			}
			r := rand.New(rand.NewPCG(uint64(n), 7))
			files := map[string]string{}
			kept := 0
			for i := range 200 {
				v := make([]byte, n)
				for j := range v {
					v[j] = first + byte(r.IntN(26))
				}
				if entropy(v) > 3.5 {
					kept++
				}
				files[fmt.Sprintf("f%03d.env", i)] = c.left + string(v) + "\n"
			}
			fs, sum := scan(t, Config{}, writeTree(t, files))
			if len(fs) != kept || sum.Allowed != 0 || kept < 50 {
				t.Errorf("found %d of the %d values the entropy keeps, allowed %d; want all found and none allowed", len(fs), kept, sum.Allowed)
			}
		})
	}
}

// A passphrase is a secret: under a name that ends in password, passwd,
// pwd or secret, a value of four or more words joined by - or _ is found
// by its own generic rule, with low confidence, where the generic rule lets
// a list of words through.
func TestGenericPassphraseUnderPasswordName(t *testing.T) {
	words := strings.Fields("acorn amber anchor banjo basil canyon cedar cobalt dune ember fjord gravel harbor iris juniper kettle lagoon maple nectar orbit pebble quartz raven saddle thistle tundra velvet walnut yonder zephyr")
	r := rand.New(rand.NewPCG(4, 7))
	files := map[string]string{}
	kept := 0
	for i := range 200 {
		v := make([]string, 4)
		for j := range v {
			v[j] = words[r.IntN(len(words))]
		}
		value := strings.Join(v, "-")
		if entropy([]byte(value)) > 3.5 {
			kept++
		}
		files[fmt.Sprintf("f%03d.env", i)] = "DB_PASSWORD=" + value + "\n"
	}
	fs, _ := scan(t, Config{}, writeTree(t, files))
	low := 0
	for _, f := range fs {
		if f.Rule == "generic-passphrase" && f.Confidence == finding.ConfidenceLow {
			low++
		}
	}
	if len(fs) != kept || low != kept || kept < 100 {
		t.Errorf("found %d, %d by the passphrase rule with low confidence, of the %d values the entropy keeps; want all", len(fs), low, kept)
	}
	for name, text := range map[string]string{
		"quoted with _":    `client_secret: "` + strings.Join([]string{"fake", "quiet", "river", "lantern", "hollow"}, "_") + `"`,
		"capital words":    `"adminPassword": "` + strings.Join([]string{"Fake", "Quiet", "River", "Lantern"}, "-") + `"`,
		"words and digits": `SMTP_PASSWD=` + strings.Join([]string{"fake", "42", "quiet", "river", "lantern7"}, "-"),
	} {
		t.Run(name, func(t *testing.T) {
			fs, _ := scan(t, Config{}, writeTree(t, map[string]string{"a.txt": text + "\n"}))
			if got := where(fs); !slices.Equal(got, []string{"generic-passphrase@a.txt:1"}) {
				t.Errorf("found %v, want the passphrase rule", got)
			}
		})
	}
}

// A bearer JSON Web Token is found whatever its payload starts with: only
// the header is sure to be JSON that starts with {".
func TestBearerTokenPayloadMayBeAnyBase64(t *testing.T) {
	line := `-H "Authorization: Bearer ` + "ey" + "J" + "hbGciOiJub25lIn0.FAKEpayloadNOTjson.FAKEsignatureNOTreal" + `"`
	root := writeTree(t, map[string]string{"a.sh": line + "\n"})
	fs, _ := scan(t, Config{}, root)
	if got := where(fs); !slices.Equal(got, []string{"authorization-bearer-jwt@a.sh:1"}) {
		t.Errorf("found %v", got)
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
	if rs.Len() != 16 || rs.UnknownKeys() != 0 {
		t.Errorf("rules = %d, unknown keys = %d, want 16 and 0", rs.Len(), rs.UnknownKeys())
	}
}
