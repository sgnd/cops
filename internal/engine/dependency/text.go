package dependency

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxTitle caps the title taken from an advisory's summary, in runes.
const maxTitle = 160

// cleanTitle makes an advisory's summary safe to show: invalid UTF-8,
// control characters, format characters (bidi controls, zero-width
// characters, the byte order mark), private-use characters and the blank
// fillers that render as nothing are dropped; every run of white space
// becomes one space; the text is cut at maxTitle runes.
func cleanTitle(s string) string {
	var b strings.Builder
	n := 0
	space := false
	for i := 0; i < len(s) && n < maxTitle; {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == utf8.RuneError:
			continue
		case unicode.IsSpace(r) || unicode.Is(unicode.Cc, r):
			space = b.Len() > 0
			continue
		case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r), blank(r):
			continue
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
			if n == maxTitle {
				break
			}
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// blank says whether r is one of the letters that render as nothing.
func blank(r rune) bool {
	switch r {
	case 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800:
		return true
	}
	return false
}

// npmHolding is the version npm gives the empty package it puts in the place
// of one it took down. It is still reported: the project asks for a name that
// was malware, and anybody could have used that version before npm did.
const npmHolding = "0.0.1-security"

// The shapes of what the engine takes from advisory data into a finding.
var (
	advisoryIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)
	cveRe        = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
)

// goFixText is the fix of a finding about Go itself. It says what is known:
// go.mod names the lowest Go a build may use, not the one it does use.
func goFixText(version, fixed string) string {
	allows := "go.mod lets a build use Go " + version
	if fixed == "" {
		return allows + "; no fixed version is listed in the advisory data"
	}
	fixed, _, _ = strings.Cut(strings.TrimPrefix(fixed, "v"), "-") // 1.27.0-rc.3 is no version of a go line
	return "raise the go line or the toolchain line of go.mod to " + fixed + " or later; " + allows + ", and a build with a newer Go may have the fix already"
}

// fixText is the fix of a finding: the lowest fixed version the data
// gives, which has passed parseVersion, so it holds only ASCII letters,
// digits, '.', '-' and '+'. A Go version is written with its "v".
func fixText(ecosystem, version, fixed string, malicious bool) string {
	switch {
	case malicious && ecosystem == ecosystemNPM && version == npmHolding:
		return "remove the package; this version is the empty one npm puts in the place of malware, so look in the history of the lockfile whether an earlier one was installed"
	case malicious:
		return "remove the package; take every machine that installed it as broken into, and replace the passwords, keys and tokens that were on it, from another machine"
	}
	if fixed == "" {
		return "no fixed version is listed in the advisory data"
	}
	if ecosystem == ecosystemGo && !strings.HasPrefix(fixed, "v") {
		fixed = "v" + fixed
	}
	return "upgrade to " + fixed + " or later"
}
