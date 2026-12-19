package dependency

import (
	"cmp"
	"errors"
	"strings"
)

// maxVersionLen bounds a version string, from a lockfile or an advisory.
const maxVersionLen = 128

var errVersion = errors.New("dependency engine: a version is not a semantic version")

// version is a semantic version, as Go modules and npm use it: three
// numbers, a prerelease and build metadata. The numbers are kept as
// digit strings without leading zeros, so a number of any length compares
// right and none overflows. Build metadata is checked and dropped: it is
// not part of the order. Go's "+incompatible" is build metadata.
//
// zero is the "0" an OSV range starts with: lower than every version.
//
// ext is set instead of the numbers for a version of Maven, PyPI or
// Packagist, which order by rules of their own (extversion.go).
type version struct {
	zero                bool
	major, minor, patch string
	pre                 []string
	ext                 extVersion
}

// parseVersion reads "1.2.3", "v1.2.3", "1.2.3-rc.1+build" and the "0"
// of an OSV range. Anything else is an error: a range (^1.0.0), a tag, a
// URL, two numbers, a character outside ASCII letters, digits, '.', '-'
// and '+'.
func parseVersion(s string) (version, error) {
	if s == "0" {
		return version{zero: true}, nil
	}
	if len(s) > maxVersionLen {
		return version{}, errVersion
	}
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		if !identifiers(s[i+1:], false) {
			return version{}, errVersion
		}
		s = s[:i]
	}
	var v version
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre := s[i+1:]
		if !identifiers(pre, false) {
			return version{}, errVersion
		}
		for _, p := range strings.Split(pre, ".") {
			if numeric(p) {
				p = trimZeros(p)
			}
			v.pre = append(v.pre, p)
		}
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 || !identifiers(s, true) {
		return version{}, errVersion
	}
	v.major, v.minor, v.patch = trimZeros(parts[0]), trimZeros(parts[1]), trimZeros(parts[2])
	return v, nil
}

// parseLoose reads a version of advisory data, which is written by hand and
// may leave out the last numbers, or the dash before a prerelease: "13.0" is
// read as 13.0.0 and "9.6.0b1" as 9.6.0-b1. Where such a
// version ends a range and is itself in it, "6.5" stands for every 6.5.x,
// so last reads it as the highest one. It also returns the version as read.
func parseLoose(s string, last bool) (version, string, error) {
	v, err := parseVersion(s)
	if err == nil {
		return v, strings.TrimSpace(s), nil
	}
	if len(s) > maxVersionLen {
		return version{}, "", errVersion
	}
	core, rest := strings.TrimPrefix(s, "v"), ""
	if i := strings.IndexFunc(core, func(r rune) bool { return r != '.' && (r < '0' || r > '9') }); i >= 0 {
		core, rest = core[:i], core[i:]
		if rest[0] != '-' && rest[0] != '+' {
			rest = "-" + rest
		}
	}
	given := strings.Count(core, ".") + 1
	for n := given; n < 3; n++ {
		core += ".0"
	}
	v, err = parseVersion(core + rest)
	if last && rest == "" {
		highest := strings.Repeat("9", maxVersionLen) // no version is that long
		if given < 3 {
			v.patch = highest
		}
		if given < 2 {
			v.minor = highest
		}
	}
	return v, core + rest, err
}

// identifiers says whether s is dot-separated, non-empty identifiers of
// ASCII letters, digits and '-', or of digits only when digits is set.
func identifiers(s string, digits bool) bool {
	if s == "" {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			isDigit := c >= '0' && c <= '9'
			if digits && !isDigit {
				return false
			}
			if !isDigit && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && c != '-' {
				return false
			}
		}
	}
	return true
}

func numeric(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func trimZeros(s string) string {
	t := strings.TrimLeft(s, "0")
	if t == "" {
		return "0"
	}
	return t
}

// compareNumbers compares two digit strings without leading zeros.
func compareNumbers(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// compareVersion returns -1, 0 or 1 by the semantic versioning order:
// the numbers, then a prerelease below the release, then the prerelease
// identifiers one by one (numbers by value and below words, words in
// ASCII order, fewer identifiers lower when all before are equal).
func compareVersion(a, b version) int {
	switch {
	case a.zero && b.zero:
		return 0
	case a.zero:
		return -1
	case b.zero:
		return 1
	case a.ext != nil || b.ext != nil:
		return compareExt(a, b)
	}
	if c := cmp.Or(compareNumbers(a.major, b.major), compareNumbers(a.minor, b.minor), compareNumbers(a.patch, b.patch)); c != 0 {
		return c
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, y := a.pre[i], b.pre[i]
		xn, yn := numeric(x), numeric(y)
		var c int
		switch {
		case xn && yn:
			c = compareNumbers(x, y)
		case xn:
			c = -1
		case yn:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a.pre), len(b.pre))
}
