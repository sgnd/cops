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
type version struct {
	zero                bool
	major, minor, patch string
	pre                 []string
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
