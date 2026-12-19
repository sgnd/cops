package dependency

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// extVersion is a version of an ecosystem that does not order by semantic
// versioning: Maven, PyPI and Packagist each have an order of their own, and
// advisory data for them is written in it. Two of one ecosystem compare;
// versions of two ecosystems are never compared, since an advisory entry and
// a package are matched by ecosystem first.
type extVersion interface{ compare(extVersion) int }

// parseVersionIn reads a version of ecosystem eco: by semantic versioning for
// Go and npm, and in the order of its own for the others. It takes only ASCII
// letters, digits and ".-_+!", so a version it accepts can be shown as it is.
// The "0" of an OSV range is lower than every version.
func parseVersionIn(eco, s string) (version, error) {
	var parse func(string) (extVersion, bool)
	switch eco {
	case ecosystemMaven:
		parse = parseMaven
	case ecosystemPyPI:
		parse = parsePEP440
	case ecosystemPackagist:
		parse = parseComposer
	default:
		return parseVersion(s)
	}
	if s == "0" {
		return version{zero: true}, nil
	}
	if s == "" || len(s) > maxVersionLen || !extAlphabet(s) {
		return version{}, errVersion
	}
	ext, ok := parse(s)
	if !ok {
		return version{}, errVersion
	}
	return version{ext: ext}, nil
}

// parseLooseIn reads a version of advisory data of ecosystem eco. Go and npm
// data may leave out the last numbers (parseLoose); the others are read as
// their ecosystem reads a version, and one it cannot read is an error.
func parseLooseIn(eco, s string, last bool) (version, string, error) {
	if !extEcosystem(eco) {
		return parseLoose(s, last)
	}
	v, err := parseVersionIn(eco, s)
	return v, s, err
}

// mustParse parses a version that has passed parseVersion before.
func mustParse(s string) version {
	v, _ := parseVersion(s)
	return v
}

// mustParseIn parses a version that has passed parseLooseIn or parseVersionIn
// before.
func mustParseIn(eco, s string) version {
	v, _, _ := parseLooseIn(eco, s, false)
	return v
}

// extEcosystem says whether eco orders its versions by rules of its own.
func extEcosystem(eco string) bool {
	return eco == ecosystemMaven || eco == ecosystemPyPI || eco == ecosystemPackagist
}

// normalizeName is the name of a package as the engine keys it: PyPI names
// are lower case with each run of '-', '_' and '.' made one '-' (PEP 503),
// and Packagist names are lower case. The names of the others are as given:
// they are case-sensitive.
func normalizeName(eco, name string) string {
	switch eco {
	case ecosystemPyPI:
		var b strings.Builder
		dash := false
		for _, r := range strings.ToLower(name) {
			if r == '-' || r == '_' || r == '.' {
				dash = true
				continue
			}
			if dash {
				b.WriteByte('-')
				dash = false
			}
			b.WriteRune(r)
		}
		if dash {
			b.WriteByte('-')
		}
		return b.String()
	case ecosystemPackagist:
		return strings.ToLower(name)
	}
	return name
}

// extAlphabet says whether s has only the characters a version of the
// ecosystems above is written with.
func extAlphabet(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".-_+!", c) >= 0 {
			continue
		}
		return false
	}
	return true
}

// compareExt orders two versions of which at least one is of another order
// than semantic versioning.
func compareExt(a, b version) int {
	switch {
	case a.ext == nil && b.ext == nil:
		return 0
	case a.ext == nil:
		return -1
	case b.ext == nil:
		return 1
	}
	return a.ext.compare(b.ext)
}

// compareDigits compares two strings of digits, of any length and with or
// without leading zeros.
func compareDigits(a, b string) int { return compareNumbers(trimZeros(a), trimZeros(b)) }

// Maven.
//
// mavenVersion is Maven's ComparableVersion, as Maven 3.9 writes it: the
// version is cut into numbers, qualifiers and sub-lists at '.', '-' and where
// a digit meets a letter, and trailing zeros, "ga", "final" and "release" are
// dropped. A number is above a qualifier, the qualifiers go alpha, beta,
// milestone, rc, snapshot, none, sp, and one it does not know is above sp,
// in the order of its letters.
type mavenVersion struct{ list *mList }

func (v mavenVersion) compare(o extVersion) int {
	w, _ := o.(mavenVersion)
	return v.list.cmp(w.list)
}

// An item of a Maven version: a number, a qualifier or a list. cmp takes nil
// for the end of a shorter list.
type mItem interface {
	isNull() bool
	cmp(mItem) int
}

type (
	mInt  string // digits, no leading zero
	mStr  string // a qualifier, in lower case, aliases applied
	mList struct{ items []mItem }
)

var mQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

// mRelease is where the empty qualifier stands in mQualifiers.
var mRelease = strconv.Itoa(slices.Index(mQualifiers, ""))

// comparable is the key a qualifier is ordered by: its place in the list,
// or for one that is not there the length of the list and the qualifier.
func (s mStr) comparable() string {
	if i := slices.Index(mQualifiers, string(s)); i >= 0 {
		return strconv.Itoa(i)
	}
	return strconv.Itoa(len(mQualifiers)) + "-" + string(s)
}

func (i mInt) isNull() bool   { return i == "0" }
func (s mStr) isNull() bool   { return s == "" }
func (l *mList) isNull() bool { return len(l.items) == 0 }

func (i mInt) cmp(o mItem) int {
	switch o := o.(type) {
	case nil:
		if i == "0" {
			return 0
		}
		return 1
	case mInt:
		return compareNumbers(string(i), string(o))
	}
	return 1 // a number is above a qualifier and a list
}

func (s mStr) cmp(o mItem) int {
	switch o := o.(type) {
	case nil:
		return strings.Compare(s.comparable(), mRelease)
	case mStr:
		return strings.Compare(s.comparable(), o.comparable())
	}
	return -1 // a qualifier is below a number and a list
}

func (l *mList) cmp(o mItem) int {
	switch o := o.(type) {
	case nil:
		// Every item, not only the first (ComparableVersion of Maven 3.9,
		// MNG-6964): 1-ga.1 is above 1.
		for _, it := range l.items {
			if c := it.cmp(nil); c != 0 {
				return c
			}
		}
		return 0
	case mInt:
		return -1
	case mStr:
		return 1
	case *mList:
		for i := 0; i < len(l.items) || i < len(o.items); i++ {
			var a, b mItem
			if i < len(l.items) {
				a = l.items[i]
			}
			if i < len(o.items) {
				b = o.items[i]
			}
			var c int
			switch {
			case a == nil && b == nil:
			case a == nil:
				c = -b.cmp(nil)
			default:
				c = a.cmp(b)
			}
			if c != 0 {
				return c
			}
		}
	}
	return 0
}

// normalize drops the items at the end of a list that say nothing: zeros,
// empty qualifiers and empty lists, up to the first that does.
func (l *mList) normalize() {
	for i := len(l.items) - 1; i >= 0; i-- {
		last := l.items[i]
		if last.isNull() {
			l.items = slices.Delete(l.items, i, i+1)
		} else if _, isList := last.(*mList); !isList {
			break
		}
	}
}

// mavenItem is the item of one token. A qualifier of a single letter is
// alpha, beta or milestone when a digit follows it.
func mavenItem(isDigit bool, tok string, followedByDigit bool) mItem {
	if isDigit {
		return mInt(trimZeros(tok))
	}
	if followedByDigit && len(tok) == 1 {
		switch tok[0] {
		case 'a':
			tok = "alpha"
		case 'b':
			tok = "beta"
		case 'm':
			tok = "milestone"
		}
	}
	switch tok {
	case "ga", "final", "release":
		tok = ""
	case "cr":
		tok = "rc"
	}
	return mStr(tok)
}

func parseMaven(s string) (extVersion, bool) {
	if !strings.ContainsFunc(s, func(r rune) bool { return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) {
		return nil, false
	}
	s = strings.ToLower(s)
	root := &mList{}
	list := root
	lists := []*mList{root} // in the order they were made
	sub := func() {
		next := &mList{}
		list.items = append(list.items, next)
		list = next
		lists = append(lists, next)
	}
	isDigit, start := false, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '.' || c == '-':
			if i == start {
				list.items = append(list.items, mInt("0"))
			} else {
				list.items = append(list.items, mavenItem(isDigit, s[start:i], false))
			}
			start = i + 1
			if c == '-' {
				sub()
			}
		case c >= '0' && c <= '9':
			if !isDigit && i > start {
				// 1.0.0.X1 is below 1.0.0-X2: a qualifier that is not after
				// a dash is read as if it were.
				if len(list.items) > 0 {
					sub()
				}
				list.items = append(list.items, mavenItem(false, s[start:i], true))
				start = i
				sub()
			}
			isDigit = true
		default:
			if isDigit && i > start {
				list.items = append(list.items, mavenItem(true, s[start:i], false))
				start = i
				sub()
			}
			isDigit = false
		}
	}
	if len(s) > start {
		if !isDigit && len(list.items) > 0 {
			sub()
		}
		list.items = append(list.items, mavenItem(isDigit, s[start:], false))
	}
	for i := len(lists) - 1; i >= 0; i-- {
		lists[i].normalize()
	}
	return mavenVersion{root}, true
}

// PyPI.
//
// pyVersion is a version of PEP 440, with the order of that PEP: the epoch,
// the release without its trailing zeros, then a development release below a
// pre-release below the release below a post-release, and a local version
// above the version it is local to.
type pyVersion struct {
	epoch   string
	release []string
	pre     *pyPre // nil when there is none
	post    *string
	dev     *string
	local   []pyLocal // nil when there is none
}

type pyPre struct {
	rank int // a 1, b 2, rc 3
	n    string
}

type pyLocal struct {
	n   string // digits, when the segment is a number
	str string // else the segment in lower case
}

// pepRe is the pattern of Appendix B of PEP 440, whole and without case.
var pepRe = regexp.MustCompile(`(?i)^v?(?:(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)` +
	`([-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]+)?)?` +
	`((?:-([0-9]+))|(?:[-_.]?(post|rev|r)[-_.]?([0-9]+)?))?` +
	`([-_.]?(dev)[-_.]?([0-9]+)?)?)` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

func parsePEP440(s string) (extVersion, bool) {
	m := pepRe.FindStringSubmatch(s)
	if m == nil {
		return nil, false
	}
	v := pyVersion{epoch: trimZeros(m[1])}
	if m[1] == "" {
		v.epoch = "0"
	}
	v.release = strings.Split(m[2], ".")
	for i := range v.release {
		v.release[i] = trimZeros(v.release[i])
	}
	for len(v.release) > 0 && v.release[len(v.release)-1] == "0" {
		v.release = v.release[:len(v.release)-1]
	}
	number := func(n string) string {
		if n == "" {
			return "0"
		}
		return trimZeros(n)
	}
	if m[3] != "" {
		rank := map[string]int{"alpha": 1, "a": 1, "beta": 2, "b": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}[strings.ToLower(m[4])]
		v.pre = &pyPre{rank, number(m[5])}
	}
	if m[6] != "" {
		n := number(m[7] + m[9])
		v.post = &n
	}
	if m[10] != "" {
		n := number(m[12])
		v.dev = &n
	}
	if m[13] != "" {
		for _, seg := range strings.FieldsFunc(strings.ToLower(m[13]), func(r rune) bool { return r == '-' || r == '_' || r == '.' }) {
			if numeric(seg) {
				v.local = append(v.local, pyLocal{n: trimZeros(seg)})
			} else {
				v.local = append(v.local, pyLocal{str: seg})
			}
		}
	}
	return v, true
}

func (v pyVersion) compare(o extVersion) int {
	w, _ := o.(pyVersion)
	if c := cmp.Or(compareNumbers(v.epoch, w.epoch), compareList(v.release, w.release)); c != 0 {
		return c
	}
	if c := comparePre(v, w); c != 0 {
		return c
	}
	if c := compareOptional(v.post, w.post, -1); c != 0 {
		return c
	}
	if c := compareOptional(v.dev, w.dev, 1); c != 0 {
		return c
	}
	return compareLocal(v.local, w.local)
}

// compareList compares two lists of numbers as tuples: the shorter of two
// that start alike is lower.
func compareList(a, b []string) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := compareNumbers(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// comparePre puts the pre-releases in order: a development release with no
// pre-release or post-release is below all, a version with none is above all,
// and the rest by letter and number.
func comparePre(v, w pyVersion) int {
	key := func(x pyVersion) (int, int, string) {
		switch {
		case x.pre == nil && x.post == nil && x.dev != nil:
			return 0, 0, ""
		case x.pre == nil:
			return 2, 0, ""
		}
		return 1, x.pre.rank, x.pre.n
	}
	ka, ra, na := key(v)
	kb, rb, nb := key(w)
	if c := cmp.Or(cmp.Compare(ka, kb), cmp.Compare(ra, rb)); c != 0 {
		return c
	}
	if ka == 1 {
		return compareNumbers(na, nb)
	}
	return 0
}

// compareOptional compares two numbers of which one may be missing; a missing
// one is below all when missing is -1 and above all when it is 1.
func compareOptional(a, b *string, missing int) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return missing
	case b == nil:
		return -missing
	}
	return compareNumbers(*a, *b)
}

// compareLocal compares local versions: none is below any, a number is above
// a word, and the shorter of two that start alike is lower.
func compareLocal(a, b []pyLocal) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return -1
	case b == nil:
		return 1
	}
	for i := 0; i < len(a) && i < len(b); i++ {
		x, y := a[i], b[i]
		var c int
		switch {
		case x.str == "" && y.str == "":
			c = compareNumbers(x.n, y.n)
		case x.str == "":
			c = 1
		case y.str == "":
			c = -1
		default:
			c = strings.Compare(x.str, y.str)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// Packagist.
//
// phpVersion is a version as Composer normalizes it: up to four numbers, and
// a stability with a number. A branch (dev-main, 1.x-dev) is not a version
// and does not parse, nor does a development version (1.0.0-dev): it is a
// branch head, and ordered below the first alpha of its number it would pass
// for older than the range that starts there. Build metadata after '+' is
// dropped.
type phpVersion struct {
	nums      [4]string
	stability int // alpha 1, beta 2, RC 3, stable 4, patch 5
	n         []string
}

var composerRe = regexp.MustCompile(`(?i)^v?([0-9]{1,5})(\.[0-9]+)?(\.[0-9]+)?(\.[0-9]+)?` +
	`[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?[0-9]+)*))?$`)

func parseComposer(s string) (extVersion, bool) {
	s, _, _ = strings.Cut(s, "+")
	m := composerRe.FindStringSubmatch(s)
	if m == nil {
		return nil, false
	}
	v := phpVersion{stability: 4}
	for i := range v.nums {
		v.nums[i] = "0"
		if p := strings.TrimPrefix(m[i+1], "."); p != "" {
			v.nums[i] = trimZeros(p)
		}
	}
	switch strings.ToLower(m[5]) {
	case "alpha", "a":
		v.stability = 1
	case "beta", "b":
		v.stability = 2
	case "rc":
		v.stability = 3
	case "patch", "pl", "p":
		v.stability = 5
	}
	for _, p := range strings.FieldsFunc(m[6], func(r rune) bool { return r == '.' || r == '-' }) {
		v.n = append(v.n, trimZeros(p))
	}
	return v, true
}

func (v phpVersion) compare(o extVersion) int {
	w, _ := o.(phpVersion)
	for i := range v.nums {
		if c := compareNumbers(v.nums[i], w.nums[i]); c != 0 {
			return c
		}
	}
	return cmp.Or(cmp.Compare(v.stability, w.stability), compareList(v.n, w.n))
}
