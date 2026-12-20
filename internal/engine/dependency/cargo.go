package dependency

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errCargo = errors.New("dependency engine: a Cargo.lock file does not parse")

const (
	// The two sources Cargo writes in a lock for a package of crates.io: by
	// the git index and by the HTTP (sparse) index.
	cratesIOGit    = "registry+https://github.com/rust-lang/crates.io-index"
	cratesIOSparse = "sparse+https://index.crates.io/"

	maxCargoName  = 255 // crates.io's own limit is lower; this bounds what is looked up
	maxHeaderKeys = 2   // [[package]], [metadata] and [[patch.unused]] are the headers Cargo writes
)

var (
	// cargoNameRe is the shape of the name of a crates.io crate: ASCII letters,
	// digits, "_" and "-". Cargo takes more letters for a crate that is not
	// from a registry; those names are not looked up.
	cargoNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*$`)

	// cargoVersionRe is the version of semver.org, as the semver crate of
	// Cargo reads it: three numbers without leading zeros, a prerelease whose
	// numeric parts have none, and build metadata.
	cargoVersionRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)` +
		`(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?` +
		`(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

func cargoName(n string) bool { return len(n) <= maxCargoName && cargoNameRe.MatchString(n) }

func cargoVersion(v string) bool { return len(v) <= maxVersionLen && cargoVersionRe.MatchString(v) }

// cratesIOSource says whether the source of a package of a lock is the
// crates.io registry. Only the two sources Cargo writes for it are. Any other
// registry source ("registry+" or "sparse+") on a host of the crates.io index
// is an error, and so is one whose host cannot be told: the reader does not
// work out which addresses Cargo takes as the same index. Every other source
// is not the registry.
func cratesIOSource(src string) (bool, error) {
	if src == cratesIOGit || src == cratesIOSparse {
		return true, nil
	}
	u, ok := strings.CutPrefix(src, "registry+")
	if !ok {
		if u, ok = strings.CutPrefix(src, "sparse+"); !ok {
			return false, nil
		}
	}
	if host, path, known := registryHost(u); !known || cratesIOHost(host, path) {
		return false, errCargo
	}
	return false, nil
}

// cratesIOHost says whether host serves the crates.io index: a host of
// crates.io, or one of GitHub with "crates.io-index" or an escape in its path.
func cratesIOHost(host, path string) bool {
	if host == "crates.io" || strings.HasSuffix(host, ".crates.io") {
		return true
	}
	path = strings.ToLower(path)
	return (host == "github.com" || strings.HasSuffix(host, ".github.com")) &&
		(strings.Contains(path, "crates.io-index") || strings.Contains(path, "%"))
}

// registryHost splits the address of a registry into its host, in lower case
// and without a final dot, and what follows the host. It is false when the
// host cannot be told for sure: no "scheme://", a backslash (which Cargo reads
// as a slash), an escape or a byte that is not a letter, digit, dot or "-" in
// the host, a port that is not a number, or no host where the scheme is not
// "file".
func registryHost(u string) (host, rest string, ok bool) {
	scheme, after, found := strings.Cut(u, "://")
	if !found || scheme == "" || strings.ContainsRune(u, '\\') {
		return "", "", false
	}
	if strings.Trim(strings.ToLower(scheme), "abcdefghijklmnopqrstuvwxyz0123456789+-.") != "" {
		return "", "", false
	}
	end := strings.IndexAny(after, "/?#")
	if end < 0 {
		end = len(after)
	}
	authority, rest := after[:end], after[end:]
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	host, port, hasPort := strings.Cut(authority, ":")
	if hasPort && (port == "" || strings.Trim(port, "0123456789") != "") {
		return "", "", false
	}
	host = strings.TrimRight(strings.ToLower(host), ".")
	if strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
		return "", "", false
	}
	if host == "" && !strings.EqualFold(scheme, "file") {
		return "", "", false
	}
	return host, rest, true
}

// cargoPackages reads a Cargo.lock file of lock version 1 (no "version"
// line), 2, 3 or 4: the packages of its [[package]] tables. It reads the part
// of TOML that Cargo writes a lock in, and refuses the rest, so that a file
// cannot give a package that Cargo reads and the engine does not see:
//
//   - values are basic or literal strings on one line without escapes,
//     decimal integers, true and false, and arrays of such strings, over one
//     or more lines; a key is a bare key or a quoted one, never a dotted one;
//     a table header is one or two bare keys between brackets;
//   - the packages are exactly the headers [[package]]. A key "package" or
//     "root" at the top, a table [root] (the lock of Cargo before 2018), and
//     any header that starts with "package" in another form, are refused, so
//     that no spelling of TOML can put a package where it is not read;
//   - keys the engine does not use are passed over where Cargo passes them
//     over: in a package (checksum, dependencies, replace), at the top and in
//     tables of another name ([metadata], [[patch.unused]]);
//   - a package without a name or a version, a name or version that is given
//     twice or is not a string, a lock version that is not 1 to 4, a file
//     with no package, bytes that are not UTF-8 and control characters other
//     than tab and a line break are an error.
//
// A package of crates.io, by one of the two sources Cargo writes for it, is a
// package of the engine; any other registry source on a host of the crates.io
// index is an error (cratesIOSource). One from another source (a git
// repository, a registry on another host, or none: the project itself and the
// crates it has by path) is not from a registry, and is counted as such. The
// name and version of a crates.io package are checked for their shape: the
// version is a semantic version without a "v" or leading zeros.
func cargoPackages(src []byte, file string, s *Summary) ([]Package, error) {
	if !utf8.Valid(src) {
		return nil, errCargo
	}
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	for i := 0; i < len(text); i++ {
		if c := text[i]; c < 0x20 && c != '\t' && c != '\n' || c == 0x7f {
			return nil, errCargo
		}
	}
	entries, err := cargoEntries(text)
	if err != nil {
		return nil, err
	}
	var out []Package
	for _, e := range entries {
		if e.name == nil || e.version == nil || *e.name == "" || *e.version == "" || e.source != nil && *e.source == "" {
			return nil, errCargo
		}
		registry := false
		if e.source != nil {
			var err error
			if registry, err = cratesIOSource(*e.source); err != nil {
				return nil, err
			}
		}
		if !registry {
			s.NotRegistry++
			continue
		}
		name, ver := *e.name, *e.version
		if !cargoName(name) || !cargoVersion(ver) {
			return nil, errCargo
		}
		out = append(out, Package{Ecosystem: ecosystemCratesIO, Name: name, Version: ver, PURL: purlOf(ecosystemCratesIO, name, ver), File: file})
	}
	return out, nil
}

// cargoEntry is one [[package]] of a lock: the keys the engine reads, nil
// where the lock does not give them.
type cargoEntry struct {
	name, version, source *string
}

// cargoEntries reads the text of a lock, already checked for its bytes, and
// returns its packages. There is at least one.
func cargoEntries(text string) ([]cargoEntry, error) {
	p := tomlReader{s: text}
	var entries []cargoEntry
	cur := -1                  // the package whose keys are being read, or -1
	top, locked := true, false // before the first header; "version" has been read
	for {
		p.skipBlank()
		switch {
		case p.done():
			if len(entries) == 0 {
				return nil, errCargo
			}
			return entries, nil
		case p.at('\n'):
			p.i++
		case p.at('#'):
			p.skipLine()
		case p.at('['):
			path, array, ok := p.header()
			if !ok || !p.endLine() {
				return nil, errCargo
			}
			top, cur = false, -1
			switch path[0] {
			case "package":
				if !array || len(path) != 1 {
					return nil, errCargo
				}
				entries = append(entries, cargoEntry{})
				cur = len(entries) - 1
			case "root":
				return nil, errCargo
			}
		default:
			key, ok := p.key()
			if !ok {
				return nil, errCargo
			}
			p.skipBlank()
			if !p.at('=') {
				return nil, errCargo
			}
			p.i++
			p.skipBlank()
			val, ok := p.value()
			if !ok || !p.endLine() {
				return nil, errCargo
			}
			switch {
			case top && (key == "package" || key == "root"):
				return nil, errCargo
			case top && key == "version":
				if v, err := strconv.Atoi(val.text); locked || val.kind != 'i' || err != nil || v < 1 || v > 4 {
					return nil, errCargo
				}
				locked = true
			case cur >= 0 && (key == "name" || key == "version" || key == "source"):
				var field **string
				switch key {
				case "name":
					field = &entries[cur].name
				case "version":
					field = &entries[cur].version
				default:
					field = &entries[cur].source
				}
				if val.kind != 's' || *field != nil {
					return nil, errCargo
				}
				text := val.text
				*field = &text
			}
		}
	}
}

// tomlReader reads the subset of TOML of a Cargo.lock, a byte at a time. A
// method that fails leaves the reader where it was; the caller stops.
type tomlReader struct {
	s string
	i int
}

// A value is a kind, 's' (string), 'i' (integer), 'b' (boolean) or 'a' (array
// of strings), and for a string or an integer its text.
type tomlValue struct {
	kind byte
	text string
}

func (p *tomlReader) done() bool     { return p.i >= len(p.s) }
func (p *tomlReader) at(c byte) bool { return p.i < len(p.s) && p.s[p.i] == c }

func (p *tomlReader) skipBlank() {
	for p.at(' ') || p.at('\t') {
		p.i++
	}
}

// skipLine passes a comment, up to its line break.
func (p *tomlReader) skipLine() {
	for !p.done() && !p.at('\n') {
		p.i++
	}
}

// endLine passes what may follow a value or a header (a comment) and the line
// break, or the end of the text.
func (p *tomlReader) endLine() bool {
	p.skipBlank()
	if p.at('#') {
		p.skipLine()
	}
	if p.done() {
		return true
	}
	if p.at('\n') {
		p.i++
		return true
	}
	return false
}

// skipSpace passes blanks, line breaks and comments inside an array.
func (p *tomlReader) skipSpace() {
	for {
		p.skipBlank()
		switch {
		case p.at('\n'):
			p.i++
		case p.at('#'):
			p.skipLine()
		default:
			return
		}
	}
}

func bareKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// bare reads a bare key.
func (p *tomlReader) bare() (string, bool) {
	start := p.i
	for p.i < len(p.s) && bareKeyByte(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i], p.i > start
}

// key reads the key of a line: a bare key, or a string. A dotted key is
// refused: the dot is left, and the line does not go on with "=".
func (p *tomlReader) key() (string, bool) {
	if p.at('"') || p.at('\'') {
		v, ok := p.str()
		return v, ok
	}
	return p.bare()
}

// header reads a table header, "[a]", "[a.b]", "[[a]]" or "[[a.b]]", of bare
// keys. A header of more keys is refused: Cargo writes none.
func (p *tomlReader) header() (path []string, array, ok bool) {
	p.i++ // [
	if array = p.at('['); array {
		p.i++
	}
	for {
		p.skipBlank()
		k, ok := p.bare()
		if !ok || len(path) == maxHeaderKeys {
			return nil, false, false
		}
		path = append(path, k)
		p.skipBlank()
		if !p.at('.') {
			break
		}
		p.i++
	}
	if !p.at(']') {
		return nil, false, false
	}
	p.i++
	if array {
		if !p.at(']') {
			return nil, false, false
		}
		p.i++
	}
	return path, array, true
}

// str reads a string of one line: "..." with no escape, or '...'. A string
// over lines, which starts with three quotes, reads here as an empty string
// followed by a quote, and the caller refuses it.
func (p *tomlReader) str() (string, bool) {
	q := p.s[p.i]
	start := p.i + 1
	for j := start; j < len(p.s); j++ {
		switch p.s[j] {
		case q:
			p.i = j + 1
			return p.s[start:j], true
		case '\n':
			return "", false
		case '\\':
			if q == '"' {
				return "", false
			}
		}
	}
	return "", false
}

// value reads a value: a string, a decimal integer without leading zeros, true,
// false, or an array of strings.
func (p *tomlReader) value() (tomlValue, bool) {
	switch {
	case p.at('"') || p.at('\''):
		v, ok := p.str()
		return tomlValue{'s', v}, ok
	case p.at('['):
		return tomlValue{kind: 'a'}, p.array()
	case p.at('t') && strings.HasPrefix(p.s[p.i:], "true"):
		p.i += len("true")
		return tomlValue{kind: 'b'}, true
	case p.at('f') && strings.HasPrefix(p.s[p.i:], "false"):
		p.i += len("false")
		return tomlValue{kind: 'b'}, true
	}
	start := p.i
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	n := p.s[start:p.i]
	if n == "" || len(n) > 18 || len(n) > 1 && n[0] == '0' {
		return tomlValue{}, false
	}
	return tomlValue{'i', n}, true
}

// array reads an array of strings over one or more lines, with comments and a
// comma after the last.
func (p *tomlReader) array() bool {
	p.i++ // [
	for {
		p.skipSpace()
		if p.at(']') {
			p.i++
			return true
		}
		if !p.at('"') && !p.at('\'') {
			return false
		}
		if _, ok := p.str(); !ok {
			return false
		}
		p.skipSpace()
		switch {
		case p.at(','):
			p.i++
		case p.at(']'):
			p.i++
			return true
		default:
			return false
		}
	}
}
