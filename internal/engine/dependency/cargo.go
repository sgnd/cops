package dependency

import (
	"errors"
	"path"
	"regexp"
	"slices"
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

	maxManifestKeys  = 16 // the parts of a key or a header of a Cargo.toml
	maxManifestDepth = 32 // arrays and inline tables inside each other in a Cargo.toml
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
// work out which addresses Cargo takes as the same index. A source of
// another registry, of git ("git+") or of a path ("path+") is not the
// registry. A source of any other kind is an error: Cargo writes none.
func cratesIOSource(src string) (bool, error) {
	if src == cratesIOGit || src == cratesIOSparse {
		return true, nil
	}
	u, ok := strings.CutPrefix(src, "registry+")
	if !ok {
		if u, ok = strings.CutPrefix(src, "sparse+"); !ok {
			if strings.HasPrefix(src, "git+") || strings.HasPrefix(src, "path+") {
				return false, nil
			}
			return false, errCargo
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
	text, ok := cargoText(src)
	if !ok {
		return nil, errCargo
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

// cargoText is the text of a Cargo file with its line breaks as "\n". It is
// false for bytes that are not UTF-8 and for control characters other than tab
// and a line break.
func cargoText(src []byte) (string, bool) {
	if !utf8.Valid(src) {
		return "", false
	}
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	for i := 0; i < len(text); i++ {
		if c := text[i]; c < 0x20 && c != '\t' && c != '\n' || c == 0x7f {
			return "", false
		}
	}
	return text, true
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
		_, ok := p.array()
		return tomlValue{kind: 'a'}, ok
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
func (p *tomlReader) array() ([]string, bool) {
	var list []string
	p.i++ // [
	for {
		p.skipSpace()
		if p.at(']') {
			p.i++
			return list, true
		}
		if !p.at('"') && !p.at('\'') {
			return nil, false
		}
		s, ok := p.str()
		if !ok {
			return nil, false
		}
		list = append(list, s)
		p.skipSpace()
		switch {
		case p.at(','):
			p.i++
		case p.at(']'):
			p.i++
			return list, true
		default:
			return nil, false
		}
	}
}

// cargoManifest is what is read from a Cargo.toml (cargoWorkspace).
type cargoManifest struct {
	known    bool     // the rest can be told for sure
	name     string   // the name of its package, "" when it has none or it is not read
	declared bool     // it declares [workspace]
	members  []string // the paths its "members" gives
	patterns []string // the patterns its "members" gives
	exclude  []string // the paths its "exclude" gives
	odd      bool     // it has an "exclude" that the reader cannot place
}

// excludes says whether the workspace m declares leaves out the manifest in
// the folder rel, a path below that of m. Cargo takes each "exclude" and each
// "members" as the start of a path, never as a pattern, and "members" wins
// (WorkspaceRootConfig::is_excluded). An "exclude" that cannot be placed may
// leave out every folder "members" does not start the path of.
func (m cargoManifest) excludes(rel string) bool {
	starts := func(dir string) bool { return pathUnder(rel, dir) }
	return !slices.ContainsFunc(m.members, starts) && (m.odd || slices.ContainsFunc(m.exclude, starts))
}

// lists says whether "members" names the folder rel, by its path or by a
// pattern. A path dependency of a member is a member as well, and is not
// listed: the lock names it (cargoLock.local).
func (m cargoManifest) lists(rel string) bool {
	return slices.Contains(m.members, rel) || slices.ContainsFunc(m.patterns, func(p string) bool {
		return cargoGlob(strings.Split(p, "/"), strings.Split(rel, "/"))
	})
}

// cargoGlob says whether a pattern matches a path, both split at the slashes:
// "**" is any number of folders, and "*", "?" and "[...]" stay inside one. A
// pattern that is not valid matches nothing.
func cargoGlob(pattern, name []string) bool {
	at := make([]bool, len(name)+1) // at[i]: the pattern so far matches the first i folders
	at[0] = true
	for _, p := range pattern {
		next := make([]bool, len(name)+1)
		if p == "**" {
			seen := false
			for i := range at {
				seen = seen || at[i]
				next[i] = seen
			}
		} else {
			p = strings.ReplaceAll(p, "[!", "[^")
			for i, n := range name {
				ok, err := path.Match(p, n)
				next[i+1] = at[i] && ok && err == nil
			}
		}
		at = next
	}
	return at[len(name)]
}

// cargoLock is what a Cargo.lock says of the manifests below it.
type cargoLock struct {
	local   map[string]bool // the names of the packages without a source: the members of the workspace and the crates they have by path
	sourced map[string]bool // the packages with a source, by cargoAt
}

// cargoAt is a package by its name and version, neither of which holds a space.
func cargoAt(name, version string) string { return name + " " + version }

// readCargoLock reads a Cargo.lock. It is empty for a lock that does not
// parse, which fails the scan where it is read.
func readCargoLock(src []byte) cargoLock {
	l := cargoLock{local: map[string]bool{}, sourced: map[string]bool{}}
	text, ok := cargoText(src)
	if !ok {
		return l
	}
	entries, err := cargoEntries(text)
	if err != nil {
		return l
	}
	for _, e := range entries {
		switch {
		case e.name == nil || e.version == nil:
		case e.source == nil:
			l.local[*e.name] = true
		default:
			l.sourced[cargoAt(*e.name, *e.version)] = true
		}
	}
	return l
}

// cargoPackage is the name and version in the [package] of a Cargo.toml, ""
// for one that is not there as a plain string. It reads no further than both:
// the manifest of a published crate starts with them, and may hold keys with an
// escape, which this reader does not read, further down.
func cargoPackage(src []byte) (name, version string) {
	p, ok := cargoTOML(src)
	if !ok {
		return "", ""
	}
	p.tables(func([]string, bool) bool { return true }, func(table, key []string) bool {
		at := slices.Concat(table, key)
		if q := *p; len(at) == 2 && at[0] == "package" && (q.at('"') || q.at('\'')) {
			switch at[1] {
			case "name":
				name, _ = q.str()
			case "version":
				version, _ = q.str()
			}
		}
		return name == "" || version == ""
	})
	return name, version
}

// pathUnder says whether the clean path p is dir or below it.
func pathUnder(p, dir string) bool {
	return dir == "." || p == dir || strings.HasPrefix(p, dir+"/")
}

// cargoPath is a path of "members" or "exclude", clean. It is false for one
// the reader does not place: an absolute path, one with "..", a backslash or a
// colon. pattern says that it is a pattern.
func cargoPath(s string) (at string, pattern, ok bool) {
	if path.IsAbs(s) || strings.ContainsAny(s, "\\:") || slices.Contains(strings.Split(s, "/"), "..") {
		return "", false, false
	}
	return path.Clean(s), strings.ContainsAny(s, "*?[]"), true
}

// cargoTOML is the reader of a manifest or a settings file of Cargo. One byte
// order mark at the start is passed over, as Cargo does.
func cargoTOML(src []byte) (*tomlReader, bool) {
	text, ok := cargoText(src)
	return &tomlReader{s: strings.TrimPrefix(text, "\ufeff")}, ok
}

// cargoWorkspace reads from a Cargo.toml whether it declares a [workspace]
// table, the "members" and "exclude" of that table, and the name of its
// package. Nothing else of the manifest is kept. A table [workspace.<key>] declares the workspace too.
//
// known is false when this cannot be told for sure: a "workspace" at the top
// given as an inline table or by dotted keys, [[workspace]], a second
// [workspace], a "workspace" key of the package (it names a workspace root
// elsewhere, which this reader does not follow), a "package" given at the top
// as an inline table, a key with an escape, and a file that is not TOML as this
// reader reads it (bytes that are not UTF-8, control characters, a string or
// an array that does not end, a header of more than maxManifestKeys keys,
// values nested deeper than maxManifestDepth).
func cargoWorkspace(src []byte) cargoManifest {
	p, ok := cargoTOML(src)
	if !ok {
		return cargoManifest{}
	}
	m := cargoManifest{known: true}
	header := false // [workspace] was read
	ok = p.tables(func(path []string, array bool) bool {
		if path[0] == "package" && len(path) > 1 && path[1] == "workspace" {
			return false
		}
		if path[0] != "workspace" {
			return true
		}
		if len(path) == 1 && (array || header) {
			return false
		}
		header = header || len(path) == 1
		m.declared = true
		m.odd = m.odd || len(path) > 1 && path[1] == "exclude"
		return true
	}, func(table, key []string) bool {
		if q := *p; slices.Equal(slices.Concat(table, key), []string{"package", "name"}) && (q.at('"') || q.at('\'')) {
			m.name, _ = q.str()
		}
		switch {
		case len(table) == 0 && key[0] == "workspace":
			return false
		case len(table) == 0 && key[0] == "package" && (len(key) == 1 || key[1] == "workspace"):
			return false
		case len(table) == 1 && table[0] == "package" && key[0] == "workspace":
			return false
		case len(table) == 1 && table[0] == "workspace" && (key[0] == "exclude" || key[0] == "members"):
			list, plain := p.peekStrings()
			plain = plain && len(key) == 1
			for _, s := range list {
				at, pattern, ok := cargoPath(s)
				switch {
				case !ok || pattern && key[0] == "exclude":
					plain = false
				case key[0] == "exclude":
					m.exclude = append(m.exclude, at)
				case pattern:
					m.patterns = append(m.patterns, at)
				default:
					m.members = append(m.members, at)
				}
			}
			m.odd = m.odd || key[0] == "exclude" && !plain
		}
		return true
	})
	if !ok {
		return cargoManifest{}
	}
	return m
}

// cargoConfigPlain says whether the settings file of Cargo in src leaves the
// crates of a Cargo.lock as the lock gives them. These settings do not:
//
//   - paths puts folders in the place of crates, and the lock does not say so;
//   - include names more settings files, which are not read;
//   - resolver.lockfile-path puts the lock elsewhere.
//
// A replaced source (source.<name>.replace-with, which cargo vendor writes)
// does leave them: Cargo takes it to hold the same crates, by name and
// version, as those of the lock. What patch changes is in the lock. A file that is not
// TOML as this reader reads it is not plain.
func cargoConfigPlain(src []byte) bool {
	p, ok := cargoTOML(src)
	return ok && p.tables(func(path []string, array bool) bool {
		if len(path) == 1 && path[0] == "resolver" {
			return !array
		}
		return !cargoConfigMoves(path)
	}, func(table, key []string) bool {
		return !cargoConfigMoves(slices.Concat(table, key))
	})
}

// cargoConfigMoves says whether the setting at key is one of those
// cargoConfigPlain lists, or a table that may hold one.
func cargoConfigMoves(key []string) bool {
	switch key[0] {
	case "paths", "include":
		return true
	case "resolver":
		return len(key) == 1 || key[1] == "lockfile-path"
	}
	return false
}

// tables reads the whole text. It calls header with each table header, and key
// with each key, the header it is under (none at the top) and the reader at
// its value. It is false when one of them is, and when the text does not
// parse.
func (p *tomlReader) tables(header func(path []string, array bool) bool, key func(table, key []string) bool) bool {
	var table []string
	for {
		p.skipBlank()
		switch {
		case p.done():
			return true
		case p.at('\n'):
			p.i++
		case p.at('#'):
			p.skipLine()
		case p.at('['):
			path, array, ok := p.manifestHeader()
			if !ok || !p.endLine() || !header(path, array) {
				return false
			}
			table = path
		default:
			k, ok := p.dottedKey()
			if !ok || !p.at('=') {
				return false
			}
			p.i++
			p.skipBlank()
			if !key(table, k) || !p.skipValue(0) || !p.endLine() {
				return false
			}
		}
	}
}

// peekStrings is the array of strings at the reader, which stays where it is.
// It is false for any other value, and for a string with an escape.
func (p *tomlReader) peekStrings() ([]string, bool) {
	if !p.at('[') {
		return nil, false
	}
	q := *p
	return q.array()
}

// dottedKey reads a key of one or more parts, bare or quoted, with blanks
// around the dots, and the blanks after it. A quoted part with an escape is
// refused.
func (p *tomlReader) dottedKey() ([]string, bool) {
	var keys []string
	for {
		p.skipBlank()
		k, ok := p.key()
		if !ok || len(keys) == maxManifestKeys {
			return nil, false
		}
		keys = append(keys, k)
		p.skipBlank()
		if !p.at('.') {
			return keys, true
		}
		p.i++
	}
}

// manifestHeader reads a table header of a manifest, "[a.b]" or "[[a.b]]", of
// bare or quoted keys.
func (p *tomlReader) manifestHeader() (path []string, array, ok bool) {
	p.i++ // [
	if array = p.at('['); array {
		p.i++
	}
	if path, ok = p.dottedKey(); !ok || !p.at(']') {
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

// scalarBytes are the bytes of a number, a date and time, true or false.
const scalarBytes = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_+-.: "

// skipValue passes a value of any kind: a string of the four kinds, an array
// or an inline table over one or more lines, or a scalar of scalarBytes. A
// scalar is not checked further: what matters is where the value ends.
func (p *tomlReader) skipValue(depth int) bool {
	if depth == maxManifestDepth {
		return false
	}
	switch {
	case p.at('"'):
		return p.skipBasic()
	case p.at('\''):
		return p.skipLiteral()
	case p.at('['):
		p.i++
		for {
			p.skipSpace()
			if p.at(']') {
				p.i++
				return true
			}
			if !p.skipValue(depth + 1) {
				return false
			}
			if !p.listNext(']') {
				return false
			}
			if p.s[p.i-1] == ']' {
				return true
			}
		}
	case p.at('{'):
		p.i++
		for {
			p.skipSpace()
			if p.at('}') {
				p.i++
				return true
			}
			if _, ok := p.dottedKey(); !ok || !p.at('=') {
				return false
			}
			p.i++
			p.skipBlank()
			if !p.skipValue(depth + 1) {
				return false
			}
			if !p.listNext('}') {
				return false
			}
			if p.s[p.i-1] == '}' {
				return true
			}
		}
	}
	start := p.i
	for p.i < len(p.s) && strings.IndexByte(scalarBytes, p.s[p.i]) >= 0 {
		p.i++
	}
	v := strings.TrimRight(p.s[start:p.i], " ")
	p.i = start + len(v)
	return v != ""
}

// listNext passes what follows an item of an array or an inline table: a
// comma, or the closing byte, after blanks, line breaks and comments.
func (p *tomlReader) listNext(closing byte) bool {
	p.skipSpace()
	if p.at(',') || p.at(closing) {
		p.i++
		return true
	}
	return false
}

// skipBasic passes a basic string, "..." on one line or """...""" over lines,
// with its escapes.
func (p *tomlReader) skipBasic() bool {
	if strings.HasPrefix(p.s[p.i:], `"""`) {
		for j := p.i + 3; j < len(p.s); j++ {
			switch {
			case p.s[j] == '\\':
				j++
			case strings.HasPrefix(p.s[j:], `"""`):
				j += 3
				for k := 0; k < 2 && j < len(p.s) && p.s[j] == '"'; k++ {
					j++ // up to two quotes end the text before the closing three
				}
				p.i = j
				return true
			}
		}
		return false
	}
	for j := p.i + 1; j < len(p.s); j++ {
		switch p.s[j] {
		case '\\':
			if j+1 == len(p.s) || p.s[j+1] == '\n' {
				return false
			}
			j++
		case '"':
			p.i = j + 1
			return true
		case '\n':
			return false
		}
	}
	return false
}

// skipLiteral passes a literal string: in single quotes on one line, or in
// three single quotes over lines.
func (p *tomlReader) skipLiteral() bool {
	if !strings.HasPrefix(p.s[p.i:], "'''") {
		_, ok := p.str()
		return ok
	}
	end := strings.Index(p.s[p.i+3:], "'''")
	if end < 0 {
		return false
	}
	j := p.i + 3 + end + 3
	for k := 0; k < 2 && j < len(p.s) && p.s[j] == '\''; k++ {
		j++
	}
	p.i = j
	return true
}
