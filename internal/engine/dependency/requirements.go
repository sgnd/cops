package dependency

import (
	"bytes"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The limits of a requirements file, and of the files it names with -r.
const (
	maxReqLine    = 64 << 10 // bytes of one requirement, after its lines are joined
	maxReqDepth   = 8        // files named by files named by files
	maxReqInclude = 100      // files named, in all, by one requirements file
)

// readSibling reads the file at rel, a path of forward slashes below the scan
// root, that a file being read names: an include of requirements, a parent
// pom. It says false when there is none, and counts one it will not read (a
// link, a file over the size limit). It never reads outside the scan root.
type readSibling func(rel string, s *Summary) ([]byte, bool)

// The reader follows pip's own: pip/_internal/req/req_file.py and
// pip/_internal/cli/cmdoptions.py of pip 26.2.2, with Python's str.splitlines,
// str.strip and shlex.split. The names in the comments below are pip's.
var (
	// reqRe splits a requirement into its name, its extras and what comes
	// after: the specifiers. The name is the shape of PEP 508.
	reqRe = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	// atRe finds a direct reference: name @ url.
	atRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\s*(?:\[[^\]]*\])?\s*@`)
	// specVersionRe is the characters of the version of a specifier.
	specVersionRe = regexp.MustCompile(`^[A-Za-z0-9._+!*-]+$`)
	// pep263Re finds the encoding a comment names (PEP263_ENCODING_RE, a
	// bytes pattern, so its \s and \w are ASCII).
	pep263Re = regexp.MustCompile(`coding[:=][ \t\n\r\f\v]*([-A-Za-z0-9_.]+)`)
	// envVarRe is a variable pip replaces by its value on the machine that
	// installs (ENV_VAR_RE).
	envVarRe = regexp.MustCompile(`\$\{[A-Z0-9_]+\}`)
)

// requirementsText returns the text of a requirements file as pip decodes it
// (_decode_req_file): a UTF-8 byte order mark is dropped; else the encoding a
// comment on one of the first two lines names (PEP 263) is used; else UTF-8.
// It says false for a text cops does not decode as pip would: another byte
// order mark, another encoding named, ASCII named for bytes that are not, and
// bytes that are not UTF-8, which pip decodes by the locale of the machine.
func requirementsText(src []byte) (string, bool) {
	if rest, ok := bytes.CutPrefix(src, []byte("\xef\xbb\xbf")); ok {
		return string(rest), utf8.Valid(rest)
	}
	lines := bytes.SplitN(src, []byte("\n"), 3)
	for _, line := range lines[:min(2, len(lines))] {
		if len(line) == 0 || line[0] != '#' {
			continue
		}
		if m := pep263Re.FindSubmatch(line); m != nil {
			switch pythonCodec(string(m[1])) {
			case "utf_8":
				return string(src), utf8.Valid(src)
			case "ascii":
				return string(src), isASCII(src)
			}
			return "", false
		}
	}
	return string(src), utf8.Valid(src)
}

// pythonCodec is the codec of Python that an encoding name finds, for the
// two that read text as cops does, or "": the name is normalised as
// encodings.normalize_encoding does it and looked up in encodings.aliases.
func pythonCodec(name string) string {
	var b strings.Builder
	punct := false
	for _, c := range strings.ToLower(name) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' {
			if punct && b.Len() > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(c)
			punct = false
		} else {
			punct = true
		}
	}
	switch b.String() {
	case "utf_8", "utf8", "u8", "utf", "utf8_ucs2", "utf8_ucs4", "cp65001", "csutf8", "utf_8_sig", "utf8_sig":
		return "utf_8"
	case "ascii", "646", "ansi_x3.4_1968", "ansi_x3.4_1986", "ansi_x3_4_1968", "cp367", "csascii", "ibm367",
		"iso646_us", "iso_646.irv_1991", "iso_ir_6", "us", "us_ascii":
		return "ascii"
	}
	return ""
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// pythonSpace says whether Python takes r for white space (str.isspace, and
// \s of a str pattern): Go's white space and the four separators \x1c to \x1f.
func pythonSpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

// pythonStrip is Python's str.strip().
func pythonStrip(s string) string { return strings.TrimFunc(s, pythonSpace) }

// pythonLines splits text as Python's str.splitlines does: at "\r\n" and at
// each of \n \r \v \f \x1c \x1d \x1e U+0085 U+2028 U+2029.
func pythonLines(text string) []string {
	var out []string
	start := 0
	for i := 0; i < len(text); {
		r, n := utf8.DecodeRuneInString(text[i:])
		switch r {
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, text[start:i])
			i += n
			start = i
		case '\r':
			out = append(out, text[start:i])
			i += n
			if i < len(text) && text[i] == '\n' {
				i++
			}
			start = i
		default:
			i += n
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}

// commentLine says whether a line is a comment, as COMMENT_RE.match does:
// '#' after nothing but white space.
func commentLine(line string) bool {
	return strings.HasPrefix(strings.TrimLeftFunc(line, pythonSpace), "#")
}

// logicalLines joins the lines that end in a backslash with the one after,
// dropping the backslashes at both ends of each, and a comment line ends the
// join (join_lines).
func logicalLines(lines []string) []string {
	var out, cur []string
	for _, line := range lines {
		comment := commentLine(line)
		if !strings.HasSuffix(line, "\\") || comment {
			if comment {
				line = " " + line // so that it is read as a comment after what it joins
			}
			if len(cur) > 0 {
				out = append(out, strings.Join(append(cur, line), ""))
				cur = nil
			} else {
				out = append(out, line)
			}
			continue
		}
		cur = append(cur, strings.Trim(line, "\\"))
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, ""))
	}
	return out
}

// stripComment cuts a line at the first '#' that starts it or follows white
// space (ignore_comments, COMMENT_RE). A '#' in a URL (#egg=name) does not.
func stripComment(line string) string {
	prev := ' '
	for i, r := range line {
		if r == '#' && (i == 0 || pythonSpace(prev)) {
			return line[:i]
		}
		prev = r
	}
	return line
}

// directReference says whether a requirement is not asked of the index: a URL
// or VCS address, name @ url, a file or a path.
func directReference(head string) bool {
	lower := strings.ToLower(head)
	switch {
	case strings.Contains(head, "://"), strings.HasPrefix(lower, "file:"), strings.ContainsAny(head, "/\\"), atRe.MatchString(head):
		return true
	}
	for _, ext := range []string{".whl", ".tar.gz", ".tgz", ".zip"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	c := head[0]
	return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') // ./x, ~/x
}

// pinOf returns the version a list of specifiers pins: the one of its ==
// and === clauses, when there is one and the others do not name another. A
// clause it cannot read, a wildcard, or a list with no such clause pins none:
// the answer is "", which is no version.
func pinOf(spec string) string {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "(") && strings.HasSuffix(spec, ")") {
		spec = strings.TrimSpace(spec[1 : len(spec)-1])
	}
	pin := ""
	for _, clause := range strings.Split(spec, ",") {
		clause = strings.TrimSpace(clause)
		op := ""
		for _, o := range []string{"===", "==", "~=", "!=", "<=", ">=", "<", ">"} {
			if strings.HasPrefix(clause, o) {
				op = o
				break
			}
		}
		ver := strings.TrimSpace(strings.TrimPrefix(clause, op))
		if op == "" || !specVersionRe.MatchString(ver) {
			return ""
		}
		if (op == "==" || op == "===") && !strings.Contains(ver, "*") {
			if pin != "" && pin != ver {
				return ""
			}
			pin = ver
		}
	}
	return pin
}

// pipLongOptions are the long options of a line of a requirements file
// (SUPPORTED_OPTIONS and SUPPORTED_OPTIONS_REQ), and whether each takes a
// value. Any other option makes pip refuse the file.
var pipLongOptions = map[string]bool{
	"--index-url": true, "--pypi-url": true, "--extra-index-url": true, "--no-index": false,
	"--constraint": true, "--requirement": true, "--editable": true, "--find-links": true,
	"--no-binary": true, "--only-binary": true, "--prefer-binary": false,
	"--require-hashes": false, "--no-require-hashes": false, "--pre": false,
	"--all-releases": true, "--only-final": true, "--trusted-host": true, "--use-feature": true,
	"--hash": true, "--config-settings": true,
}

// pipShortOptions are the short options, each the same as a long one. All of
// them take a value.
var pipShortOptions = map[byte]string{
	'i': "--index-url", 'c': "--constraint", 'r': "--requirement", 'e': "--editable", 'f': "--find-links", 'C': "--config-settings",
}

// pipLine is a line of a requirements file as pip parses it (parse_line):
// the requirement, and the files and editables its options name.
type pipLine struct {
	args                                 string
	requirements, constraints, editables []string
}

// parsePipLine parses a line as pip does. The requirement ends before the
// first word that starts with '-', words being split at a space and nothing
// else (break_args_options); the rest is split as a shell would (shlex.split)
// and read by optparse, where a long option may be cut to any start that no
// other option shares. It says false where pip refuses the line.
func parsePipLine(line string) (pipLine, bool) {
	l := pipLine{args: line}
	tokens := strings.Split(line, " ")
	var rest string
	for i, tok := range tokens {
		if strings.HasPrefix(tok, "-") {
			l.args, rest = strings.Join(tokens[:i], " "), strings.Join(tokens[i:], " ")
			break
		}
	}
	words, ok := shellWords(rest)
	if !ok {
		return pipLine{}, false
	}
	for i := 0; i < len(words); i++ {
		w := words[i]
		var name, value string
		given := false
		switch {
		case w == "--":
			return l, true // what follows is not an option
		case strings.HasPrefix(w, "--"):
			n, v, eq := strings.Cut(w, "=")
			if name, ok = longOption(n); !ok || (!pipLongOptions[name] && eq) {
				return pipLine{}, false
			}
			if !pipLongOptions[name] {
				continue // a flag
			}
			value, given = v, eq
		case len(w) > 1 && w[0] == '-':
			if name, ok = pipShortOptions[w[1]]; !ok {
				return pipLine{}, false
			}
			value, given = w[2:], len(w) > 2
		default:
			continue // a word that is not an option, which pip passes over
		}
		if !given {
			if i+1 >= len(words) {
				return pipLine{}, false
			}
			i++
			value = words[i]
		}
		switch name {
		case "--requirement":
			l.requirements = append(l.requirements, value)
		case "--constraint":
			l.constraints = append(l.constraints, value)
		case "--editable":
			l.editables = append(l.editables, value)
		}
	}
	return l, true
}

// longOption is the option a long option names, whole or cut short, as
// optparse finds it.
func longOption(n string) (string, bool) {
	if _, ok := pipLongOptions[n]; ok {
		return n, true
	}
	found := ""
	for opt := range pipLongOptions {
		if strings.HasPrefix(opt, n) {
			if found != "" {
				return "", false // more than one
			}
			found = opt
		}
	}
	return found, found != ""
}

// shellWords splits s as Python's shlex.split does: at a space, a tab, "\r" or
// "\n", with quotes and backslashes. It says false for an open quote or a
// backslash at the end.
func shellWords(s string) ([]string, bool) {
	var out []string
	var word strings.Builder
	inWord := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', '\r', '\n':
			if inWord {
				out = append(out, word.String())
				word.Reset()
				inWord = false
			}
		case '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			i++
			word.WriteByte(s[i])
			inWord = true
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, false
			}
			word.WriteString(s[i+1 : i+1+j])
			i += j + 1
			inWord = true
		case '"':
			closed := false
			for i++; i < len(s); i++ {
				if s[i] == '"' {
					closed = true
					break
				}
				if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
					i++ // in double quotes a backslash escapes only these two
				}
				word.WriteByte(s[i])
			}
			if !closed {
				return nil, false
			}
			inWord = true
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		out = append(out, word.String())
	}
	return out, true
}

// What a line of a requirements file says.
type reqKind int

const (
	reqPackage reqKind = iota
	reqUnresolved
	reqNotRegistry
	reqInclude
)

// reqEntry is one line of a requirements file that says something.
type reqEntry struct {
	kind          reqKind
	name, version string // of a package
	ref           string // the file an include names
	constraint    bool   // the include is of a constraints file
	always        bool   // it counts in a constraints file too: an option line, or one pip refuses
}

// reqFile is a requirements file, read line by line.
type reqFile struct {
	entries     []reqEntry
	unsupported bool // its text is not one cops decodes as pip does
}

// parseRequirements reads a requirements file as pip preprocesses it
// (preprocess): lines split as Python splits them, joined by a backslash,
// comments cut and white space stripped as Python strips it.
func parseRequirements(src []byte) *reqFile {
	text, ok := requirementsText(src)
	if !ok {
		return &reqFile{unsupported: true}
	}
	f := &reqFile{}
	for _, line := range logicalLines(pythonLines(text)) {
		if e, ok := requirementLine(pythonStrip(stripComment(line))); ok {
			f.entries = append(f.entries, e)
		}
	}
	return f
}

// requirementLine reads one line (handle_line). A line pip refuses makes it
// refuse the file, and is counted as unresolved. A line of options names the
// file of its first -r, or else of its first -c, and the other options say
// nothing of a package (_parse_and_recurse); on a requirement line they are
// the requirement's own. A requirement with -e is editable, so not from the
// index. A requirement with a ${NAME} is unresolved: pip puts the value of
// that variable on the machine that installs in its place
// (expand_env_variables), and that value is not in the file. A variable in an
// option that says where packages come from (an index with a token in it, as
// pip's documentation shows) names no package and is passed over.
func requirementLine(line string) (reqEntry, bool) {
	if line == "" {
		return reqEntry{}, false
	}
	if len(line) > maxReqLine {
		return reqEntry{kind: reqUnresolved, always: true}, true
	}
	l, ok := parsePipLine(line)
	switch {
	case !ok:
		return reqEntry{kind: reqUnresolved, always: true}, true
	case l.args == "" && len(l.editables) == 0:
		switch {
		case len(l.requirements) > 0:
			return reqEntry{kind: reqInclude, ref: l.requirements[0], always: true}, true
		case len(l.constraints) > 0:
			return reqEntry{kind: reqInclude, ref: l.constraints[0], constraint: true, always: true}, true
		}
		return reqEntry{}, false
	case len(l.editables) > 0:
		return reqEntry{kind: reqNotRegistry}, true
	case envVarRe.MatchString(line):
		return reqEntry{kind: reqUnresolved}, true
	}
	return requirement(l.args), true
}

// requirement reads the requirement of a line. It is a package when it pins a
// version with == or ===, without a wildcard; one that does not (a range, no
// version, a requirement not understood) is unresolved. A marker after ';' is
// not evaluated, so the package counts whether or not the marker holds on the
// machine that installs it. A URL, a VCS address and a path are not from the
// index.
func requirement(args string) reqEntry {
	head, _, _ := strings.Cut(args, ";")
	head = pythonStrip(head)
	switch {
	case head == "":
		return reqEntry{kind: reqUnresolved} // a marker with no requirement before it
	case directReference(head):
		return reqEntry{kind: reqNotRegistry}
	}
	m := reqRe.FindStringSubmatch(head)
	if m == nil {
		return reqEntry{kind: reqUnresolved}
	}
	ver := pinOf(m[2])
	if _, err := parseVersionIn(ecosystemPyPI, ver); err != nil {
		return reqEntry{kind: reqUnresolved}
	}
	return reqEntry{kind: reqPackage, name: normalizeName(ecosystemPyPI, m[1]), version: ver}
}

// requirementsPackages reads a requirements file as pip reads it.
//
// -r names another file, below the scan root, that is read as part of this
// one; -c names a constraints file, whose requirements only narrow what a
// requirement may be and add no package, but whose -r adds the packages of
// the file it names, as pip reads that file as requirements. Each file is
// read once in each of the two ways, down to maxReqDepth files deep and
// maxReqInclude files in all; a package of it names that file. A file that
// cannot be followed, or one over those limits, is counted as unresolved.
func requirementsPackages(src []byte, file string, sib readSibling, s *Summary) []Package {
	r := &reqReader{sib: sib, s: s, seen: map[reqSeen]bool{{file, false}: true}}
	r.file(parseRequirements(src), file, 0, false)
	return r.out
}

type reqSeen struct {
	file       string
	constraint bool
}

type reqReader struct {
	sib      readSibling
	s        *Summary
	seen     map[reqSeen]bool // the files read, by their path and the way they were read
	includes int              // the files asked for
	out      []Package
}

// file takes what the lines of one file say; of a constraints file, only its
// options.
func (r *reqReader) file(f *reqFile, file string, depth int, constraint bool) {
	if f.unsupported {
		r.s.Unsupported++
		r.s.Unresolved++
		return
	}
	for _, e := range f.entries {
		if constraint && !e.always {
			continue
		}
		switch e.kind {
		case reqPackage:
			r.out = append(r.out, Package{Ecosystem: ecosystemPyPI, Name: e.name, Version: e.version, PURL: purlOf(ecosystemPyPI, e.name, e.version), File: file})
		case reqUnresolved:
			r.s.Unresolved++
		case reqNotRegistry:
			r.s.NotRegistry++
		case reqInclude:
			r.include(e.ref, e.constraint, file, depth)
		}
	}
}

// include reads the file ref names, below the folder of from.
func (r *reqReader) include(ref string, constraint bool, from string, depth int) {
	rel, ok := siblingPath(from, ref)
	key := reqSeen{rel, constraint}
	switch {
	case !ok || r.sib == nil:
		r.s.Unresolved++
		return
	case r.seen[key]:
		return
	case depth+1 > maxReqDepth, r.includes >= maxReqInclude:
		r.s.Unresolved++
		return
	}
	r.seen[key] = true
	r.includes++
	src, ok := r.sib(rel, r.s)
	if !ok {
		r.s.Unresolved++
		return
	}
	r.file(parseRequirements(src), rel, depth+1, constraint)
}

// siblingPath is the path, below the scan root, of the file ref names from the
// file from, or false when ref could name a file outside the root: it is
// absolute, has a drive, a backslash or a variable, or goes above the root.
func siblingPath(from, ref string) (string, bool) {
	if ref == "" || path.IsAbs(ref) || strings.ContainsAny(ref, "\\:\x00") || strings.Contains(ref, "${") {
		return "", false
	}
	rel := path.Join(path.Dir(from), ref)
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}
