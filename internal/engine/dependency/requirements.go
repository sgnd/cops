package dependency

import (
	"bytes"
	"path"
	"regexp"
	"strings"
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

var (
	// reqRe splits a requirement into its name, its extras and what comes
	// after: the specifiers. The name is the shape of PEP 508.
	reqRe = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	// atRe finds a direct reference: name @ url.
	atRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\s*(?:\[[^\]]*\])?\s*@`)
	// specVersionRe is the characters of the version of a specifier.
	specVersionRe = regexp.MustCompile(`^[A-Za-z0-9._+!*-]+$`)
)

// requirementsText returns the text of a requirements file, without a byte
// order mark and with lines ended by "\n", and false when it is not UTF-8
// (UTF-16 is not).
func requirementsText(src []byte) (string, bool) {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(src) {
		return "", false
	}
	return strings.ReplaceAll(string(src), "\r\n", "\n"), true
}

// requirementsPackages reads a requirements file as pip reads it: lines
// joined by a trailing backslash, comments dropped, options read. A
// requirement is a package when it pins a version with == or ===, without a
// wildcard; one that does not (a range, no version, a line not understood)
// is counted as unresolved, never taken for safe. A marker after ';' is not
// evaluated, so the package counts whether or not the marker holds on the
// machine that installs it. An editable, a URL, a VCS address and a path are
// not from the index, so they are counted and not matched.
//
// -r names another file, below the scan root, that is read as part of this
// one, once, down to maxReqDepth files deep and maxReqInclude files in all; a
// package of it names that file. A file that cannot be followed, or one over
// those limits, is counted as unresolved. Constraint files (-c) only narrow
// what a requirement may be and add no package, so they are not read. Options
// about where packages come from (--index-url and the like) are passed over.
func requirementsPackages(src []byte, file string, sib readSibling, s *Summary) []Package {
	r := &reqReader{sib: sib, s: s, seen: map[string]bool{file: true}}
	r.file(src, file, 0)
	return r.out
}

type reqReader struct {
	sib      readSibling
	s        *Summary
	seen     map[string]bool // the files read, by their path
	includes int             // the files asked for
	out      []Package
}

// file reads the lines of one file.
func (r *reqReader) file(src []byte, file string, depth int) {
	text, ok := requirementsText(src)
	if !ok {
		r.s.Unsupported++
		r.s.Unresolved++
		return
	}
	for _, line := range logicalLines(text) {
		r.line(strings.TrimSpace(stripComment(line)), file, depth)
	}
}

// logicalLines joins the lines of text that end in a backslash with the one
// after, as pip does; a comment line ends the join.
func logicalLines(text string) []string {
	var out, cur []string
	for _, line := range strings.Split(text, "\n") {
		comment := strings.HasPrefix(strings.TrimLeft(line, " \t"), "#")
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
// space. A '#' in a URL (#egg=name) does not.
func stripComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func (r *reqReader) line(line, file string, depth int) {
	if line == "" {
		return
	}
	if len(line) > maxReqLine {
		r.s.Unresolved++
		return
	}
	line = strings.ReplaceAll(line, "\t", " ")
	if strings.HasPrefix(line, "-") {
		r.option(line, file, depth)
		return
	}
	if i := strings.Index(line, " --"); i >= 0 {
		line = strings.TrimSpace(line[:i]) // --hash and the options of one requirement
	}
	head, _, _ := strings.Cut(line, ";")
	head = strings.TrimSpace(head)
	if head == "" {
		r.s.Unresolved++ // a marker with no requirement before it
		return
	}
	if directReference(head) {
		r.s.NotRegistry++
		return
	}
	m := reqRe.FindStringSubmatch(head)
	if m == nil {
		r.s.Unresolved++
		return
	}
	ver, ok := pinOf(m[2])
	if _, err := parseVersionIn(ecosystemPyPI, ver); !ok || err != nil {
		r.s.Unresolved++
		return
	}
	name := normalizeName(ecosystemPyPI, m[1])
	r.out = append(r.out, Package{Ecosystem: ecosystemPyPI, Name: name, Version: ver, PURL: purlOf(ecosystemPyPI, name, ver), File: file})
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
// clause it cannot read, a wildcard, or a list with no such clause pins none.
func pinOf(spec string) (string, bool) {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "(") && strings.HasSuffix(spec, ")") {
		spec = strings.TrimSpace(spec[1 : len(spec)-1])
	}
	if spec == "" {
		return "", false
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
			return "", false
		}
		if (op == "==" || op == "===") && !strings.Contains(ver, "*") {
			if pin != "" && pin != ver {
				return "", false
			}
			pin = ver
		}
	}
	return pin, pin != ""
}

func (r *reqReader) option(line, file string, depth int) {
	name, arg := splitOption(line)
	switch name {
	case "-r", "--requirement":
		r.include(arg, file, depth)
	case "-e", "--editable":
		r.s.NotRegistry++
	case "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "--no-index", "-f", "--find-links",
		"--trusted-host", "--pre", "--prefer-binary", "--only-binary", "--no-binary", "--require-hashes",
		"--use-feature", "--use-deprecated":
		// Narrows or points: no package.
	default:
		r.s.Unresolved++
	}
}

// splitOption splits an option line into the option and its argument:
// "--name=arg", "--name arg", "-n arg" and "-narg".
func splitOption(line string) (name, arg string) {
	if strings.HasPrefix(line, "--") {
		i := strings.IndexAny(line, "= ")
		if i < 0 {
			return line, ""
		}
		return line[:i], strings.TrimSpace(line[i+1:])
	}
	if len(line) < 2 {
		return line, ""
	}
	return line[:2], strings.TrimSpace(line[2:])
}

// include reads the file ref names, below the folder of from.
func (r *reqReader) include(ref, from string, depth int) {
	rel, ok := siblingPath(from, ref)
	switch {
	case !ok || r.sib == nil:
		r.s.Unresolved++
		return
	case r.seen[rel]:
		return
	case depth+1 > maxReqDepth, r.includes >= maxReqInclude:
		r.s.Unresolved++
		return
	}
	r.seen[rel] = true
	r.includes++
	src, ok := r.sib(rel, r.s)
	if !ok {
		r.s.Unresolved++
		return
	}
	r.file(src, rel, depth+1)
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
