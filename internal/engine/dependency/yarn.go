package dependency

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// yarnCommentRe is the comment as Yarn 2 and later look for it.
var yarnCommentRe = regexp.MustCompile(`(?i)^#\s+yarn\s+lockfile\s+v1$`)

var errYarn = errors.New("dependency engine: a yarn.lock file does not parse")

// yarnPackages reads a yarn.lock file. Yarn 1 writes a format of its own,
// with a comment at the top that says so, and Yarn 2 and later write YAML.
// Yarn 2 and later read a file with that comment in the format of Yarn 1 as
// well.
func yarnPackages(src []byte, file string, s *Summary) ([]Package, error) {
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	if yarnComment(src) {
		return yarnClassic(src, file, s)
	}
	// Yarn 1 cannot read this line, so it refuses what Yarn 2 reads.
	if !bytes.HasPrefix(src, []byte("__metadata:")) && !bytes.Contains(src, []byte("\n__metadata:")) {
		return nil, errYarn
	}
	return yarnBerry(src, file, s)
}

// yarnClassic reads the format of Yarn 1:
//
//	"@scope/name@^1.0.0", "@scope/name@^1.1.0":
//	  version "1.2.0"
//	  resolved "https://..."
//	  dependencies:
//	    other "^2.0.0"
//
// Every line has to be of this form.
func yarnClassic(src []byte, file string, s *Summary) ([]Package, error) {
	if !utf8.Valid(src) || bytes.ContainsAny(src, "\r") || bytes.Contains(src, []byte("__metadata")) {
		return nil, errYarn
	}
	var out []Package
	var asked []string // what the entry is for: name@range
	ver, resolved, nested := "", "", false
	flush := func() bool {
		if asked == nil {
			return true
		}
		names, local := yarnAsked(asked, resolved)
		if local {
			s.NotRegistry++
			return true
		}
		for _, name := range names {
			pkg, ok := npmPackage(name, ver, file)
			if !ok {
				return false
			}
			out = append(out, pkg)
		}
		return true
	}
	for l := range strings.Lines(string(src)) {
		l = strings.TrimRight(l, "\n")
		text := strings.TrimLeft(l, " ")
		if text == "" || text[0] == '#' {
			continue
		}
		switch indent := len(l) - len(text); {
		case indent == 0:
			if !flush() {
				return nil, errYarn
			}
			head, ok := strings.CutSuffix(text, ":")
			if !ok {
				return nil, errYarn
			}
			asked, ver, resolved, nested = []string{}, "", "", false
			for more := true; more; {
				var a string
				if a, head, ok = yarnWord(head); !ok {
					return nil, errYarn
				}
				asked = append(asked, a)
				if head, more = strings.CutPrefix(head, ", "); !more && head != "" {
					return nil, errYarn
				}
			}
		case asked == nil:
			return nil, errYarn
		case indent == 2:
			key, rest, ok := yarnWord(text)
			if !ok {
				return nil, errYarn
			}
			if nested = rest == ":"; nested {
				continue
			}
			rest, ok = strings.CutPrefix(rest, " ")
			val, left, ok2 := yarnWord(rest)
			if !ok || !ok2 || left != "" {
				return nil, errYarn
			}
			switch {
			case key == "version" && ver == "":
				ver = val
			case key == "resolved" && resolved == "":
				resolved = val
			case key == "version", key == "resolved":
				return nil, errYarn // given twice
			}
		case indent != 4 || !nested:
			return nil, errYarn
		default:
			_, rest, ok := yarnWord(text)
			rest, ok2 := strings.CutPrefix(rest, " ")
			_, left, ok3 := yarnWord(rest)
			if !ok || !ok2 || !ok3 || left != "" {
				return nil, errYarn
			}
		}
	}
	if !flush() {
		return nil, errYarn
	}
	return out, nil
}

// yarnComment says whether the comment Yarn 1 writes is among the comments
// at the top of the file.
func yarnComment(src []byte) bool {
	for l := range strings.Lines(string(src)) {
		l = strings.TrimRight(l, "\n")
		if yarnCommentRe.MatchString(l) {
			return true
		}
		if l != "" && l[0] != '#' {
			return false
		}
	}
	return false
}

// yarnWord takes one word from the start of s: a JSON string, or the text up
// to a space or a comma, and a colon at the end of the line. Yarn ends a word
// at any colon, so one inside a word is refused.
func yarnWord(s string) (word, rest string, ok bool) {
	if strings.HasPrefix(s, `"`) {
		return jsonWord(s)
	}
	i := strings.IndexAny(s, " ,")
	if i < 0 {
		i = len(s)
		if strings.HasSuffix(s, ":") {
			i--
		}
	}
	return s[:i], s[i:], i > 0 && !strings.Contains(s[:i], ":")
}

// yarnAsked returns the names of the package of an entry, or that it is a
// folder or a git source. One range of the registry is enough to look it up,
// and so is an address it was fetched from that is not a folder or git. The
// name in the address of a tarball of a registry is a name more.
func yarnAsked(asked []string, resolved string) (names []string, local bool) {
	local = true
	name := ""
	for _, a := range asked {
		n, want := splitAt(a)
		for _, p := range []string{"npm:", "yarn:"} {
			if alias, ok := strings.CutPrefix(want, p); ok {
				n, want = splitAt(alias)
			}
		}
		if (name != "" && n != name) || !npmName(n) {
			return []string{""}, false // refused by the caller
		}
		name = n
		web := strings.HasPrefix(want, "https://") || strings.HasPrefix(want, "http://")
		local = local && strings.ContainsAny(want, ":/") && (!web || strings.HasSuffix(want, ".git") || strings.Contains(want, ".git#"))
	}
	names = []string{name}
	if from, ok := yarnTarball(resolved); ok && from != name {
		names = append(names, from)
	}
	if resolved != "" {
		return names, npmLocal(resolved)
	}
	return names, local
}

// yarnTarball returns the name of the package of the address of a tarball
// in a registry, such as https://host/@scope/name/-/name-1.2.3.tgz.
func yarnTarball(resolved string) (string, bool) {
	rest, ok := strings.CutPrefix(resolved, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(resolved, "http://")
	}
	path, _, isTarball := strings.Cut(rest, "/-/")
	if !ok || !isTarball {
		return "", false
	}
	parts := strings.Split(path, "/")
	name := parts[len(parts)-1]
	if len(parts) > 1 && strings.HasPrefix(parts[len(parts)-2], "@") {
		name = parts[len(parts)-2] + "/" + name
	}
	return name, npmName(name)
}

// yarnBerry reads the format of Yarn 2 and later, which always has an entry
// __metadata. What an entry stands for is its resolution, such as
// "name@npm:1.2.3".
func yarnBerry(src []byte, file string, s *Summary) ([]Package, error) {
	var out []Package
	var key, res, version string // of the entry being read
	end := func() error {
		k, from, v := key, res, version
		key, res, version = "", "", ""
		if k == "" || k == "__metadata" {
			return nil
		}
		name, ver, local, ok := berryPackage(from, v)
		if !ok || local {
			if local && !strings.Contains(from, "@workspace:") {
				s.NotRegistry++
			}
			return yarnIf(ok)
		}
		pkg, ok := npmPackage(name, ver, file)
		out = append(out, pkg)
		return yarnIf(ok)
	}
	docs, metadata := 0, false
	err := yamlWalk(src, func(level int, k, val string) (bool, error) {
		switch level {
		case -1:
			docs++
			return false, yarnIf(docs == 1)
		case 0:
			if err := end(); err != nil || k == "" || val != "" {
				return false, errYarn
			}
			key = k
			metadata = metadata || k == "__metadata"
			return true, nil
		}
		switch k {
		case "resolution":
			res = yamlText(val)
		case "version":
			version = yamlText(val)
		}
		return false, nil
	})
	if err != nil || end() != nil || !metadata {
		return nil, errYarn
	}
	return out, nil
}

func yarnIf(ok bool) error {
	if !ok {
		return errYarn
	}
	return nil
}

// berryPackage returns the package a resolution stands for, and whether it
// is local: the project itself, a folder or a git source. The version is the
// one the entry gives, for a resolution that does not say it.
func berryPackage(res, version string) (name, ver string, local, ok bool) {
	name, from := splitAt(res)
	kind, at, ok := strings.Cut(from, ":")
	if !ok {
		return "", "", false, false
	}
	switch kind {
	case "npm":
		ver, _, _ = strings.Cut(at, "::")
		return name, ver, false, true
	case "patch":
		// The package that is patched: its name may be another one.
		name, _ = splitAt(strings.NewReplacer("%40", "@", "%2F", "/").Replace(at))
		return name, version, false, true
	case "http", "https":
		return name, version, strings.Contains(at, ".git#"), true
	}
	return name, "", true, true
}
