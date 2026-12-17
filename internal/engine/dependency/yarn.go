package dependency

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"
)

var errYarn = errors.New("dependency engine: a yarn.lock file does not parse")

// yarnPackages reads a yarn.lock file. Yarn 1 writes a format of its own,
// and Yarn 2 and later write YAML with an entry __metadata.
func yarnPackages(src []byte, file string, s *Summary) ([]Package, error) {
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	if bytes.HasPrefix(src, []byte("__metadata:")) || bytes.Contains(src, []byte("\n__metadata:")) {
		return yarnBerry(src, file, s)
	}
	return yarnClassic(src, file, s)
}

// yarnClassic reads the format of Yarn 1:
//
//	"@scope/name@^1.0.0", "@scope/name@^1.1.0":
//	  version "1.2.0"
//	  resolved "https://..."
//	  dependencies:
//	    other "^2.0.0"
//
// Every line has to be of this form. The comment Yarn writes at the top has
// to be there, since a file without any entry would look like a project
// without packages.
func yarnClassic(src []byte, file string, s *Summary) ([]Package, error) {
	if !utf8.Valid(src) || !bytes.Contains(src, []byte("# yarn lockfile v1\n")) {
		return nil, errYarn
	}
	var out []Package
	var asked []string // what the entry is for: name@range
	ver, resolved, nested := "", "", false
	flush := func() bool {
		if asked == nil {
			return true
		}
		name, local := yarnAsked(asked, resolved)
		if local {
			s.NotRegistry++
			return true
		}
		pkg, ok := npmPackage(name, ver, file)
		out = append(out, pkg)
		return ok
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
				if a, head, ok = yarnWord(head); !ok || a == "" {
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
		}
	}
	if !flush() {
		return nil, errYarn
	}
	return out, nil
}

// yarnWord takes one word from the start of s: a JSON string, or the text up
// to a space, a comma or a colon that ends it.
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
	return s[:i], s[i:], i > 0
}

// yarnAsked returns the name of the package of an entry, and whether it is
// a folder or a git source. One range of the registry is enough to look it
// up.
func yarnAsked(asked []string, resolved string) (name string, local bool) {
	local = true
	for _, a := range asked {
		n, want := splitAt(a)
		if alias, ok := strings.CutPrefix(want, "npm:"); ok {
			n, want = splitAt(alias)
		}
		if name != "" && n != name {
			return "", false // two packages in one entry: refused by the caller
		}
		name = n
		web := strings.HasPrefix(want, "https://") || strings.HasPrefix(want, "http://")
		local = local && strings.ContainsAny(want, ":/") && (!web || strings.HasSuffix(want, ".git") || strings.Contains(want, ".git#"))
	}
	return name, local || npmLocal(resolved)
}

// yarnBerry reads the format of Yarn 2 and later. What an entry stands for
// is its resolution, such as "name@npm:1.2.3".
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
	docs := 0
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
	if err != nil || end() != nil {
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
