package dependency

import (
	"errors"
	"regexp"
	"strings"
)

var errPNPM = errors.New("dependency engine: a pnpm-lock.yaml file does not parse")

// maxPNPMDocs is how many documents a pnpm-lock.yaml may have: pnpm can put
// one for its own version and its plugins before that of the project.
const maxPNPMDocs = 2

var pnpmVersionRe = regexp.MustCompile(`^([0-9]+)(\.[0-9]+)?$`)

// pnpmPackages reads a pnpm lockfile of version 5, 6 or 9. The packages are
// the keys of "packages" and, in version 9, of "snapshots" as well:
//
//	5    /name/1.2.3_peers
//	6    /name@1.2.3(peers)
//	9    name@1.2.3(peers)
//
// A key that has no version, or no slash before it in versions 5 and 6, is
// for a folder, a git source, an address or another registry. It counts by
// the name and version it says it has, unless it is a folder or git.
func pnpmPackages(src []byte, file string, s *Summary) ([]Package, error) {
	var out []Package
	var format, section string
	var entry pnpmEntry // the one being read, if its key is not empty
	docs, entries := 0, 0
	// end is called when an entry is complete.
	end := func() error {
		e := entry
		entry = pnpmEntry{}
		if e.key == "" {
			return nil
		}
		entries++
		name, ver, ok := pnpmKey(format, e.key)
		if !ok {
			if section == "snapshots" {
				return nil // its entry in packages says what it is
			}
			if name, ver, ok = e.other(format); !ok {
				s.NotRegistry++
				return nil
			}
		}
		pkg, ok := npmPackage(name, ver, file)
		if !ok {
			return errPNPM
		}
		out = append(out, pkg)
		return nil
	}
	// endSection is called when a section, or the file, is complete. One with
	// nothing in it is written as {}: without, the file was cut.
	endSection := func() error {
		if err := end(); err != nil {
			return err
		}
		if section != "" && entries == 0 {
			return errPNPM
		}
		section, entries = "", 0
		return nil
	}
	err := yamlWalk(src, func(level int, key, val string) (bool, error) {
		switch level {
		case -1:
			if err := endSection(); err != nil || (docs > 0 && format == "") || docs == maxPNPMDocs {
				return false, errPNPM
			}
			docs++
			format = ""
		case 0:
			if err := endSection(); err != nil {
				return false, err
			}
			switch key {
			case "lockfileVersion":
				m := pnpmVersionRe.FindStringSubmatch(yamlText(val))
				if m == nil || format != "" || (m[1] != "5" && m[1] != "6" && m[1] != "9") {
					return false, errPNPM
				}
				format = m[1]
			case "packages", "snapshots":
				if val == "{}" {
					return false, nil
				}
				if val != "" || format == "" {
					return false, errPNPM
				}
				section = key
				return true, nil
			}
		case 1:
			if err := end(); err != nil || key == "" || (val != "" && val != "{}") {
				return false, errPNPM
			}
			entry.key = key
			return val == "", nil
		case 2:
			switch key {
			case "name":
				entry.name = yamlText(val)
			case "version":
				entry.version = yamlText(val)
			case "resolution":
				if strings.HasPrefix(val, "{") && !strings.HasSuffix(val, "}") {
					return false, errPNPM
				}
				entry.local = strings.Contains(val, "type: directory") || strings.Contains(val, "type: git")
			}
		}
		return false, nil
	})
	if err != nil || endSection() != nil || format == "" {
		return nil, errPNPM
	}
	return out, nil
}

// pnpmEntry is an entry of packages.
type pnpmEntry struct {
	key, name, version string
	local              bool // a folder or a git source
}

// pnpmKey returns the name and version of the key of a package from the
// registry, and false for another key.
func pnpmKey(format, key string) (name, ver string, ok bool) {
	if format != "9" {
		if key, ok = strings.CutPrefix(key, "/"); !ok {
			return "", "", false
		}
	}
	if format == "5" {
		name, ver, _ = strings.Cut(key, "/")
		if strings.HasPrefix(name, "@") {
			var base string
			base, ver, _ = strings.Cut(ver, "/")
			name += "/" + base
		}
		ver, _, _ = strings.Cut(ver, "/")
		ver, _, _ = strings.Cut(ver, "_")
		return name, ver, true
	}
	key, _, _ = strings.Cut(key, "(")
	name, ver = splitAt(key)
	return name, ver, format != "9" || !strings.ContainsAny(ver, ":/")
}

// other returns the name and version of an entry whose key is not that of a
// package of the registry, and false when it is a folder or a git source, or
// does not say which version it is.
func (e pnpmEntry) other(format string) (name, ver string, ok bool) {
	name = e.name
	if format == "9" && name == "" {
		name, _ = splitAt(e.key)
	}
	return name, e.version, !e.local && e.version != ""
}

// splitAt splits name@rest, where name may start with the @ of a scope.
func splitAt(s string) (name, rest string) {
	if s == "" {
		return "", ""
	}
	i := strings.IndexByte(s[1:], '@')
	if i < 0 {
		return s, ""
	}
	return s[:i+1], s[i+2:]
}
