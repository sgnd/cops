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

var pnpmVersionRe = regexp.MustCompile(`^([0-9]+)(\.[0-9]+)?(-inlineSpecifiers)?$`)

// pnpmPackages reads a pnpm lockfile of version 5, 6 or 9. The packages are
// the entries of "packages" and, in version 9, of "snapshots" as well:
//
//	5    /name/1.2.3_peers
//	6    /name@1.2.3(peers)
//	9    name@1.2.3(peers)
//
// An entry counts by its key, and by its fields name and version as well
// when it has them, since pnpm takes those first. A folder or a git source
// is counted and not looked up. An entry that is neither and does not say
// which version it is does not parse.
func pnpmPackages(src []byte, file string, s *Summary) ([]Package, error) {
	var entries []pnpmEntry
	var format, section string
	var entry pnpmEntry // the one being read, if its key is not empty
	docs, count := 0, 0
	inResolution := false // reading the fields of a resolution in block form
	end := func() {
		if entry.key != "" {
			entry.format, entry.section = format, section
			entries = append(entries, entry)
			count++
		}
		entry, inResolution = pnpmEntry{}, false
	}
	// endSection is called when a section, or the file, is complete. One with
	// nothing in it is written as {}: without, the file was cut.
	endSection := func() error {
		end()
		if section != "" && count == 0 {
			return errPNPM
		}
		section, count = "", 0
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
			end()
			if key == "" || (val != "" && val != "{}") {
				return false, errPNPM
			}
			entry.key = key
			return val == "", nil
		case 2:
			inResolution = false
			switch key {
			case "name", "version":
				t := yamlText(val)
				if t == "" {
					return false, errPNPM
				}
				if key == "name" {
					entry.name = t
				} else {
					entry.version = t
				}
			case "resolution":
				if val == "" {
					inResolution = true
					return true, nil
				}
				t, ok := yamlFlowField(val, "type")
				if !ok {
					return false, errPNPM
				}
				entry.kind = t
			}
		case 3:
			if inResolution && key == "type" {
				if entry.kind = yamlText(val); entry.kind == "" {
					return false, errPNPM
				}
			}
		}
		return false, nil
	})
	if err != nil || endSection() != nil || format == "" {
		return nil, errPNPM
	}
	twins := map[string]bool{}
	for _, e := range entries {
		if e.section == "packages" {
			twins[e.key] = true
		}
	}
	var out []Package
	for _, e := range entries {
		found, err := e.packages(file)
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
		if len(found) > 0 {
			continue
		}
		twin, _, _ := strings.Cut(e.key, "(")
		switch {
		case e.section == "snapshots" && twins[twin]:
			// Its entry in packages says what it is.
		case e.local():
			s.NotRegistry++
		default:
			return nil, errPNPM
		}
	}
	return out, nil
}

// pnpmEntry is an entry of packages or snapshots.
type pnpmEntry struct {
	format, section    string
	key, name, version string
	kind               string // the type of its resolution
}

// local says whether the entry is a folder, a git source, or a runtime such
// as Node.js that pnpm installs.
func (e pnpmEntry) local() bool {
	_, source := splitAt(e.key)
	return e.kind == "directory" || e.kind == "git" || (e.format == "9" && strings.HasPrefix(source, "runtime:"))
}

// packages returns what the entry stands for: the package its key names,
// and the one its fields name, unless it is local.
func (e pnpmEntry) packages(file string) ([]Package, error) {
	var out []Package
	add := func(name, ver string) error {
		pkg, ok := npmPackage(name, ver, file)
		if !ok {
			return errPNPM
		}
		for _, p := range out {
			if p.Name == name && p.Version == ver {
				return nil
			}
		}
		out = append(out, pkg)
		return nil
	}
	name, ver, ok := pnpmKey(e.format, e.key)
	if ok {
		if err := add(name, ver); err != nil {
			return nil, err
		}
	}
	if e.local() || (e.name == "" && e.version == "") {
		return out, nil
	}
	if e.name != "" {
		name = e.name
	} else if !ok && e.format == "9" {
		name, _ = splitAt(e.key)
	}
	if e.version != "" {
		ver = e.version
	}
	if name == "" || ver == "" {
		return out, nil
	}
	return out, add(name, ver)
}

// pnpmLocal are the sources a version 9 key can name that are not a
// registry: name@source:what.
var pnpmLocal = map[string]bool{
	"file": true, "link": true, "workspace": true, "portal": true, "patch": true,
	"git": true, "git+ssh": true, "git+https": true, "git+http": true, "git+file": true,
	"github": true, "gitlab": true, "bitbucket": true, "http": true, "https": true,
	"runtime": true, "jsr": true, "catalog": true,
}

// pnpmKey returns the name and version of the key of a package from a
// registry, and false for another key.
func pnpmKey(format, key string) (name, ver string, ok bool) {
	if format != "9" {
		if rest, slash := strings.CutPrefix(key, "/"); slash {
			key = rest
		} else {
			// host/name@1.2.3: a package of another registry.
			host, rest, _ := strings.Cut(key, "/")
			if !strings.ContainsAny(host, ".:") || rest == "" {
				return "", "", false
			}
			name, ver, _ = pnpmKey(format, "/"+rest)
			_, err := parseVersion(ver)
			return name, ver, err == nil && npmName(name)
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
	if format != "9" {
		return name, ver, true
	}
	if source, at, named := strings.Cut(ver, ":"); named {
		// name@registry:1.2.3, from a registry with a name of its own.
		if pnpmLocal[source] {
			return "", "", false
		}
		ver = at
	}
	return name, ver, !strings.Contains(ver, "/")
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
