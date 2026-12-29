package dependency

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

var errComposer = errors.New("dependency engine: a composer.lock file does not parse")

// composerNameRe is the shape of a Composer package name the engine takes:
// vendor and name, each of ASCII letters, digits and "_.-" that does not start
// with a punctuation mark. Composer asks for lower case; old locks have some
// capitals, so they are taken and the name is lowercased.
var composerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

const maxComposerName = 214

func composerName(n string) bool { return len(n) <= maxComposerName && composerNameRe.MatchString(n) }

// composerLock is what the engine reads from a composer.lock file, read with
// decodeJSON as Composer reads it. The lists are kept as they are written, so
// that a list that is missing can be told from one that is empty.
type composerLock struct {
	Packages    json.RawMessage `json:"packages"`
	PackagesDev json.RawMessage `json:"packages-dev"`
}

// composerEntry is one package of the lock. source, dist and replace are read
// where they are objects and passed over where they are not (PHP writes an
// empty map as a list).
type composerEntry struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	Source  json.RawMessage `json:"source"`
	Dist    json.RawMessage `json:"dist"`
	Replace json.RawMessage `json:"replace"`
}

// composerPackages reads a composer.lock file: the packages of "packages" and
// of "packages-dev". A package from a path repository is not from a registry.
// A version that is a branch (dev-main, 1.x-dev), a development version (a dev
// suffix after the numbers: 1.0.0-dev, which Composer orders below the first
// alpha, though the code in it is a branch head) or is not one Composer orders
// is not matched and is counted as unresolved. A package that replaces
// another at the version it has itself ("self.version"), or at an exact
// version, stands for that package too, as the lock lists only the one: the
// code of the replaced package is in it. A replace of any version ("*") or of
// a range says no version of the replaced package, so it adds nothing.
// "aliases" give another name to a version and install nothing, so they are not
// read. A lock without "packages", a name out of shape or a file that is not
// a lock is an error.
func composerPackages(src []byte, file string, s *Summary) ([]Package, error) {
	var lock composerLock
	if err := decodeJSON(src, &lock); err != nil || len(lock.Packages) == 0 {
		return nil, errComposer
	}
	var out []Package
	add := func(name, ver string) {
		out = append(out, Package{Ecosystem: ecosystemPackagist, Name: name, Version: ver, PURL: purlOf(ecosystemPackagist, name, ver), File: file})
	}
	for _, raw := range []json.RawMessage{lock.Packages, lock.PackagesDev} {
		var entries []composerEntry
		if len(raw) > 0 && decodeJSON(raw, &entries) != nil {
			return nil, errComposer
		}
		for _, e := range entries {
			if !composerName(e.Name) {
				return nil, errComposer
			}
			if objectString(e.Dist, "type") == "path" || objectString(e.Source, "type") == "path" {
				s.NotRegistry++
				continue
			}
			name := strings.ToLower(e.Name)
			_, err := parseVersionIn(ecosystemPackagist, e.Version)
			resolved := err == nil
			if resolved {
				add(name, e.Version)
			} else {
				s.Unresolved++
			}
			var replace map[string]json.RawMessage
			if decodeJSON(e.Replace, &replace) != nil {
				continue // none, or an empty list
			}
			for _, other := range sortedKeys(replace) {
				var want string
				if decodeJSON(replace[other], &want) != nil {
					continue
				}
				ver := want
				if want == "self.version" {
					if ver = e.Version; !resolved {
						s.Unresolved++ // a replaced package at the version of a branch
						continue
					}
				} else if _, err := parseVersionIn(ecosystemPackagist, want); err != nil {
					if composerDevConstraint(want) {
						s.Unresolved++ // a replaced package pinned to a branch head
					}
					continue // a development version, a range, or any version
				}
				if !composerName(other) {
					s.Unresolved++
					continue
				}
				add(strings.ToLower(other), ver)
			}
		}
	}
	return out, nil
}

// composerDevConstraint says whether a Composer version constraint names a
// development version or a branch — 1.0.0-dev, 1.x-dev or dev-main — rather
// than a range. Such a constraint names one branch head cops cannot order, so
// a replace at it is unresolved, as the development version of a package is,
// not a range that stands for no version and adds nothing.
func composerDevConstraint(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(s, "dev-") || strings.HasSuffix(s, "-dev")
}

// objectString returns the string at key of a JSON object, or "" when raw is
// not an object, has no such key or holds another kind of value.
func objectString(raw json.RawMessage, key string) string {
	var obj map[string]json.RawMessage
	if decodeJSON(raw, &obj) != nil {
		return ""
	}
	var s string
	_ = decodeJSON(obj[key], &s) // another kind of value is ""
	return s
}
