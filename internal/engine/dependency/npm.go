package dependency

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

var errNPM = errors.New("dependency engine: a package-lock.json file does not parse")

// npmNameRe is the shape of an npm package name the engine takes: an
// optional scope, then one name of ASCII letters, digits and "-._~" that
// does not start with '.' or '_'. Upper case letters are taken, as old
// packages have them. A name that looks like a path is refused.
var npmNameRe = regexp.MustCompile(`^(@[a-z0-9~-][a-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)

const maxNPMName = 214

func npmName(n string) bool { return len(n) <= maxNPMName && npmNameRe.MatchString(n) }

// npmPackage is the package name@ver of the npm registry, and false when
// one of the two is out of shape.
func npmPackage(name, ver, file string) (Package, bool) {
	if _, err := parseVersion(ver); err != nil || strings.HasPrefix(ver, "v") || !npmName(name) {
		return Package{}, false
	}
	return Package{Ecosystem: ecosystemNPM, Name: name, Version: ver, PURL: purlOf(ecosystemNPM, name, ver), File: file}, true
}

// npmLock is what the engine reads from a package-lock.json or
// npm-shrinkwrap.json file, read with decodeJSON as npm reads it. The v1
// tree is decoded only for version 1.
type npmLock struct {
	LockfileVersion *int                `json:"lockfileVersion"`
	Packages        map[string]npmEntry `json:"packages"`
	Dependencies    json.RawMessage     `json:"dependencies"`
}

type npmEntry struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Link     bool   `json:"link"`
	Resolved string `json:"resolved"`
}

// npmLocal says whether a resolved source is a folder or git, not a
// registry.
func npmLocal(resolved string) bool {
	for _, p := range []string{"file:", "git+", "git:", "git@", "github:", "gitlab:", "bitbucket:"} {
		if strings.HasPrefix(resolved, p) {
			return true
		}
	}
	return false
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// npmPackages reads an npm lockfile of version 1, 2 or 3. Versions 2 and
// 3 are read from "packages": each entry under a node_modules folder is a
// package; the root entry and the workspace folders are the project
// itself and are passed over; a link, or an entry resolved from a folder
// or git, is not from a registry. Version 1 is read from the
// "dependencies" tree. A name or version out of shape, or a registry
// entry without a version, is an error.
func npmPackages(src []byte, file string, s *Summary) ([]Package, error) {
	var lock npmLock
	if err := decodeJSON(src, &lock); err != nil || lock.LockfileVersion == nil {
		return nil, errNPM
	}
	var out []Package
	add := func(name, ver string) error {
		p, ok := npmPackage(name, ver, file)
		if !ok {
			return errNPM
		}
		out = append(out, p)
		return nil
	}
	switch *lock.LockfileVersion {
	case 2, 3:
		if lock.Packages == nil {
			return nil, errNPM
		}
		for _, key := range sortedKeys(lock.Packages) {
			e := lock.Packages[key]
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 || (i > 0 && key[i-1] != '/') {
				continue // the root or a workspace folder: the project itself
			}
			if e.Link || npmLocal(e.Resolved) {
				s.NotRegistry++
				continue
			}
			name := key[i+len("node_modules/"):]
			if e.Name != "" {
				name = e.Name // an alias installs this package under another folder
			}
			if err := add(name, e.Version); err != nil {
				return nil, err
			}
		}
	case 1:
		var deps map[string]npmV1Dep
		if len(lock.Dependencies) > 0 {
			if err := decodeJSON(lock.Dependencies, &deps); err != nil {
				return nil, errNPM
			}
		}
		if err := npmV1(deps, add, s); err != nil {
			return nil, err
		}
	default:
		return nil, errNPM
	}
	return out, nil
}

// npmV1 walks a version 1 tree. A version "npm:<name>@<version>" is an
// alias for that package; a version that is a URL, a git source or a
// folder is not from a registry. The tree's depth is bounded by the JSON
// decoder's nesting limit.
func npmV1(deps map[string]npmV1Dep, add func(name, ver string) error, s *Summary) error {
	for _, name := range sortedKeys(deps) {
		d := deps[name]
		ver := d.Version
		if alias, ok := strings.CutPrefix(ver, "npm:"); ok {
			at := strings.LastIndexByte(alias, '@')
			if at <= 0 {
				return errNPM
			}
			name, ver = alias[:at], alias[at+1:]
		}
		if ver == "" {
			return errNPM
		}
		if strings.ContainsAny(ver, ":/#") {
			s.NotRegistry++
		} else if err := add(name, ver); err != nil {
			return err
		}
		if err := npmV1(d.Dependencies, add, s); err != nil {
			return err
		}
	}
	return nil
}
