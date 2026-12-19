package dependency

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

// lockfilePassedOver says whether a settings file of the repository may make
// the package manager pass over the lockfile at rel, or read another one:
//
//   - npm reads the .npmrc of the project folder, the lockfile's. With
//     package-lock (or its old name shrinkwrap) false, npm install ignores
//     package-lock.json (definitions.js of npm 11); npm ci always reads it.
//   - pnpm reads its settings from pnpm-workspace.yaml (pnpm 10 and later)
//     or .npmrc (before). With lockfile false it reads no lockfile;
//     lockfileDir, sharedWorkspaceLockfile false, gitBranchLockfile and
//     mergeGitBranchLockfilesBranchPattern put the lockfile it reads
//     elsewhere or under another name (pnpm.io, settings).
//   - Yarn reads every .yarnrc.yml from the folder up (Configuration.
//     findRcFiles); Yarn 3's lockfileFilename names another lockfile (Yarn 4
//     has no such setting). Yarn 1 reads .yarnrc from the folder up, where
//     --install.no-lockfile makes it read no lockfile.
//   - Composer reads composer.json, where "config": {"lock": false} makes it
//     ignore composer.lock (06-config.md; Config::get takes the string
//     "false" and every value PHP holds false as false).
//
// A setting is taken as the package manager's default only when its value is
// written as that default; any other value, a line the engine cannot split
// into a key and a value that names such a setting, or a settings file it
// cannot read, says yes. What the machine's own settings and the environment
// say is not in the files.
func lockfilePassedOver(rel string, sib *siblings) bool {
	dir := path.Dir(rel)
	switch path.Base(rel) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return settingsSay(sib, path.Join(dir, ".npmrc"), npmSettings, "=")
	case "pnpm-lock.yaml":
		return settingsSay(sib, path.Join(dir, ".npmrc"), pnpmSettings, "=") ||
			settingsSay(sib, path.Join(dir, "pnpm-workspace.yaml"), pnpmSettings, ":")
	case "yarn.lock":
		for d := dir; ; d = path.Dir(d) {
			if settingsSay(sib, path.Join(d, ".yarnrc.yml"), yarnSettings, ":") || settingsSay(sib, path.Join(d, ".yarnrc"), yarn1Settings, " ") {
				return true
			}
			if d == "." {
				return false
			}
		}
	case "composer.lock":
		return composerLockOff(sib, path.Join(dir, "composer.json"))
	}
	return false
}

// The settings that may make a package manager pass a lockfile over, by
// their name in lower case without "-" or "_", and the values that are its
// default.
var (
	npmSettings  = map[string][]string{"packagelock": {"true"}, "shrinkwrap": {"true"}}
	pnpmSettings = map[string][]string{
		"lockfile": {"true"}, "lockfiledir": nil, "sharedworkspacelockfile": {"true"},
		"gitbranchlockfile": {"false"}, "mergegitbranchlockfilesbranchpattern": nil,
	}
	yarnSettings  = map[string][]string{"lockfilefilename": {"yarn.lock"}}
	yarn1Settings = map[string][]string{"nolockfile": {"false"}}
)

var settingWord = regexp.MustCompile(`[A-Za-z0-9_.-]+`)

// settingName is a key as the settings above name it: what follows its last
// ".", so that Yarn 1's --install.no-lockfile is no-lockfile.
func settingName(k string) string {
	k = strings.Trim(strings.TrimSpace(k), `"'`)
	k = k[strings.LastIndex(k, ".")+1:]
	return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(k))
}

// settingsSay says whether the settings file at rel sets one of settings to a
// value that is not its default, or may: see lockfilePassedOver. sep is what
// stands between a key and its value.
func settingsSay(sib *siblings, rel string, settings map[string][]string, sep string) bool {
	switch sib.kindOf(rel) {
	case kindNone:
		return false
	case kindFile:
	default:
		return true
	}
	var counted Summary // a link or a large file: not known
	src, ok := sib.read(rel, &counted)
	if !ok {
		return true
	}
	for _, line := range strings.Split(string(src), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		key, value, split := strings.Cut(line, sep)
		if sep == " " {
			key, value, split = cutField(line)
		}
		defaults, named := settings[settingName(key)]
		if !split || !named {
			for _, w := range settingWord.FindAllString(line, -1) {
				if _, ok := settings[settingName(w)]; ok {
					return true // a setting in a form the engine does not split
				}
			}
			continue
		}
		value = strings.TrimSpace(value)
		if sep == ":" {
			if i := strings.Index(value, " #"); i >= 0 {
				value = strings.TrimSpace(value[:i])
			}
		}
		value = strings.Trim(value, `"'`)
		if !slices.Contains(defaults, value) {
			return true
		}
	}
	return false
}

// cutField cuts a line of a .yarnrc of Yarn 1 into its key and value, which
// white space parts.
func cutField(line string) (key, value string, ok bool) {
	i := strings.IndexAny(line, " \t")
	if i < 0 {
		return line, "", false
	}
	return line[:i], line[i+1:], true
}

// composerLockOff says whether the composer.json at rel may make Composer
// ignore the composer.lock beside it: a "lock" in "config" that is not true,
// or a composer.json the engine cannot read.
func composerLockOff(sib *siblings, rel string) bool {
	raw, ok, found := composerConfig(sib, rel)
	if !found {
		return false
	}
	if !ok {
		return true
	}
	lock, set := raw["lock"]
	return set && string(lock) != "true"
}

// composerConfig is the "config" of the composer.json at rel, by key, and
// whether the file is there and was read.
func composerConfig(sib *siblings, rel string) (config map[string]json.RawMessage, ok, found bool) {
	if sib.kindOf(rel) == kindNone {
		return nil, false, false
	}
	var counted Summary
	src, read := sib.read(rel, &counted)
	if !read {
		return nil, false, true
	}
	var doc struct {
		Config json.RawMessage `json:"config"`
	}
	if decodeJSON(src, &doc) != nil {
		return nil, false, true
	}
	switch string(doc.Config) {
	case "", "null", "[]": // none, or PHP's empty map
		return map[string]json.RawMessage{}, true, true
	}
	if decodeJSON(doc.Config, &config) != nil {
		return nil, false, true
	}
	return config, true, true
}

// composerVendorRe is a vendor-dir the engine can place: a relative path of
// plain names. A $HOME, a ~, a {$setting} or a Windows path is not.
var composerVendorRe = regexp.MustCompile(`^[A-Za-z0-9_.@+ -]+(/[A-Za-z0-9_.@+ -]+)*/*$`)

// composerVendor is the folder that the composer.json of dir names as the
// folder Composer installs into (config.vendor-dir, "vendor" when it names
// none), relative to the scan root, or "" when it is none the engine can
// place: Config::get trims the slashes at its end and puts a relative one in
// the folder of composer.json. A folder outside the root, or one the walk
// has already entered (dir itself, a folder above it), is never passed over.
func composerVendor(sib *siblings, dir string) string {
	config, ok, found := composerConfig(sib, path.Join(dir, "composer.json"))
	if !found || !ok {
		return ""
	}
	v := "vendor"
	if raw, set := config["vendor-dir"]; set {
		if json.Unmarshal(raw, &v) != nil {
			return ""
		}
	}
	if !composerVendorRe.MatchString(v) {
		return ""
	}
	return path.Join(dir, v)
}
