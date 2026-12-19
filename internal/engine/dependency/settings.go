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
//     or .npmrc (before), in the workspace root, which may be above the
//     lockfile's folder: every one from that folder up to the scan root is
//     read. With lockfile false it reads no lockfile; lockfileDir,
//     sharedWorkspaceLockfile false, gitBranchLockfile and
//     mergeGitBranchLockfilesBranchPattern put the lockfile it reads
//     elsewhere or under another name (pnpm.io, settings).
//   - Yarn reads every .yarnrc.yml from the folder up (Configuration.
//     findRcFiles); Yarn 3's lockfileFilename names another lockfile (Yarn 4
//     has no such setting). Yarn 1 reads .yarnrc from the folder up, where
//     --install.no-lockfile makes it read no lockfile. yarnPath (yarn-path in
//     .yarnrc) runs a Yarn committed in the repository: every Yarn reads
//     yarn.lock unless one of these settings says otherwise, and they are read
//     whatever the version, so it changes nothing here. Code that is not a
//     Yarn is code of the repository, as an install script is.
//   - Composer reads composer.json, where "config": {"lock": false} makes it
//     ignore composer.lock (06-config.md; Config::get takes the string
//     "false" and every value PHP holds false as false).
//
// A setting is taken as the package manager's default only when its value is
// written as that default; any other value, a line the engine cannot split
// into a key and a value that names such a setting, a key with a backslash
// (YAML and npm's ini read escapes in a quoted key), or a settings file it
// cannot read, says yes. In a YAML file only a key at the top counts, and
// only when every line at the top is a plain key: a merge key (<<), braces
// or a document marker make every line count. What the machine's own
// settings and the environment say is not in the files.
func lockfilePassedOver(rel string, sib *siblings) bool {
	dir := path.Dir(rel)
	switch path.Base(rel) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return settingsSay(sib, path.Join(dir, ".npmrc"), npmSettings, "=")
	case "pnpm-lock.yaml":
		return upward(dir, func(d string) bool {
			return settingsSay(sib, path.Join(d, ".npmrc"), pnpmSettings, "=") ||
				settingsSay(sib, path.Join(d, "pnpm-workspace.yaml"), pnpmSettings, ":")
		})
	case "yarn.lock":
		return upward(dir, func(d string) bool {
			return settingsSay(sib, path.Join(d, ".yarnrc.yml"), yarnSettings, ":") || settingsSay(sib, path.Join(d, ".yarnrc"), yarn1Settings, " ")
		})
	case "composer.lock":
		return composerLockOff(sib, path.Join(dir, "composer.json"))
	}
	return false
}

// upward says whether says is true for dir or a folder above it, up to the
// scan root.
func upward(dir string, says func(string) bool) bool {
	for d := dir; ; d = path.Dir(d) {
		if says(d) {
			return true
		}
		if d == "." {
			return false
		}
	}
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
// stands between a key and its value; ":" is YAML.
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
	lines := strings.Split(string(src), "\n")
	top := -1 // in YAML, the indent of a key at the top; -1 reads every line
	if sep == ":" {
		top = yamlTop(lines)
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if top >= 0 && indent(raw) > top {
			continue // a key inside another: a package name, a text
		}
		key, value, split := strings.Cut(line, sep)
		if sep == " " {
			key, value, split = cutField(line)
		}
		if strings.Contains(key, `\`) {
			return true // an escape may spell any name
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

// yamlKeyRe is a line at the top of a YAML file that is a plain key: a name,
// or one in quotes, then ":".
var yamlKeyRe = regexp.MustCompile(`^([A-Za-z0-9_][^:#]*|"[^"]*"|'[^']*'):( |$)`)

// yamlTop is the indent of the keys at the top of a YAML file made of lines,
// or -1 when the engine cannot tell its keys at the top from the others: a
// tab in an indent, a line less indented than the first, or a line at the
// top that is not a plain key (a merge key, braces, a list, a document
// marker, a key on two lines).
func yamlTop(lines []string) int {
	top := -1
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.Contains(raw[:indent(raw)], "\t") {
			return -1
		}
		if top < 0 {
			top = indent(raw)
		}
		if n := indent(raw); n < top || (n == top && !yamlKeyRe.MatchString(line)) {
			return -1
		}
	}
	return top
}

// indent is the number of spaces and tabs at the start of line.
func indent(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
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
// the folder of composer.json. A folder that is not below dir (dir itself, a
// folder above it or beside it) is never passed over.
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
	rel := path.Join(dir, v)
	if !belowRoot(rel) || (dir != "." && !strings.HasPrefix(rel, dir+"/")) {
		return ""
	}
	return rel
}

// composerInstalled are the folders of vendor, relative to the scan root,
// that Composer fills from the composer.lock at lock: composer/, bin/, and
// the folder of each package the lock names. A name out of shape, or a lock
// the engine cannot read, adds no folder of a package.
func composerInstalled(sib *siblings, vendor, lock string) []string {
	out := []string{path.Join(vendor, "composer"), path.Join(vendor, "bin")}
	var counted Summary
	src, ok := sib.read(lock, &counted)
	if !ok {
		return out
	}
	var doc struct {
		Packages    []composerEntry `json:"packages"`
		PackagesDev []composerEntry `json:"packages-dev"`
	}
	if decodeJSON(src, &doc) != nil {
		return out
	}
	for _, p := range append(doc.Packages, doc.PackagesDev...) {
		if composerName(p.Name) {
			out = append(out, path.Join(vendor, p.Name)) // LibraryInstaller: vendor-dir/<pretty name>
		}
	}
	return out
}
