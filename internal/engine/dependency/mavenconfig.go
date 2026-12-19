package dependency

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// mavenUser is what the .mvn folder of the project a pom is built in changes
// in how Maven reads the pom, for every project folder the pom may be built
// in. The rules are those of Maven 3.9.9 and 3.8.8: the mvn script
// (find_maven_basedir, concat_lines), MavenCli (cli, cliMerge,
// populateProperties), CLIManager and CleanArgument, and
// AbstractStringBasedModelInterpolator.createValueSources.
//
//   - mvn starts in the folder of a pom: the pom's own, or one above that
//     builds it as a module (or the folder -f names, which the command line
//     decides). The project folder is the nearest one at or above it that has
//     a .mvn folder; with none, there is no .mvn. Each folder above the pom
//     that has a pom.xml may be the start, so each project folder that gives
//     is one the pom may be built in. A .mvn folder above the scan root is not
//     seen.
//   - .mvn/maven.config holds options of the command line. Its -D and
//     --define are user properties, which Maven takes before the properties
//     of the poms and their profiles, and the last of a name wins. A -D with
//     no "=" sets "true".
//   - Maven 3.9 takes each line of maven.config whole, as one argument, and
//     passes over empty lines and lines that start with "#"; Maven 3.8 splits
//     the whole file at white space. Where the two read a property apart, it
//     is not known.
//   - -P names profiles that are active; every profile already counts, so it
//     changes nothing. Options that change only how the build runs (-B, -T,
//     -o and the like) change nothing either. -s and -gs name settings files,
//     whose profiles set properties; -f names another pom; an option the
//     engine does not know, a goal, a quote (CleanArgument joins quoted
//     words) or a file that is not UTF-8 is not known: then no property is.
//   - .mvn/jvm.config passes options to java, so its -D are system
//     properties. Maven takes those after the properties of the poms and
//     before the fields of the model named with no prefix (${version}), so
//     with a jvm.config those names are not known unless a -D or a pom sets
//     them.
//   - .mvn/extensions.xml loads code into Maven, which may read a pom in its
//     own way: the pom is counted as unresolved once.
//
// What the command line, MAVEN_OPTS, MAVEN_ARGS and the settings.xml of the
// machine say is not in the files.
type mavenUser struct {
	props   map[string]string // the user properties, by name
	unknown map[string]bool   // user properties whose value is not known
	all     bool              // no property is known: any may be a user property
	sys     bool              // a jvm.config may set system properties
	ext     bool              // an extensions.xml may change how the pom is read
}

// value is the user property name: its value, or whether it is one, and
// whether that is known.
func (u *mavenUser) value(name string) (v string, set, known bool) {
	if u == nil {
		return "", false, true
	}
	if u.all || u.unknown[name] {
		return "", false, false
	}
	v, set = u.props[name]
	return v, set, true
}

// mavenUserOf is what the .mvn folders change for the pom at file, a path
// below the scan root.
func (c *siblings) mavenUserOf(file string) *mavenUser {
	if c == nil || c.kind == nil {
		return nil
	}
	// The folders from the pom's up to the root, and the project folder of
	// each that may be the start: its index in dirs, or -1 for none.
	var dirs []string
	for dir := path.Dir(file); ; dir = path.Dir(dir) {
		dirs = append(dirs, dir)
		if dir == "." {
			break
		}
	}
	hasMvn := make([]bool, len(dirs))
	for i, dir := range dirs {
		k := c.kindOf(path.Join(dir, ".mvn"))
		hasMvn[i] = k == kindDir || k == kindOther // mvn asks [ -d ], which follows a link
	}
	var projects []int
	for i, dir := range dirs {
		if i > 0 && c.kindOf(path.Join(dir, "pom.xml")) == kindNone {
			continue // mvn does not start here
		}
		at := -1
		for j := i; j < len(dirs); j++ {
			if hasMvn[j] {
				at = j
				break
			}
		}
		if !slices.Contains(projects, at) {
			projects = append(projects, at)
		}
	}
	var users []*mavenUser
	for _, at := range projects {
		if at < 0 {
			users = append(users, &mavenUser{})
			continue
		}
		users = append(users, c.mavenProject(dirs[at]))
	}
	return mergeUsers(users)
}

// mavenProject is what the .mvn folder of the project folder dir changes,
// read once a scan.
func (c *siblings) mavenProject(dir string) *mavenUser {
	if u, ok := c.mvn[dir]; ok {
		return u
	}
	u := &mavenUser{}
	mvn := path.Join(dir, ".mvn")
	if c.kindOf(mvn) != kindDir {
		u.all = true // a .mvn the engine cannot look into
	} else {
		switch c.kindOf(path.Join(mvn, "maven.config")) {
		case kindNone:
		case kindFile:
			var counted Summary // a link or a large file: not known, below
			if src, ok := c.read(path.Join(mvn, "maven.config"), &counted); ok {
				u = parseMavenConfig(src)
			} else {
				u.all = true
			}
		default:
			u.all = true
		}
		u.sys = c.kindOf(path.Join(mvn, "jvm.config")) != kindNone
		u.ext = c.kindOf(path.Join(mvn, "extensions.xml")) != kindNone
	}
	c.mvn[dir] = u
	return u
}

// mergeUsers is what any of users may change: a property is known when each
// sets it to one value, or none sets it.
func mergeUsers(users []*mavenUser) *mavenUser {
	if len(users) == 1 {
		return users[0]
	}
	out := &mavenUser{props: map[string]string{}, unknown: map[string]bool{}}
	for _, u := range users {
		out.all, out.sys, out.ext = out.all || u.all, out.sys || u.sys, out.ext || u.ext
		for name := range u.unknown {
			out.unknown[name] = true
		}
	}
	for _, u := range users {
		for name, v := range u.props {
			for _, o := range users {
				if w, ok := o.props[name]; !ok || w != v {
					out.unknown[name] = true
				}
			}
			if !out.unknown[name] {
				out.props[name] = v
			}
		}
	}
	return out
}

// parseMavenConfig reads a maven.config as Maven 3.9 and Maven 3.8 read it.
// A reading in which Maven stops (a goal in the file) is left out.
func parseMavenConfig(src []byte) *mavenUser {
	if !utf8.Valid(src) {
		return &mavenUser{all: true}
	}
	var lines []string // Files.lines: at \n, \r and \r\n
	for _, l := range strings.Split(strings.ReplaceAll(strings.ReplaceAll(string(src), "\r\n", "\n"), "\r", "\n"), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	words := strings.FieldsFunc(string(src), func(r rune) bool { // split("\\s+")
		return r == ' ' || r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r'
	})
	var users []*mavenUser
	for _, args := range [][]string{lines, words} {
		u, stops := mavenArgs(args)
		if !stops {
			users = append(users, u)
		}
	}
	if len(users) == 0 {
		return &mavenUser{all: true}
	}
	return mergeUsers(users)
}

// mavenOption is how an option of mvn is read: whether it takes a value, and
// what it changes.
type mavenOption struct {
	value  bool
	effect int
}

const (
	mavenNoEffect = iota // how the build runs, or the profiles (all count)
	mavenDefine          // -D
	mavenUnknown         // what the engine does not follow: settings, another pom
)

// mavenOptions are the options of CLIManager in Maven 3.9.9, by their short
// and long names.
var mavenOptions = func() map[string]mavenOption {
	m := map[string]mavenOption{}
	add := func(o mavenOption, names ...string) {
		for _, n := range names {
			m[n] = o
		}
	}
	add(mavenOption{}, "h", "help", "o", "offline", "v", "version", "q", "quiet", "X", "debug", "e", "errors",
		"N", "non-recursive", "U", "update-snapshots", "B", "batch-mode", "nsu", "no-snapshot-updates",
		"C", "strict-checksums", "c", "lax-checksums", "ff", "fail-fast", "fae", "fail-at-end", "fn", "fail-never",
		"am", "also-make", "amd", "also-make-dependents", "V", "show-version", "ntp", "no-transfer-progress",
		"itr", "ignore-transitive-repositories", "npr", "no-plugin-registry", "cpu", "check-plugin-updates",
		"up", "update-plugins", "npu", "no-plugin-updates")
	add(mavenOption{value: true}, "P", "activate-profiles", "t", "toolchains", "gt", "global-toolchains",
		"rf", "resume-from", "pl", "projects", "l", "log-file", "T", "threads", "b", "builder")
	add(mavenOption{value: true, effect: mavenDefine}, "D", "define")
	add(mavenOption{value: true, effect: mavenUnknown}, "f", "file", "s", "settings", "gs", "global-settings")
	// An optional value, and llr, which Maven refuses since 3.9.1.
	add(mavenOption{effect: mavenUnknown}, "emp", "encrypt-master-password", "ep", "encrypt-password", "color", "llr")
	return m
}()

// mavenOptionName is the option a word names, without its dashes.
func mavenOptionName(w string) (mavenOption, bool) {
	if !strings.HasPrefix(w, "-") {
		return mavenOption{}, false
	}
	o, ok := mavenOptions[strings.TrimPrefix(strings.TrimPrefix(w, "-"), "-")]
	return o, ok
}

// mavenFlatten splits a word as GnuParser.flatten does: --name=value and
// -Dname=value become the option and its value.
func mavenFlatten(w string) []string {
	if _, ok := mavenOptionName(w); ok || !strings.HasPrefix(w, "-") {
		return []string{w}
	}
	bare := strings.TrimPrefix(strings.TrimPrefix(w, "-"), "-")
	if i := strings.IndexByte(bare, '='); i >= 0 {
		if _, ok := mavenOptions[bare[:i]]; ok {
			j := strings.IndexByte(w, '=')
			return []string{w[:j], w[j+1:]}
		}
	}
	if len(w) > 2 {
		if _, ok := mavenOptionName(w[:2]); ok {
			return []string{w[:2], w[2:]}
		}
	}
	return []string{w}
}

// mavenPropertyName is the shape of a property name the engine takes from a
// -D.
var mavenPropertyName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// mavenArgs reads the arguments of a maven.config: the user properties, and
// whether Maven stops at them (a goal, which a maven.config may not hold).
func mavenArgs(args []string) (u *mavenUser, stops bool) {
	u = &mavenUser{props: map[string]string{}, unknown: map[string]bool{}}
	var words []string
	for _, a := range args {
		if strings.Contains(a, `"`) {
			return &mavenUser{all: true}, false
		}
		words = append(words, mavenFlatten(a)...)
	}
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !strings.HasPrefix(w, "-") {
			return nil, true // a goal or a phase: Maven stops
		}
		o, ok := mavenOptionName(w)
		if !ok || o.effect == mavenUnknown {
			return &mavenUser{all: true}, false
		}
		if !o.value {
			continue
		}
		if i+1 >= len(words) {
			return &mavenUser{all: true}, false
		}
		if _, isOption := mavenOptionName(words[i+1]); isOption {
			return &mavenUser{all: true}, false
		}
		i++
		if o.effect != mavenDefine {
			continue
		}
		name, value, eq := strings.Cut(words[i], "=")
		if !eq || name == "" {
			name, value = words[i], "true" // populateProperties: i <= 0
		}
		name = strings.TrimSpace(name)
		if !mavenPropertyName.MatchString(name) {
			return &mavenUser{all: true}, false
		}
		if !mavenPlainValue(value) {
			u.unknown[name] = true
			delete(u.props, name)
			continue
		}
		u.props[name] = value
		delete(u.unknown, name)
	}
	return u, false
}

// mavenPlainValue says whether the engine takes v as the value of a -D: no
// white space or control, nothing outside ASCII, and no ${, which Maven
// replaces from the machine's properties.
func mavenPlainValue(v string) bool {
	if v == "" || len(v) > maxMavenText || strings.Contains(v, "${") {
		return false
	}
	return !strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' })
}
