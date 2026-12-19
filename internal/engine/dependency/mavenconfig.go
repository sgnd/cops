package dependency

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// mavenUser is what the .mvn folders of the projects a pom may be built in
// change in how Maven reads the pom. The rules are those of Maven 3.9.9 and
// 3.8.8: the mvn and mvn.cmd scripts (find_maven_basedir, concat_lines),
// MavenCli (cli, cliMerge, populateProperties), CLIManager and CleanArgument,
// and AbstractStringBasedModelInterpolator.createValueSources. Where the
// engine cannot follow a rule exactly, it leaves the properties not known
// rather than model one more case.
//
//   - mvn starts in a folder (or the folder -f names, which the command line
//     decides). It builds the pom when that folder's pom is the pom, builds it
//     as a module (in any profile, through other poms that build that one),
//     or is one of its parents or a folder above it: each such folder may be
//     the start. A pom whose modules the engine cannot place (a ${property},
//     a path out of the scan root, a file the walk did not meet as a pom.xml,
//     a pom it cannot read) may build any pom, so its folder may be the start
//     of every pom. A pom the walk does not meet (under node_modules, or in a
//     folder Composer fills) is not seen.
//   - The project folder of a start is the nearest folder at or above it
//     with a .mvn: the mvn script asks [ -d ], mvn.cmd asks IF EXIST, which a
//     file passes too. A .mvn that is not a folder, or that the engine cannot
//     look into (a link out of the root), leaves no property known. With
//     none, there is no .mvn. A .mvn above the scan root is not seen.
//   - Every start counts. A property is known when each start's project
//     folder gives it one value, or none sets it.
//   - .mvn/maven.config holds options of the command line. Its -D and
//     --define are user properties, which Maven takes before the properties
//     of the poms and their profiles, and the last of a name wins. A -D with
//     no "=" sets "true"; -Dname= sets the empty string.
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
//   - .mvn/wrapper/maven-wrapper.properties makes mvnw run the Maven its
//     distributionUrl names. The rules above are those of Maven 3.8 and 3.9,
//     so a wrapper of any other Maven, or one whose Maven the engine cannot
//     tell from its coordinates, leaves no property known. mvnw finds the
//     file beside itself, which may be above the nearest .mvn, so the wrapper
//     of every folder at or above a start counts, and a .mvn there that the
//     engine cannot look into (a link out of the root) leaves no property known.
//
// What the command line, MAVEN_OPTS, MAVEN_ARGS, the settings.xml of the
// machine and the Maven installed on it say is not in the files.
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
// below the scan root, whose parents read from the disk are at parents.
func (c *siblings) mavenUserOf(file string, parents []string) *mavenUser {
	if c == nil || c.kind == nil {
		return nil
	}
	c.mavenGraph()
	var users []*mavenUser
	seen := map[*mavenUser]bool{}
	add := func(u *mavenUser) {
		if !seen[u] {
			seen[u] = true
			users = append(users, u)
		}
	}
	for _, start := range c.mavenStarts(file, parents) {
		add(c.mavenStart(start))
	}
	if c.wildUser != nil {
		add(c.wildUser)
	}
	return mergeUsers(users)
}

// mavenStarts are the folders mvn may start in to build the pom at file, apart
// from those of the wild poms (wildUser): its own, those of its parents and of
// the poms above it, and of every pom that builds one of those as a module.
func (c *siblings) mavenStarts(file string, parents []string) []string {
	queue := append([]string{file}, parents...)
	for dir := path.Dir(file); dir != "."; {
		dir = path.Dir(dir)
		if c.kindOf(path.Join(dir, "pom.xml")) != kindNone {
			queue = append(queue, path.Join(dir, "pom.xml"))
		}
	}
	seen := map[string]bool{}
	dirs := map[string]bool{}
	var starts []string
	for len(queue) > 0 {
		pom := queue[0]
		queue = queue[1:]
		if seen[pom] || c.wildSet[pom] { // a wild pom and what builds it are in wildUser
			continue
		}
		seen[pom] = true
		if dir := path.Dir(pom); !dirs[dir] {
			dirs[dir] = true
			starts = append(starts, dir)
		}
		queue = append(queue, c.builtBy[pom]...)
	}
	return starts
}

// mavenGraph works out, once a scan, which poms of pomFiles build which as
// modules, and which may build any; and what the .mvn folders of the folders
// of the poms that may build any change, which is the same for every pom.
func (c *siblings) mavenGraph() {
	if c.builtBy != nil {
		return
	}
	c.builtBy = map[string][]string{}
	for _, f := range c.pomFiles {
		var counted Summary // counted where the walk meets the file
		doc, ok := c.pom(f, &counted)
		if !ok {
			c.wild = append(c.wild, f)
			continue
		}
		for _, m := range doc.modules {
			target, placed := c.modulePom(f, m)
			if !placed {
				c.wild = append(c.wild, f)
				break
			}
			if target != "" {
				c.builtBy[target] = append(c.builtBy[target], f)
			}
		}
	}
	c.wildSet = map[string]bool{}
	var users []*mavenUser
	seen := map[*mavenUser]bool{}
	dirs := map[string]bool{}
	for queue := slices.Clone(c.wild); len(queue) > 0; {
		pom := queue[0]
		queue = queue[1:]
		if c.wildSet[pom] {
			continue
		}
		c.wildSet[pom] = true
		if dir := path.Dir(pom); !dirs[dir] {
			dirs[dir] = true
			if u := c.mavenStart(dir); !seen[u] {
				seen[u] = true
				users = append(users, u)
			}
		}
		queue = append(queue, c.builtBy[pom]...)
	}
	if len(users) > 0 {
		c.wildUser = mergeUsers(users)
	}
}

// modulePom is the pom of pomFiles that the module m of the pom at from
// names, "" when it names none (Maven then stops), and false when the engine
// cannot place it.
func (c *siblings) modulePom(from, m string) (string, bool) {
	if m == "" {
		return "", true // the aggregator itself: Maven stops at the cycle
	}
	if path.IsAbs(m) || strings.ContainsAny(m, "$\\:\x00") {
		return "", false
	}
	rel := path.Join(path.Dir(from), m)
	if !belowRoot(rel) {
		return "", false // out of the root, and maybe back in by another name
	}
	switch c.kindOf(rel) {
	case kindNone:
		return "", true
	case kindDir:
		rel = path.Join(rel, "pom.xml")
	case kindFile:
	default:
		return "", false
	}
	if _, found := slices.BinarySearch(c.pomFiles, rel); found {
		return rel, true
	}
	if c.kindOf(rel) == kindNone {
		return "", true
	}
	return "", false // another file name, or a path through a link
}

// mavenStart is what the .mvn folders change when mvn starts in start: the
// .mvn of its project folder, and the wrapper of every folder at or above
// it.
func (c *siblings) mavenStart(start string) *mavenUser {
	if u, ok := c.starts[start]; ok {
		return u
	}
	var u *mavenUser
	for dir := start; ; dir = path.Dir(dir) {
		if u == nil {
			switch c.kindOf(path.Join(dir, ".mvn")) {
			case kindNone:
			case kindDir:
				u = c.mavenProject(dir)
			default: // mvn passes it, mvn.cmd stops at it; or it cannot be looked into
				u = &mavenUser{all: true}
			}
		}
		if !c.mavenWrapperRead(dir) {
			u = &mavenUser{all: true}
			break
		}
		if dir == "." {
			break
		}
	}
	if u == nil {
		u = &mavenUser{}
	}
	c.starts[start] = u
	return u
}

// mavenProject is what the .mvn folder of the project folder dir changes,
// read once a scan.
func (c *siblings) mavenProject(dir string) *mavenUser {
	if u, ok := c.mvn[dir]; ok {
		return u
	}
	u := &mavenUser{}
	mvn := path.Join(dir, ".mvn")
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
	c.mvn[dir] = u
	return u
}

// mavenWrapperRead says whether the Maven that the wrapper of the folder dir
// names, if it has one, is one whose reading of a pom the engine follows.
func (c *siblings) mavenWrapperRead(dir string) bool {
	if read, ok := c.wrappers[dir]; ok {
		return read
	}
	read := true
	switch c.kindOf(path.Join(dir, ".mvn")) {
	case kindDir:
		props := path.Join(dir, ".mvn", "wrapper", "maven-wrapper.properties")
		switch c.kindOf(props) {
		case kindNone:
		case kindFile:
			var counted Summary
			src, ok := c.read(props, &counted)
			read = ok && mavenWrapperKnown(src)
		default:
			read = false
		}
	case kindOther:
		read = false // a link out of the root, or what cannot be looked at: its wrapper is not known
	}
	c.wrappers[dir] = read
	return read
}

// mavenDistributionRe is a distributionUrl of Apache Maven 3.8 or 3.9, by
// its coordinates in a Maven repository: the host may be a mirror.
var mavenDistributionRe = regexp.MustCompile(`^https?://[^/?#\s]+(?:/[^?#\s]*)?/org/apache/maven/apache-maven/3\.[89]\.[0-9]+/apache-maven-3\.[89]\.[0-9]+-bin\.(?:zip|tar\.gz)$`)

// mavenDistributionLine is the one form of a distributionUrl line the engine
// reads.
var mavenDistributionLine = regexp.MustCompile(`^distributionUrl[ \t]*[=:][ \t]*(\S+)[ \t]*$`)

// mavenWrapperKnown says whether the maven-wrapper.properties src names
// Apache Maven 3.8 or 3.9, or no Maven: the last distributionUrl wins, as in
// java.util.Properties and the mvnw script. A line that goes on in the next
// (a "\" at its end), a distributionUrl in another form, an escape other than
// "\:" and "\=", or a file that is not UTF-8 is not known.
func mavenWrapperKnown(src []byte) bool {
	if !utf8.Valid(src) {
		return false
	}
	url := ""
	for _, line := range strings.Split(strings.ReplaceAll(string(src), "\r", "\n"), "\n") {
		line = strings.TrimLeft(line, " \t\f")
		if line == "" || line[0] == '#' || line[0] == '!' {
			continue
		}
		if strings.HasSuffix(line, `\`) {
			return false
		}
		if !strings.Contains(strings.ToLower(strings.ReplaceAll(line, `\`, "")), "distributionurl") {
			continue
		}
		m := mavenDistributionLine.FindStringSubmatch(line)
		if m == nil {
			return false
		}
		url = strings.NewReplacer(`\:`, ":", `\=`, "=").Replace(m[1])
		if strings.Contains(url, `\`) {
			return false
		}
	}
	if url == "" {
		return true // no Maven named: mvnw stops
	}
	return mavenDistributionRe.MatchString(url)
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

// mavenPlainValue says whether the engine takes v as the value of a -D: the
// empty string, or one with no white space or control, nothing outside ASCII, and no ${, which Maven
// replaces from the machine's properties.
func mavenPlainValue(v string) bool {
	if len(v) > maxMavenText || strings.Contains(v, "${") {
		return false
	}
	return !strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' })
}
