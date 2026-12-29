package dependency

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var errMaven = errors.New("dependency engine: a pom.xml file does not parse")

// The limits of a pom.
const (
	maxMavenDepth        = 64      // elements inside elements
	maxMavenText         = 4 << 10 // bytes of a coordinate, a version or a property
	maxMavenParents      = 16      // poms above one, followed through <parent>
	maxMavenExpand       = 10      // properties inside properties
	maxMavenSteps        = 1000    // properties replaced in one value
	maxMavenValue        = 4 << 10 // bytes of a value once its properties are replaced
	maxMavenAlternatives = 16      // values one value may have, by the profiles that are active
)

var mavenCoordinateRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// mavenCoordinate says whether s is a group or artifact the engine takes.
func mavenCoordinate(s string) bool { return mavenCoordinateRe.MatchString(s) }

// pomDoc is what the engine takes from one pom.
type pomDoc struct {
	group, artifact, version string
	parent                   *pomParent
	modules                  []string // the modules it builds, its own and its profiles'
	main                     pomScope
	profiles                 []*pomScope
}

// pomScope is what the pom itself, or one of its profiles, declares.
type pomScope struct {
	props         map[string]string
	deps, managed []pomDep
}

func newPomScope() *pomScope { return &pomScope{props: map[string]string{}} }

type pomParent struct {
	group, artifact, version string
	relativePath             string
	hasRelativePath          bool // <relativePath/> is there, and empty: the parent is not on disk
}

type pomDep struct {
	group, artifact, version, typ, classifier, scope, systemPath string
}

// mavenPackages reads a pom.xml: the dependencies it declares, with the
// version each has once the pom is put together as Maven puts it together.
// There is no lockfile in Maven, so this is the nearest to one, and it reads
// what a pom says and nothing a repository does: no dependency of a
// dependency, no version a range or LATEST would pick, no BOM it imports.
// The .mvn folders of every folder mvn may start in are read (mavenUser): a
// -D of their maven.config wins over the pom's property. What is not in the
// files is not known: a -D on the command line, in MAVEN_OPTS or MAVEN_ARGS,
// and a profile of the machine's settings.xml, which win over the pom's too.
//
// The rules are Maven's, read in maven-model-builder 3.9.9
// (DefaultModelBuilder, DefaultModelNormalizer, DefaultProfileInjector,
// DefaultInheritanceAssembler, DefaultDependencyManagementInjector) and
// maven-model's ModelMerger:
//
//   - A dependency declared twice in a pom's <dependencies> is the last one.
//   - A profile that is active replaces, with what it declares, the pom's
//     dependency, managed version and property of the same key. Which
//     profiles are active is not known (a flag, a property, the JDK, the
//     system or a file decides), so each declaration is one version the
//     dependency may have, and each is reported: the pom's own and that of
//     every profile. A value made of several properties takes each value of
//     each, which may report a version no set of profiles gives, never
//     leaving one out. A dependency with more than maxMavenAlternatives
//     versions is unresolved.
//   - A pom's own declaration wins over its parent's, and over the profiles
//     of its parent.
//   - A version is taken from <version>, or from the managed versions of the
//     pom and its parents when there is none. A version managed twice in
//     one list is the first or the last, by whether a parent or a profile
//     manages versions too, so both are reported.
//   - ${properties} are replaced as the interpolator replaces them: a name
//     with "project." or "pom." before a field of the model is that field
//     (${project.version}, ${project.parent.groupId}); else a user property,
//     then a property of the poms and their profiles; else the field of the
//     model with no prefix (${version}).
//
// A parent is read when it is a file below the scan root that <relativePath>
// names (../pom.xml by default) and its coordinates are the ones <parent>
// gives, up to maxMavenParents of them. A parent that is not read (it is in a
// repository, or is not where it says) is counted as unresolved once, for
// what it may add. Build plugins and their dependencies are not read.
//
// A dependency with a version that is not known (none, a range, LATEST or
// RELEASE, a property that is not defined or is not in a pom) is counted as
// unresolved, and its other versions are still reported. A dependency of
// scope system is a file of the project: not from a repository. A group,
// artifact or version out of shape is counted as unresolved and is never
// kept.
//
// A pom is read as XML with no document type, so that no entity is declared,
// expanded or fetched; the entities of XHTML are known, as Maven's reader
// knows them. A pom that has a document type, that is not XML, is deeper
// than maxMavenDepth or has a long coordinate or property is an error.
func mavenPackages(src []byte, file string, sib *siblings, s *Summary) ([]Package, error) {
	leaf, ok := sib.pomFrom(file, src)
	if !ok {
		return nil, errMaven
	}
	chain := []*pomDoc{leaf}
	var parents []string // the files of chain[1:]
	seen := map[string]bool{file: true}
	for cur, curFile := leaf, file; cur.parent != nil; {
		if len(chain) > maxMavenParents {
			s.Unresolved++
			break
		}
		next, rel := readParent(cur, curFile, sib, seen, s)
		if next == nil {
			s.Unresolved++ // what a parent that is not read holds is not known
			break
		}
		chain, parents = append(chain, next), append(parents, rel)
		cur, curFile = next, rel
	}
	user := sib.mavenUserOf(file, parents)
	if user != nil && (user.all || user.ext) {
		s.Unresolved++ // a .mvn that may change more than the engine follows
	}
	m := newMavenModel(chain, user)
	var out []Package
	for _, decls := range declarations(chain, func(sc *pomScope) []pomDep { return sc.deps }, false) {
		found, unresolved, notRegistry := m.versions(decls)
		for _, p := range found {
			name := p[0] + ":" + p[1]
			out = append(out, Package{Ecosystem: ecosystemMaven, Name: name, Version: p[2], PURL: purlOf(ecosystemMaven, name, p[2]), File: file})
		}
		if unresolved {
			s.Unresolved++
		}
		if notRegistry {
			s.NotRegistry++
		}
	}
	return out, nil
}

// versions are the group, artifact and version of each declaration of one
// dependency, each once, and whether one of them is not known or not from a
// repository.
func (m *mavenModel) versions(decls []pomDep) (found [][3]string, unresolved, notRegistry bool) {
	add := func(p [3]string) {
		switch {
		case slices.Contains(found, p):
		case len(found) >= maxMavenAlternatives:
			unresolved = true
		default:
			found = append(found, p)
		}
	}
	for _, d := range decls {
		if d.scope == "system" || d.systemPath != "" {
			notRegistry = true
			continue
		}
		groups, ok1 := m.expand(d.group)
		artifacts, ok2 := m.expand(d.artifact)
		if !ok1 || !ok2 {
			unresolved = true
			continue
		}
		for _, group := range groups {
			for _, artifact := range artifacts {
				if !mavenCoordinate(group) || !mavenCoordinate(artifact) {
					unresolved = true
					continue
				}
				raws := []string{d.version}
				if d.version == "" {
					raws = m.managed[mavenKey(group, artifact, d.typ, d.classifier)]
				}
				if len(raws) == 0 {
					unresolved = true // no version anywhere
				}
				for _, raw := range raws {
					vers, ok := m.expand(raw)
					if !ok {
						unresolved = true // a property that is not known
					}
					for _, ver := range vers {
						if _, err := parseVersionIn(ecosystemMaven, ver); err != nil || ver == "LATEST" || ver == "RELEASE" {
							unresolved = true // none, a range, or a version out of shape
							continue
						}
						add([3]string{group, artifact, ver})
					}
				}
			}
		}
	}
	return found, unresolved, notRegistry
}

// readParent reads the pom that cur names as its parent, or says nil.
func readParent(cur *pomDoc, curFile string, sib *siblings, seen map[string]bool, s *Summary) (*pomDoc, string) {
	p := cur.parent
	ref := "../pom.xml"
	if p.hasRelativePath {
		ref = p.relativePath
	}
	if ref == "" {
		return nil, ""
	}
	if !strings.HasSuffix(ref, ".xml") {
		ref = strings.TrimSuffix(ref, "/") + "/pom.xml" // a folder
	}
	rel, ok := siblingPath(curFile, ref)
	if !ok || seen[rel] {
		return nil, ""
	}
	seen[rel] = true
	doc, ok := sib.pom(rel, s)
	if !ok {
		return nil, ""
	}
	// Maven takes the file only when it is the parent that was asked for.
	group, version := doc.group, doc.version
	if doc.parent != nil {
		group, version = cmpOr(group, doc.parent.group), cmpOr(version, doc.parent.version)
	}
	if doc.artifact != p.artifact || group != p.group || (p.version != "" && version != p.version) {
		return nil, ""
	}
	return doc, rel
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// mavenKey is how a managed version is found: group, artifact, type and
// classifier, the type being jar when there is none.
func mavenKey(group, artifact, typ, classifier string) string {
	if typ == "" {
		typ = "jar"
	}
	return group + ":" + artifact + ":" + typ + ":" + classifier
}

// mavenModel is a pom put together with its parents and its profiles: the
// values each property may have, the managed versions and the dependencies.
type mavenModel struct {
	group, artifact, version string
	parent                   *pomParent
	user                     *mavenUser
	props                    map[string][]string // by name, each value it may have, as written
	managed                  map[string][]string // by key, each version it may have, as written
	expanded                 map[string]*expansion
}

// expansion is what a property expands to, worked out once.
type expansion struct {
	values       []string
	depth, steps int  // properties inside properties, and properties replaced
	ok           bool // false while it is worked out, so a name that leads back to itself has none
}

func newMavenModel(chain []*pomDoc, user *mavenUser) *mavenModel {
	leaf := chain[0]
	m := &mavenModel{group: leaf.group, artifact: leaf.artifact, version: leaf.version, parent: leaf.parent, user: user,
		props: map[string][]string{}, managed: map[string][]string{}, expanded: map[string]*expansion{}}
	if p := leaf.parent; p != nil { // what a pom does not say, it has from its parent
		m.group, m.version = cmpOr(m.group, p.group), cmpOr(m.version, p.version)
	}
	// A property is the one of the nearest pom that sets it, or that of a
	// profile of that pom or of a pom nearer still.
	for _, d := range chain {
		for _, sc := range append([]*pomScope{&d.main}, d.profiles...) {
			for name := range sc.props {
				if _, done := m.props[name]; done {
					continue
				}
				at := slices.IndexFunc(chain, func(d *pomDoc) bool { _, ok := d.main.props[name]; return ok })
				upto := len(chain) - 1
				if at >= 0 {
					upto = at
				}
				var vals []string
				for _, d := range chain[:upto+1] {
					for _, p := range d.profiles {
						if v, ok := p.props[name]; ok && !slices.Contains(vals, v) {
							vals = append(vals, v)
						}
					}
				}
				if v := chain[max(at, 0)].main.props[name]; at >= 0 && !slices.Contains(vals, v) {
					vals = append(vals, v)
				}
				m.props[name] = vals
			}
		}
	}
	for _, decls := range declarations(chain, func(sc *pomScope) []pomDep { return sc.managed }, true) {
		for _, md := range decls {
			groups, ok1 := m.expand(md.group)
			artifacts, ok2 := m.expand(md.artifact)
			if !ok1 || !ok2 {
				continue
			}
			for _, group := range groups {
				for _, artifact := range artifacts {
					k := mavenKey(group, artifact, md.typ, md.classifier)
					if !slices.Contains(m.managed[k], md.version) {
						m.managed[k] = append(m.managed[k], md.version) // as written
					}
				}
			}
		}
	}
	return m
}

// declarations are, for each key of a dependency, the declarations that may
// be the one Maven builds with: that of the nearest pom that declares it, and
// those of the profiles of that pom and of the poms nearer still; with no pom
// that declares it, those of every profile. The key is the group and
// artifact as written, as Maven merges poms before it replaces properties.
// Of one list, the last declaration of a key is taken, or with all, each.
func declarations(chain []*pomDoc, list func(*pomScope) []pomDep, all bool) [][]pomDep {
	index := map[*pomScope]map[string][]pomDep{}
	of := func(sc *pomScope, key string) []pomDep {
		ix, ok := index[sc]
		if !ok {
			ix = map[string][]pomDep{}
			for _, d := range list(sc) {
				k := mavenKey(d.group, d.artifact, d.typ, d.classifier)
				ix[k] = append(ix[k], d)
			}
			index[sc] = ix
		}
		ds := ix[key]
		if !all && len(ds) > 1 {
			ds = ds[len(ds)-1:]
		}
		return ds
	}
	var keys []string
	seen := map[string]bool{}
	for _, d := range chain {
		for _, sc := range append([]*pomScope{&d.main}, d.profiles...) {
			for _, dep := range list(sc) {
				if k := mavenKey(dep.group, dep.artifact, dep.typ, dep.classifier); !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
			}
		}
	}
	out := make([][]pomDep, 0, len(keys))
	for _, k := range keys {
		at := slices.IndexFunc(chain, func(d *pomDoc) bool { return len(of(&d.main, k)) > 0 })
		upto := len(chain) - 1
		if at >= 0 {
			upto = at
		}
		var decls []pomDep
		for _, d := range chain[:upto+1] {
			for _, p := range d.profiles {
				decls = append(decls, of(p, k)...)
			}
		}
		if at >= 0 {
			decls = append(decls, of(&chain[at].main, k)...)
		}
		out = append(out, decls)
	}
	return out
}

// expand replaces every ${name} of v by each value it may have, and returns
// the values v may have. It says false when a name has none, when names lead
// back to themselves, or when it would take more than maxMavenExpand levels,
// maxMavenSteps replacements, maxMavenValue bytes or maxMavenAlternatives
// values: a few properties can be made to name each other to any size.
func (m *mavenModel) expand(v string) ([]string, bool) {
	vals, _, _, ok := m.expandValue(v)
	return vals, ok
}

func (m *mavenModel) expandValue(v string) (vals []string, depth, steps int, ok bool) {
	vals = []string{""}
	for {
		i := strings.Index(v, "${")
		if i < 0 {
			break
		}
		j := strings.IndexByte(v[i:], '}')
		if j < 0 {
			return nil, 0, 0, false
		}
		if vals, ok = joinValues(vals, []string{v[:i]}); !ok {
			return nil, 0, 0, false
		}
		e := m.property(v[i+2 : i+j])
		steps, depth = steps+1+e.steps, max(depth, e.depth+1)
		if !e.ok || steps > maxMavenSteps || depth > maxMavenExpand {
			return nil, 0, 0, false
		}
		if vals, ok = joinValues(vals, e.values); !ok {
			return nil, 0, 0, false
		}
		v = v[i+j+1:]
	}
	if vals, ok = joinValues(vals, []string{v}); !ok {
		return nil, 0, 0, false
	}
	return vals, depth, steps, true
}

// property is what the property name expands to, worked out once a model.
func (m *mavenModel) property(name string) *expansion {
	if e, ok := m.expanded[name]; ok {
		return e
	}
	e := &expansion{}
	m.expanded[name] = e
	raws, ok := m.lookup(name)
	if !ok {
		return e
	}
	var vals []string
	depth, steps := 0, 0
	for _, raw := range raws {
		vs, d, st, ok := m.expandValue(raw)
		if !ok {
			return e
		}
		for _, v := range vs {
			if !slices.Contains(vals, v) {
				vals = append(vals, v)
			}
		}
		depth, steps = max(depth, d), max(steps, st)
	}
	if len(vals) > maxMavenAlternatives {
		return e
	}
	*e = expansion{values: vals, depth: depth, steps: steps, ok: true}
	return e
}

// joinValues is each of a followed by each of b, or false when there would be
// more than maxMavenAlternatives of them or one longer than maxMavenValue.
func joinValues(a, b []string) ([]string, bool) {
	if len(a)*len(b) > maxMavenAlternatives {
		return nil, false
	}
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			v := x + y
			if len(v) > maxMavenValue {
				return nil, false
			}
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	return out, true
}

// lookup is each value a property may have, in the order of the value
// sources of AbstractStringBasedModelInterpolator: a field of the model
// named with "project." or "pom.", a user property, a property of the poms
// and their profiles, a system property (only known not to be one when
// there is no jvm.config) and last a field of the model named with no
// prefix.
func (m *mavenModel) lookup(name string) ([]string, bool) {
	for _, prefix := range []string{"project.", "pom."} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			if v, isField := m.field(rest); isField {
				return []string{v}, v != ""
			}
		}
	}
	if v, set, known := m.user.value(name); !known {
		return nil, false
	} else if set {
		return []string{v}, true
	}
	if vals, ok := m.props[name]; ok && len(vals) > 0 {
		return vals, true
	}
	if v, isField := m.field(name); isField && (m.user == nil || !m.user.sys) {
		return []string{v}, v != ""
	}
	return nil, false
}

// field is the field of the model that name names after its prefix, and
// whether it names one the engine knows.
func (m *mavenModel) field(name string) (string, bool) {
	switch name {
	case "version":
		return m.version, true
	case "groupId":
		return m.group, true
	case "artifactId":
		return m.artifact, true
	}
	rest, ok := strings.CutPrefix(name, "parent.")
	if !ok || (rest != "version" && rest != "groupId" && rest != "artifactId") {
		return "", false
	}
	switch {
	case m.parent == nil:
		return "", true
	case rest == "version":
		return m.parent.version, true
	case rest == "groupId":
		return m.parent.group, true
	}
	return m.parent.artifact, true
}

// parsePom reads one pom.
func parsePom(src []byte) (*pomDoc, error) {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	d := xml.NewDecoder(bytes.NewReader(src))
	d.CharsetReader = pomCharset
	d.Entity = xml.HTMLEntity // the entities of XHTML, which MavenXpp3Reader defines
	doc := &pomDoc{main: *newPomScope()}
	var (
		path     []string
		text     strings.Builder
		overlong bool
		cur      *pomDep
		curScope *pomScope
		curKind  int
		curDepth int
		roots    int
	)
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errMaven
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, errMaven // a document type: no entity is declared here
		case xml.StartElement:
			if len(path) == 0 {
				if roots++; roots > 1 || t.Name.Local != "project" {
					return nil, errMaven
				}
			}
			if len(path) >= maxMavenDepth {
				return nil, errMaven
			}
			path = append(path, t.Name.Local)
			text.Reset()
			overlong = false
			if slices.Equal(path, []string{"project", "profiles", "profile"}) {
				doc.profiles = append(doc.profiles, newPomScope())
			}
			if t.Name.Local == "dependency" {
				if kind, inProfile := dependencyKind(path); kind != 0 {
					cur, curKind, curDepth, curScope = &pomDep{}, kind, len(path), &doc.main
					if inProfile {
						curScope = doc.profiles[len(doc.profiles)-1]
					}
				}
			}
		case xml.CharData:
			if len(path) == 0 {
				if len(bytes.TrimSpace(t)) > 0 {
					return nil, errMaven
				}
				continue
			}
			if text.Len()+len(t) > maxMavenText {
				overlong = true
			} else {
				text.Write(t)
			}
		case xml.EndElement:
			name, n := path[len(path)-1], len(path)
			value := strings.TrimSpace(text.String())
			if cur != nil && n == curDepth+1 {
				if overlong {
					return nil, errMaven
				}
				cur.set(name, value)
			} else if cur != nil && n == curDepth {
				if curKind == dependencyDirect {
					curScope.deps = append(curScope.deps, *cur)
				} else {
					curScope.managed = append(curScope.managed, *cur)
				}
				cur = nil
			} else if tracked := doc.take(path, name, value); tracked && overlong {
				return nil, errMaven
			}
			path = path[:len(path)-1]
			text.Reset()
			overlong = false
		}
	}
	if roots != 1 {
		return nil, errMaven
	}
	return doc, nil
}

// The two kinds of dependency element.
const (
	dependencyDirect = iota + 1
	dependencyManaged
)

// dependencyKind says what kind of dependency the element at path is, or 0
// when it is none: a dependency of the project or of a profile, or one of
// their dependencyManagement; and whether it is of a profile. A dependency of
// a plugin is none.
func dependencyKind(path []string) (int, bool) {
	at := func(p ...string) bool { return slices.Equal(path, p) }
	switch {
	case at("project", "dependencies", "dependency"):
		return dependencyDirect, false
	case at("project", "profiles", "profile", "dependencies", "dependency"):
		return dependencyDirect, true
	case at("project", "dependencyManagement", "dependencies", "dependency"):
		return dependencyManaged, false
	case at("project", "profiles", "profile", "dependencyManagement", "dependencies", "dependency"):
		return dependencyManaged, true
	}
	return 0, false
}

func (d *pomDep) set(name, value string) {
	switch name {
	case "groupId":
		d.group = value
	case "artifactId":
		d.artifact = value
	case "version":
		d.version = value
	case "type":
		d.typ = value
	case "classifier":
		d.classifier = value
	case "scope":
		d.scope = value
	case "systemPath":
		d.systemPath = value
	}
}

// take stores the value of the element at path when it is one the engine
// reads (the pom's coordinates, its parent, its properties and those of its
// profiles), and says so.
func (doc *pomDoc) take(path []string, name, value string) bool {
	switch {
	case len(path) == 2: // project/<name>
		switch name {
		case "groupId":
			doc.group = value
		case "artifactId":
			doc.artifact = value
		case "version":
			doc.version = value
		default:
			return false
		}
		return true
	case len(path) == 3 && path[1] == "parent":
		if doc.parent == nil {
			doc.parent = &pomParent{}
		}
		switch name {
		case "groupId":
			doc.parent.group = value
		case "artifactId":
			doc.parent.artifact = value
		case "version":
			doc.parent.version = value
		case "relativePath":
			doc.parent.relativePath, doc.parent.hasRelativePath = value, true
		default:
			return false
		}
		return true
	case len(path) == 3 && (path[1] == "modules" && name == "module" || path[1] == "subprojects" && name == "subproject"),
		len(path) == 5 && path[1] == "profiles" && path[2] == "profile" && (path[3] == "modules" && name == "module" || path[3] == "subprojects" && name == "subproject"):
		doc.modules = append(doc.modules, value)
		return true
	case len(path) == 3 && path[1] == "properties":
		doc.main.props[name] = value
		return true
	case len(path) == 5 && path[1] == "profiles" && path[2] == "profile" && path[3] == "properties":
		doc.profiles[len(doc.profiles)-1].props[name] = value
		return true
	}
	return false
}

// pomCharset reads the two other character sets a pom is found in, which
// need no table: ISO-8859-1 and US-ASCII. Any other is refused.
func pomCharset(label string, in io.Reader) (io.Reader, error) {
	switch strings.ToLower(label) {
	case "iso-8859-1", "latin1", "iso_8859-1", "us-ascii", "ascii":
		return &latin1Reader{in: in}, nil
	}
	return nil, errMaven
}

// latin1Reader turns ISO-8859-1 into UTF-8: each byte is the code point of
// its own value.
type latin1Reader struct {
	in      io.Reader
	pending []byte
}

func (r *latin1Reader) Read(p []byte) (int, error) {
	if len(p) < utf8.UTFMax {
		return 0, io.ErrShortBuffer
	}
	if len(r.pending) == 0 {
		buf := make([]byte, len(p)/2)
		n, err := r.in.Read(buf)
		for _, b := range buf[:n] {
			r.pending = utf8.AppendRune(r.pending, rune(b))
		}
		if n == 0 {
			return 0, err
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}
