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
	maxMavenDepth   = 64      // elements inside elements
	maxMavenText    = 4 << 10 // bytes of a coordinate, a version or a property
	maxMavenParents = 16      // poms above one, followed through <parent>
	maxMavenExpand  = 10      // properties inside properties
	maxMavenSteps   = 1000    // properties replaced in one value
	maxMavenValue   = 4 << 10 // bytes of a value once its properties are replaced
)

var mavenCoordinateRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// mavenCoordinate says whether s is a group or artifact the engine takes.
func mavenCoordinate(s string) bool { return mavenCoordinateRe.MatchString(s) }

// pomDoc is what the engine takes from one pom.
type pomDoc struct {
	group, artifact, version string
	parent                   *pomParent
	props, profileProps      map[string]string
	deps, managed            []pomDep
}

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
//
// A version is taken from <version>, or from <dependencyManagement> of the pom
// or of a parent when there is none, with ${properties} replaced: those of
// the pom and its parents (the nearer one wins), ${project.version} and its
// forms, and the version and group of the parent. A parent is read when it is
// a file below the scan root that <relativePath> names (../pom.xml by
// default) and its coordinates are the ones <parent> gives, up to
// maxMavenParents of them; the dependencies and the managed versions it holds
// are inherited. A parent that is not read (it is in a repository, or is
// not where it says) is counted as unresolved once, for what it may add.
// The dependencies of a profile are read as if every profile were active, and
// its properties only where the pom has none. Build plugins and their
// dependencies are not read.
//
// A dependency whose version is not known (none, a range, LATEST or RELEASE, a
// property that is not defined or is not in a pom) is counted as unresolved
// and not matched. A dependency of scope system is a file of the project: not
// from a repository. A group, artifact or version out of shape is counted as
// unresolved and is never kept.
//
// A pom is read as XML with no document type, so that no entity is declared,
// expanded or fetched; a pom that has one, that is not XML, is deeper than
// maxMavenDepth or has a long coordinate or property is an error.
func mavenPackages(src []byte, file string, sib readSibling, s *Summary) ([]Package, error) {
	leaf, err := parsePom(src)
	if err != nil {
		return nil, err
	}
	chain := []*pomDoc{leaf}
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
		chain = append(chain, next)
		cur, curFile = next, rel
	}
	m := newMavenModel(chain)
	var out []Package
	for _, d := range m.dependencies() {
		if d.scope == "system" || d.systemPath != "" {
			s.NotRegistry++
			continue
		}
		group, ok1 := m.expand(d.group)
		artifact, ok2 := m.expand(d.artifact)
		if !ok1 || !ok2 || !mavenCoordinate(group) || !mavenCoordinate(artifact) {
			s.Unresolved++
			continue
		}
		raw := d.version
		if raw == "" {
			raw = m.managed[mavenKey(group, artifact, d.typ, d.classifier)]
		}
		ver, ok := m.expand(raw)
		if _, err := parseVersionIn(ecosystemMaven, ver); !ok || err != nil || ver == "LATEST" || ver == "RELEASE" {
			s.Unresolved++ // none, a range, a property that is not known, or a version out of shape
			continue
		}
		name := group + ":" + artifact
		out = append(out, Package{Ecosystem: ecosystemMaven, Name: name, Version: ver, PURL: purlOf(ecosystemMaven, name, ver), File: file})
	}
	return out, nil
}

// readParent reads the pom that cur names as its parent, or says nil.
func readParent(cur *pomDoc, curFile string, sib readSibling, seen map[string]bool, s *Summary) (*pomDoc, string) {
	p := cur.parent
	ref := "../pom.xml"
	if p.hasRelativePath {
		ref = p.relativePath
	}
	if sib == nil || ref == "" {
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
	src, ok := sib(rel, s)
	if !ok {
		return nil, ""
	}
	doc, err := parsePom(src)
	if err != nil {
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

// mavenModel is a pom put together with its parents: the properties, the
// managed versions and the dependencies Maven sees.
type mavenModel struct {
	chain                    []*pomDoc // the pom first, then its parents
	props                    map[string]string
	managed                  map[string]string // by key, the version as written
	group, artifact, version string
	parent                   *pomParent
}

func newMavenModel(chain []*pomDoc) *mavenModel {
	leaf := chain[0]
	m := &mavenModel{chain: chain, props: map[string]string{}, managed: map[string]string{},
		group: leaf.group, artifact: leaf.artifact, version: leaf.version, parent: leaf.parent}
	if p := leaf.parent; p != nil { // what a pom does not say, it has from its parent
		m.group, m.version = cmpOr(m.group, p.group), cmpOr(m.version, p.version)
	}
	for i := len(chain) - 1; i >= 0; i-- { // the nearer pom overrides
		for k, v := range chain[i].props {
			m.props[k] = v
		}
	}
	for _, d := range chain { // a profile's property only where there is none
		for k, v := range d.profileProps {
			if _, ok := m.props[k]; !ok {
				m.props[k] = v
			}
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		for _, md := range chain[i].managed {
			group, ok1 := m.expand(md.group)
			artifact, ok2 := m.expand(md.artifact)
			if ok1 && ok2 {
				m.managed[mavenKey(group, artifact, md.typ, md.classifier)] = md.version // as written
			}
		}
	}
	return m
}

// dependencies are those of the pom and of its parents; a dependency a pom
// repeats from a parent is the pom's. A group or artifact that is a property
// is replaced only when the dependency is looked at; the key here is raw.
func (m *mavenModel) dependencies() []pomDep {
	var out []pomDep
	seen := map[string]bool{}
	for _, d := range m.chain {
		for _, dep := range d.deps {
			if k := mavenKey(dep.group, dep.artifact, dep.typ, dep.classifier); !seen[k] {
				seen[k] = true
				out = append(out, dep)
			}
		}
	}
	return out
}

// expand replaces every ${name} of v by its value. It says false when a name
// has none, when names lead back to themselves, or when it would take more
// than maxMavenExpand levels, maxMavenSteps replacements or maxMavenValue
// bytes: a few properties can be made to name each other to any size.
func (m *mavenModel) expand(v string) (string, bool) {
	steps := 0
	return m.expandAt(v, 0, &steps)
}

func (m *mavenModel) expandAt(v string, level int, steps *int) (string, bool) {
	if !strings.Contains(v, "${") {
		return v, true
	}
	if level >= maxMavenExpand {
		return "", false
	}
	var b strings.Builder
	for {
		i := strings.Index(v, "${")
		if i < 0 {
			b.WriteString(v)
			break
		}
		j := strings.IndexByte(v[i:], '}')
		if j < 0 {
			return "", false
		}
		b.WriteString(v[:i])
		if *steps++; *steps > maxMavenSteps {
			return "", false
		}
		val, ok := m.lookup(v[i+2 : i+j])
		if !ok {
			return "", false
		}
		if val, ok = m.expandAt(val, level+1, steps); !ok {
			return "", false
		}
		b.WriteString(val)
		if b.Len() > maxMavenValue {
			return "", false
		}
		v = v[i+j+1:]
	}
	return b.String(), true
}

// lookup is the value of a property: one Maven gives every pom, or one the
// poms set.
func (m *mavenModel) lookup(name string) (string, bool) {
	var v string
	switch name {
	case "project.version", "pom.version", "version":
		v = m.version
	case "project.groupId", "pom.groupId", "groupId":
		v = m.group
	case "project.artifactId", "pom.artifactId", "artifactId":
		v = m.artifact
	case "project.parent.version", "parent.version", "pom.parent.version":
		if m.parent != nil {
			v = m.parent.version
		}
	case "project.parent.groupId", "parent.groupId", "pom.parent.groupId":
		if m.parent != nil {
			v = m.parent.group
		}
	case "project.parent.artifactId", "parent.artifactId", "pom.parent.artifactId":
		if m.parent != nil {
			v = m.parent.artifact
		}
	default:
		val, ok := m.props[name]
		return val, ok
	}
	return v, v != ""
}

// parsePom reads one pom.
func parsePom(src []byte) (*pomDoc, error) {
	src = bytes.TrimPrefix(src, []byte("\xef\xbb\xbf"))
	d := xml.NewDecoder(bytes.NewReader(src))
	d.CharsetReader = pomCharset
	doc := &pomDoc{props: map[string]string{}, profileProps: map[string]string{}}
	var (
		path     []string
		text     strings.Builder
		overlong bool
		cur      *pomDep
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
			if t.Name.Local == "dependency" {
				if kind := dependencyKind(path); kind != 0 {
					cur, curKind, curDepth = &pomDep{}, kind, len(path)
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
					doc.deps = append(doc.deps, *cur)
				} else {
					doc.managed = append(doc.managed, *cur)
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
// their dependencyManagement. A dependency of a plugin is none.
func dependencyKind(path []string) int {
	at := func(p ...string) bool { return slices.Equal(path, p) }
	switch {
	case at("project", "dependencies", "dependency"),
		at("project", "profiles", "profile", "dependencies", "dependency"):
		return dependencyDirect
	case at("project", "dependencyManagement", "dependencies", "dependency"),
		at("project", "profiles", "profile", "dependencyManagement", "dependencies", "dependency"):
		return dependencyManaged
	}
	return 0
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
// reads (the pom's coordinates, its parent, its properties), and says so.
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
	case len(path) == 3 && path[1] == "properties":
		doc.props[name] = value
		return true
	case len(path) == 5 && path[1] == "profiles" && path[2] == "profile" && path[3] == "properties":
		doc.profileProps[name] = value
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
