package dependency

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const fakeGroup = "org.example.invalid"

// dep writes a dependency of the fake group.
func dep(artifact, version string, more ...string) string {
	v := ""
	if version != "" {
		v = "<version>" + version + "</version>"
	}
	return "<dependency><groupId>" + fakeGroup + "</groupId><artifactId>" + artifact + "</artifactId>" + v + strings.Join(more, "") + "</dependency>"
}

// pom writes a pom of the fake group out of its parts.
func pom(parts ...string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
<modelVersion>4.0.0</modelVersion>` + strings.Join(parts, "\n") + "</project>"
}

func parentOf(artifact, version string, rel ...string) string {
	r := ""
	if len(rel) > 0 {
		r = "<relativePath>" + rel[0] + "</relativePath>"
	}
	return "<parent><groupId>" + fakeGroup + "</groupId><artifactId>" + artifact + "</artifactId><version>" + version + "</version>" + r + "</parent>"
}

func mvnPkgs(t *testing.T, file, src string, files map[string]string) ([]string, Summary, *tree) {
	t.Helper()
	tr := &tree{files: files}
	var s Summary
	pkgs, err := mavenPackages([]byte(src), file, tr.read, &s)
	if err != nil {
		t.Fatalf("%v:\n%s", err, src)
	}
	got := names(pkgs)
	slices.Sort(got)
	return got, s, tr
}

func g(artifact, version string) string { return fakeGroup + ":" + artifact + "@" + version }

func TestMavenPom(t *testing.T) {
	parent := pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-parent</artifactId><version>1.0.0</version><packaging>pom</packaging>",
		"<properties><managed.version>7.7.7</managed.version><fake.version>0.0.1</fake.version></properties>",
		"<dependencyManagement><dependencies>"+dep("fake-d", "4.0.0")+dep("fake-m", "${managed.version}")+"</dependencies></dependencyManagement>",
		"<dependencies>"+dep("fake-inherited", "8.0.0")+"</dependencies>")
	app := pom(parentOf("fake-parent", "1.0.0"), "<artifactId>fake-app</artifactId>",
		"<properties><fake.version>2.1.0</fake.version><fake.alias>${fake.version}</fake.alias><loop.a>${loop.b}</loop.a><loop.b>${loop.a}</loop.b></properties>",
		"<dependencyManagement><dependencies>"+dep("fake-own", "6.0.0")+dep("fake-bom", "3.0", "<type>pom</type><scope>import</scope>")+"</dependencies></dependencyManagement>",
		"<dependencies>",
		dep("fake-a", "1.2.3"),
		dep("fake-b", "${fake.version}"),
		dep("fake-c", "${fake.alias}"),
		dep("fake-d", ""),
		dep("fake-own", ""),
		dep("fake-m", ""),
		dep("fake-e", ""),
		dep("fake-f", "[1.0,2.0)"),
		dep("fake-g", "${undefined.property}"),
		dep("fake-h", "LATEST"),
		dep("fake-h2", "RELEASE"),
		dep("fake-i", "${project.version}"),
		dep("fake-i2", "${project.parent.version}"),
		dep("fake-j", "${loop.a}"),
		dep("fake-k", "1.0", "<scope>system</scope><systemPath>${basedir}/lib/k.jar</systemPath>"),
		dep("fake-l", "4.13", "<scope>test</scope>"),
		dep("fake-n", "${env.HOME}/${java.version}"),
		dep("fake-o", "1.0", "<type>test-jar</type><classifier>tests</classifier>"),
		dep("fake-p", "5.5", "<exclusions><exclusion><groupId>"+fakeGroup+"</groupId><artifactId>fake-x</artifactId><version>9.9</version></exclusion></exclusions>"),
		"</dependencies>",
		"<build><plugins><plugin><artifactId>fake-plugin</artifactId><dependencies>"+dep("fake-in-plugin", "9.9")+"</dependencies></plugin></plugins></build>",
		"<profiles><profile><id>p</id><properties><only.in.profile>5.0</only.in.profile><fake.version>9.9.9</fake.version></properties><dependencies>"+
			dep("fake-profile", "${only.in.profile}")+"</dependencies></profile></profiles>")
	want := []string{
		g("fake-a", "1.2.3"), g("fake-b", "2.1.0"), g("fake-c", "2.1.0"), g("fake-d", "4.0.0"), g("fake-i", "1.0.0"),
		g("fake-i2", "1.0.0"), g("fake-inherited", "8.0.0"), g("fake-l", "4.13"), g("fake-m", "7.7.7"),
		g("fake-o", "1.0"), g("fake-own", "6.0.0"), g("fake-p", "5.5"), g("fake-profile", "5.0"),
	}
	got, s, _ := mvnPkgs(t, "app/pom.xml", app, map[string]string{"pom.xml": parent})
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("packages = %v\nwant %v", got, want)
	}
	// Unresolved: e (no version anywhere), f (a range), g (no such property),
	// h and h2 (latest, release), j (a property of itself), n (the machine's).
	// Not from a repository: k (a file in the project).
	if s.Unresolved != 7 || s.NotRegistry != 1 {
		t.Errorf("unresolved %d, not_registry %d; want 7 and 1", s.Unresolved, s.NotRegistry)
	}
}

func TestMavenFormsOfAPom(t *testing.T) {
	for name, c := range map[string]struct {
		src   string
		files map[string]string
		want  []string
		unr   int
	}{
		"no namespace":              {`<project><dependencies>` + dep("fake-a", "1.0") + `</dependencies></project>`, nil, []string{g("fake-a", "1.0")}, 0},
		"no dependencies":           {`<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>`, nil, nil, 0},
		"a comment, CDATA":          {pom("<dependencies><!-- <dependency><artifactId>x</artifactId></dependency> -->" + dep("fake-a", "<![CDATA[1.0]]>") + "</dependencies>"), nil, []string{g("fake-a", "1.0")}, 0},
		"white space":               {pom("<dependencies>" + dep("fake-a", "\n   1.0\t\n") + "</dependencies>"), nil, []string{g("fake-a", "1.0")}, 0},
		"an entity":                 {pom("<properties><v>1&#46;0</v></properties><dependencies>" + dep("fake-a", "${v}") + "</dependencies>"), nil, []string{g("fake-a", "1.0")}, 0},
		"an iso-8859-1 file":        {"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<project><!-- \xe9 --><dependencies>" + dep("fake-a", "1.0") + "</dependencies></project>", nil, []string{g("fake-a", "1.0")}, 0},
		"a BOM":                     {"\xef\xbb\xbf" + pom("<dependencies>"+dep("fake-a", "1.0")+"</dependencies>"), nil, []string{g("fake-a", "1.0")}, 0},
		"project.groupId":           {pom("<groupId>" + fakeGroup + "</groupId><dependencies><dependency><groupId>${project.groupId}</groupId><artifactId>fake-a</artifactId><version>1.0</version></dependency></dependencies>"), nil, []string{g("fake-a", "1.0")}, 0},
		"the groupId of the parent": {pom(parentOf("fake-parent", "1.0"), "<dependencies><dependency><groupId>${parent.groupId}</groupId><artifactId>fake-a</artifactId><version>${parent.version}</version></dependency></dependencies>"), nil, []string{g("fake-a", "1.0")}, 1},
		"the version, old names":    {pom("<version>3.0</version><dependencies>" + dep("fake-a", "${version}") + dep("fake-b", "${pom.version}") + "</dependencies>"), nil, []string{g("fake-a", "3.0"), g("fake-b", "3.0")}, 0},
		"a CI-friendly version":     {pom("<version>${revision}</version><properties><revision>1.2.3-SNAPSHOT</revision></properties><dependencies>" + dep("fake-a", "${project.version}") + "</dependencies>"), nil, []string{g("fake-a", "1.2.3-SNAPSHOT")}, 0},
		"a coordinate out of shape": {pom("<dependencies><dependency><groupId>a b</groupId><artifactId>fake-a</artifactId><version>1.0</version></dependency>" +
			"<dependency><groupId>" + fakeGroup + "</groupId><artifactId>../x</artifactId><version>1.0</version></dependency>" +
			"<dependency><groupId>" + fakeGroup + "</groupId><artifactId>fake-b</artifactId><version>1.0 beta</version></dependency>" +
			"<dependency><groupId>" + fakeGroup + "</groupId><version>1.0</version></dependency></dependencies>"), nil, nil, 4},
		"a dependency of a profile in a profile":    {pom("<profiles><profile><dependencies>" + dep("fake-a", "1.0") + "</dependencies></profile></profiles>"), nil, []string{g("fake-a", "1.0")}, 0},
		"managed in a profile":                      {pom("<profiles><profile><dependencyManagement><dependencies>" + dep("fake-a", "2.0") + "</dependencies></dependencyManagement></profile></profiles><dependencies>" + dep("fake-a", "") + "</dependencies>"), nil, []string{g("fake-a", "2.0")}, 0},
		"a managed type":                            {pom("<dependencyManagement><dependencies>" + dep("fake-a", "2.0", "<type>pom</type>") + "</dependencies></dependencyManagement><dependencies>" + dep("fake-a", "") + "</dependencies>"), nil, nil, 1},
		"a version of a snapshot":                   {pom("<dependencies>" + dep("fake-a", "1.0-SNAPSHOT") + "</dependencies>"), nil, []string{g("fake-a", "1.0-SNAPSHOT")}, 0},
		"a property that is a number of properties": {pom("<properties><a>${b}.${c}</a><b>1</b><c>2</c></properties><dependencies>" + dep("fake-a", "${a}") + "</dependencies>"), nil, []string{g("fake-a", "1.2")}, 0},
		"a property of the property file":           {pom("<dependencies>" + dep("fake-a", "${a") + "</dependencies>"), nil, nil, 1},
	} {
		got, s, _ := mvnPkgs(t, "pom.xml", c.src, c.files)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
	}
}

func TestMavenParents(t *testing.T) {
	base := func(artifact, version string, more ...string) string {
		return pom(append([]string{"<groupId>" + fakeGroup + "</groupId><artifactId>" + artifact + "</artifactId><version>" + version + "</version>"}, more...)...)
	}
	child := func(rel ...string) string {
		return pom(parentOf("fake-parent", "1.0", rel...), "<dependencies>"+dep("fake-a", "${v}")+"</dependencies>")
	}
	parent := base("fake-parent", "1.0", "<properties><v>2.0</v></properties>")
	for name, c := range map[string]struct {
		file  string
		src   string
		files map[string]string
		want  []string
		unr   int
		asked []string
	}{
		"the default place":        {"app/pom.xml", child(), map[string]string{"pom.xml": parent}, []string{g("fake-a", "2.0")}, 0, []string{"pom.xml"}},
		"a place given":            {"app/pom.xml", child("../up/pom.xml"), map[string]string{"up/pom.xml": parent}, []string{g("fake-a", "2.0")}, 0, []string{"up/pom.xml"}},
		"a folder given":           {"app/pom.xml", child("../up"), map[string]string{"up/pom.xml": parent}, []string{g("fake-a", "2.0")}, 0, []string{"up/pom.xml"}},
		"the folder above":         {"app/pom.xml", child(".."), map[string]string{"pom.xml": parent}, []string{g("fake-a", "2.0")}, 0, []string{"pom.xml"}},
		"a place with a folder up": {"a/b/pom.xml", child("../../x/../pom.xml"), map[string]string{"pom.xml": parent}, []string{g("fake-a", "2.0")}, 0, []string{"pom.xml"}},
		"an empty place":           {"app/pom.xml", child(""), map[string]string{"pom.xml": parent}, nil, 2, nil},
		"not there":                {"app/pom.xml", child(), nil, nil, 2, []string{"pom.xml"}},
		"above the root":           {"pom.xml", child(), map[string]string{"../pom.xml": parent}, nil, 2, nil},
		"far above the root":       {"pom.xml", child("../../../etc/pom.xml"), map[string]string{"../../../etc/pom.xml": parent}, nil, 2, nil},
		"an absolute place":        {"pom.xml", child("/etc/pom.xml"), map[string]string{"/etc/pom.xml": parent}, nil, 2, nil},
		"another artifact":         {"app/pom.xml", child(), map[string]string{"pom.xml": base("fake-other", "1.0", "<properties><v>2.0</v></properties>")}, nil, 2, []string{"pom.xml"}},
		"another version":          {"app/pom.xml", child(), map[string]string{"pom.xml": base("fake-parent", "1.1", "<properties><v>2.0</v></properties>")}, nil, 2, []string{"pom.xml"}},
		"another group":            {"app/pom.xml", child(), map[string]string{"pom.xml": strings.Replace(parent, fakeGroup, "org.other.invalid", 1)}, nil, 2, []string{"pom.xml"}},
		"not a pom":                {"app/pom.xml", child(), map[string]string{"pom.xml": "<<<<<<< HEAD"}, nil, 2, []string{"pom.xml"}},
		"a parent of a parent": {"a/b/pom.xml", child("../pom.xml"), map[string]string{
			"a/pom.xml": pom(parentOf("fake-grand", "0.1", "../pom.xml"), "<artifactId>fake-parent</artifactId><version>1.0</version><groupId>"+fakeGroup+"</groupId>"),
			"pom.xml":   base("fake-grand", "0.1", "<properties><v>3.0</v></properties>")}, []string{g("fake-a", "3.0")}, 0, []string{"a/pom.xml", "pom.xml"}},
		"a loop": {"a/pom.xml", pom(parentOf("fake-b", "1.0", "../b/pom.xml"), "<artifactId>fake-a</artifactId><dependencies>"+dep("fake-x", "${v}")+"</dependencies>"), map[string]string{
			"b/pom.xml": pom(parentOf("fake-a", "1.0", "../a/pom.xml"), "<artifactId>fake-b</artifactId><version>1.0</version>")}, nil, 2, []string{"b/pom.xml"}},
	} {
		got, s, tr := mvnPkgs(t, c.file, c.src, c.files)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
		if !slices.Equal(tr.asked, c.asked) {
			t.Errorf("%s: asked for %v, want %v", name, tr.asked, c.asked)
		}
	}
}

// A chain of parents is followed to a limit, and no further.
func TestMavenParentChainLimit(t *testing.T) {
	files := map[string]string{}
	for i := range 40 {
		files[fmt.Sprintf("p%d/pom.xml", i)] = pom(parentOf(fmt.Sprintf("fake-%d", i+1), "1.0", fmt.Sprintf("../p%d/pom.xml", i+1)),
			fmt.Sprintf("<artifactId>fake-%d</artifactId><version>1.0</version><groupId>%s</groupId>", i, fakeGroup))
	}
	_, s, tr := mvnPkgs(t, "p0/pom.xml", files["p0/pom.xml"], files)
	if len(tr.asked) != maxMavenParents || s.Unresolved != 1 {
		t.Errorf("asked %d, unresolved %d; want %d and 1", len(tr.asked), s.Unresolved, maxMavenParents)
	}
}

// What the file is made of is the file's business, never the engine's.
func TestMavenRefused(t *testing.T) {
	deep := strings.Repeat("<a>", maxMavenDepth+1) + strings.Repeat("</a>", maxMavenDepth+1)
	bomb := `<?xml version="1.0"?><!DOCTYPE project [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><project><version>&c;</version></project>`
	for name, src := range map[string]string{
		"empty":                   "",
		"not XML":                 "fake-hostile-name",
		"a conflict":              "<<<<<<< HEAD\n<project/>\n=======\n",
		"not closed":              `<project><dependencies>`,
		"another root":            `<fake-hostile-name/>`,
		"two roots":               `<project/><project/>`,
		"text before the root":    `x<project/>`,
		"a DOCTYPE":               `<!DOCTYPE project><project/>`,
		"entities expanding":      bomb,
		"an external entity":      `<?xml version="1.0"?><!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project><version>&xxe;</version></project>`,
		"an undefined entity":     `<project><version>&xxe;</version></project>`,
		"a parameter entity":      `<!DOCTYPE project [<!ENTITY % p SYSTEM "http://example.invalid/x.dtd"> %p;]><project/>`,
		"a character set":         `<?xml version="1.0" encoding="UTF-16"?><project/>`,
		"a character set unknown": `<?xml version="1.0" encoding="fake-hostile-name"?><project/>`,
		"too deep":                `<project>` + deep + `</project>`,
		"a long version":          `<project><version>` + strings.Repeat("1", 1<<13) + `</version></project>`,
		"a long property":         `<project><properties><a>` + strings.Repeat("1", 1<<13) + `</a></properties></project>`,
		"a long group":            `<project><dependencies><dependency><groupId>` + strings.Repeat("a", 1<<13) + `</groupId></dependency></dependencies></project>`,
		"a control character":     "<project><version>1.0\x1b[31m</version></project>",
		"invalid UTF-8":           "<project><version>\xff</version></project>",
	} {
		var s Summary
		pkgs, err := mavenPackages([]byte(src), "pom.xml", nil, &s)
		if err != errMaven || pkgs != nil {
			t.Errorf("%s: %v, %v", name, names(pkgs), err)
		}
	}
}

// Properties that name each other, many times over, must not grow without
// limit: the value is not resolved, and the dependency is counted.
func TestMavenPropertyBomb(t *testing.T) {
	var props strings.Builder
	props.WriteString("<z0>1</z0>")
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&props, "<z%d>${z%d}${z%d}</z%d>", i, i-1, i-1, i)
	}
	src := pom("<properties>" + props.String() + "</properties><dependencies>" + dep("fake-a", "${z40}") + dep("fake-b", "1.0") + "</dependencies>")
	got, s, _ := mvnPkgs(t, "pom.xml", src, nil)
	if !slices.Equal(got, []string{g("fake-b", "1.0")}) || s.Unresolved != 1 {
		t.Errorf("%v, %d unresolved", got, s.Unresolved)
	}
	// A chain of properties longer than the limit.
	var chain strings.Builder
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&chain, "<c%d>${c%d}</c%d>", i, i+1, i)
	}
	chain.WriteString("<c40>1.0</c40>")
	src = pom("<properties>" + chain.String() + "</properties><dependencies>" + dep("fake-a", "${c0}") + dep("fake-b", "${c35}") + "</dependencies>")
	got, s, _ = mvnPkgs(t, "pom.xml", src, nil)
	if !slices.Equal(got, []string{g("fake-b", "1.0")}) || s.Unresolved != 1 {
		t.Errorf("a chain: %v, %d unresolved", got, s.Unresolved)
	}
}

// Properties that expand to nothing never make a value long, so the size of
// the value does not stop them: the number of replacements does.
func TestMavenEmptyPropertyBomb(t *testing.T) {
	var props strings.Builder
	props.WriteString("<e0></e0>")
	for i := 1; i <= 8; i++ {
		fmt.Fprintf(&props, "<e%d>%s</e%d>", i, strings.Repeat(fmt.Sprintf("${e%d}", i-1), 50), i)
	}
	src := pom("<properties>" + props.String() + "</properties><dependencies>" + dep("fake-a", "1.${e8}") + dep("fake-b", "1.0") + "</dependencies>")
	got, s, _ := mvnPkgs(t, "pom.xml", src, nil)
	if !slices.Equal(got, []string{g("fake-b", "1.0")}) || s.Unresolved != 1 {
		t.Errorf("%v, %d unresolved", got, s.Unresolved)
	}
}

// A value that grows past the limit is not resolved, though no one property
// is over its own: the limit is on what is built, and without it a pom of
// many dependencies could make cops build a megabyte for each.
func TestMavenValueSizeIsLimited(t *testing.T) {
	big := strings.Repeat("a", maxMavenValue/2+1)
	m := newMavenModel([]*pomDoc{{props: map[string]string{"big": big}}})
	if v, ok := m.expand("${big}"); !ok || v != big {
		t.Errorf("one property of %d bytes: %d bytes, %v", len(big), len(v), ok)
	}
	if v, ok := m.expand("${big}${big}"); ok {
		t.Errorf("two of them gave %d bytes", len(v))
	}
}

func FuzzMavenPackages(f *testing.F) {
	f.Add([]byte(pom(parentOf("fake-parent", "1.0"), "<properties><v>1</v></properties><dependencies>"+dep("fake-a", "${v}")+dep("fake-b", "")+"</dependencies>")))
	f.Add([]byte(`<!DOCTYPE project [<!ENTITY a "x">]><project><version>&a;</version></project>`))
	f.Fuzz(func(t *testing.T, src []byte) {
		tr := &tree{files: map[string]string{"pom.xml": string(src), "a/pom.xml": string(src)}}
		var s Summary
		pkgs, err := mavenPackages(src, "a/b/pom.xml", tr.read, &s)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			group, artifact, ok := strings.Cut(p.Name, ":")
			if _, err := parseVersionIn(ecosystemMaven, p.Version); err != nil || !ok || !mavenCoordinate(group) || !mavenCoordinate(artifact) ||
				p.Ecosystem != ecosystemMaven || !strings.HasPrefix(p.PURL, "pkg:maven/") {
				t.Fatalf("out of shape: %+v", p)
			}
		}
		for _, a := range tr.asked {
			if a == ".." || strings.HasPrefix(a, "../") || strings.HasPrefix(a, "/") || strings.Contains(a, "\\") {
				t.Fatalf("asked for %q", a)
			}
		}
	})
}
