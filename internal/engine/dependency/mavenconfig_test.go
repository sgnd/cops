package dependency

import (
	"slices"
	"strings"
	"testing"
)

// kind says what the tree holds at rel: a file, or a folder when a file is
// below it.
func (tr *tree) kind(rel string) fileKind {
	if _, ok := tr.files[rel]; ok {
		return kindFile
	}
	for f := range tr.files {
		if strings.HasPrefix(f, rel+"/") {
			return kindDir
		}
	}
	return kindNone
}

// mvnTree reads the pom at file of files, with the folders of the tree.
func mvnTree(t *testing.T, file string, files map[string]string) ([]string, Summary) {
	t.Helper()
	tr := &tree{files: files}
	sib := newSiblings(tr.read)
	sib.kind = tr.kind
	var s Summary
	pkgs, err := mavenPackages([]byte(files[file]), file, sib, &s)
	if err != nil {
		t.Fatalf("%v:\n%s", err, files[file])
	}
	got := names(pkgs)
	slices.Sort(got)
	return got, s
}

// fakeXPom sets fake.version to 2.0 and takes it as the version of fake-x.
var fakeXPom = pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-app</artifactId><version>3.0</version>",
	"<properties><fake.version>2.0</fake.version><other>5.0</other></properties>",
	"<dependencies>"+dep("fake-x", "${fake.version}")+"</dependencies>")

// Maven 3.9.9 (MavenCli.cli) reads <project dir>/.mvn/maven.config into the
// command line, and its -D are user properties, which the interpolator asks
// before the pom's (AbstractStringBasedModelInterpolator.createValueSources).
func TestMavenConfigDefinesWin(t *testing.T) {
	for name, tc := range map[string]struct {
		config     string
		want       []string
		unresolved int
	}{
		"-D":                         {"-Dfake.version=1.0\n", []string{g("fake-x", "1.0")}, 0},
		"--define=":                  {"--define=fake.version=1.0\n", []string{g("fake-x", "1.0")}, 0},
		"--define and a value":       {"--define\nfake.version=1.0\n", []string{g("fake-x", "1.0")}, 0},
		"-D and a value":             {"-D\nfake.version=1.0\n", []string{g("fake-x", "1.0")}, 0},
		"-D with no value is true":   {"-Dfake.version\n", []string{g("fake-x", "true")}, 0},
		"the last of two wins":       {"-Dfake.version=1.0\n-Dfake.version=1.5\n", []string{g("fake-x", "1.5")}, 0},
		"comments and empty lines":   {"# -Dfake.version=9.9\n\n-Dfake.version=1.0\r\n", []string{g("fake-x", "1.0")}, 0},
		"another property":           {"-Dother=1.0\n", []string{g("fake-x", "2.0")}, 0},
		"options with no effect":     {"-B\n-T\n1C\n--fail-at-end\n-ntp\n-Dfake.version=1.0\n", []string{g("fake-x", "1.0")}, 0},
		"a value after a space":      {"-T 1C\n-Dfake.version=1.0\n", []string{g("fake-x", "1.0")}, 0},
		"a profile changes nothing":  {"-Pfake-p\n--activate-profiles\nfake-q\n", []string{g("fake-x", "2.0")}, 0},
		"no file is the pom's value": {"", []string{g("fake-x", "2.0")}, 0},
		// Maven 3.8 splits the file at white space, 3.9 takes each line
		// whole: the two read this line apart.
		"two on one line":                {"-Dfake.version=1.0 -Dother=1\n", nil, 1},
		"a space at the end":             {"-Dfake.version=1.0 \n", nil, 1},
		"a -D after a space":             {"-T 1C -Dfake.version=1.0\n", nil, 1},
		"a pom property in -D":           {"-Dfake.version=${other}\n", nil, 1},
		"-D before an option":            {"-D\n-B\n", nil, 2},
		"project.version is the model's": {"-Dproject.version=9.9\n", []string{g("fake-p", "3.0"), g("fake-x", "2.0")}, 0},
		"quotes":                         {"-Dfake.version=\"1.0\"\n", nil, 2},
		"a property in -D":               {"-Dfake.version=${env.FAKE}\n", nil, 1},
		"a settings file":                {"-s\nfake-settings.xml\n", nil, 2},
		"--settings=":                    {"--settings=fake-settings.xml\n", nil, 2},
		"global settings":                {"-gs\nfake-settings.xml\n", nil, 2},
		"another pom":                    {"-f\nfake.xml\n", nil, 2},
		"an unknown option":              {"-Zfake\n", nil, 2},
		"a goal":                         {"clean\n", nil, 2},
		"-D at the end":                  {"-D\n", nil, 2},
		"not UTF-8":                      {"-Dfake.version=1.0\n# \xff\n", nil, 2},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"pom.xml": fakeXPom}
			if name == "project.version is the model's" {
				files["pom.xml"] = strings.Replace(fakeXPom, "</dependencies>", dep("fake-p", "${project.version}")+"</dependencies>", 1)
			}
			if tc.config != "" {
				files[".mvn/maven.config"] = tc.config
			}
			got, s := mvnTree(t, "pom.xml", files)
			if !slices.Equal(got, tc.want) || s.Unresolved != tc.unresolved {
				t.Errorf("%q: %v, %d unresolved; want %v, %d", tc.config, got, s.Unresolved, tc.want, tc.unresolved)
			}
		})
	}
}

// A -D gives ${revision} in the version of the project too.
func TestMavenConfigDefinesTheProjectVersion(t *testing.T) {
	files := map[string]string{
		"pom.xml": pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-app</artifactId><version>${revision}</version>",
			"<properties><revision>0.1</revision></properties>",
			"<dependencies>"+dep("fake-x", "${project.version}")+"</dependencies>"),
		".mvn/maven.config": "-Drevision=1.2\n",
	}
	if got, s := mvnTree(t, "pom.xml", files); !slices.Equal(got, []string{g("fake-x", "1.2")}) || s.Unresolved != 0 {
		t.Errorf("%v, %d unresolved; want fake-x@1.2", got, s.Unresolved)
	}
}

// The project folder is the nearest folder with a .mvn folder above the one
// mvn starts in (the mvn script, find_maven_basedir), and mvn starts in a
// folder with a pom: the pom's own, or one above it that builds it as a
// module. Each such folder may be the one.
func TestMavenConfigOfTheProjectFolder(t *testing.T) {
	mod := pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-mod</artifactId><version>3.0</version>",
		"<properties><fake.version>2.0</fake.version></properties>",
		"<dependencies>"+dep("fake-x", "${fake.version}")+"</dependencies>")
	root := pom("<groupId>" + fakeGroup + "</groupId><artifactId>fake-root</artifactId><version>3.0</version><packaging>pom</packaging>")
	for name, tc := range map[string]struct {
		files      map[string]string
		want       []string
		unresolved int
	}{
		"the root's, the only one": {map[string]string{".mvn/maven.config": "-Dfake.version=1.0\n"}, []string{g("fake-x", "1.0")}, 0},
		"the root's, no root pom":  {map[string]string{".mvn/maven.config": "-Dfake.version=1.0\n", "pom.xml": ""}, []string{g("fake-x", "1.0")}, 0},
		"the module's own, no root pom": {map[string]string{"mod/.mvn/maven.config": "-Dfake.version=1.0\n", "pom.xml": ""},
			[]string{g("fake-x", "1.0")}, 0},
		// From the root, no .mvn is found, so no file is read.
		"the module's own, a root pom": {map[string]string{"mod/.mvn/maven.config": "-Dfake.version=1.0\n", "pom.xml": root}, nil, 1},
		// A .mvn folder ends the search even with no maven.config in it.
		"a nearer .mvn, no root pom": {map[string]string{"mod/.mvn/wrapper/x.properties": "", ".mvn/maven.config": "-Dfake.version=1.0\n", "pom.xml": ""},
			[]string{g("fake-x", "2.0")}, 0},
		"a nearer .mvn, a root pom": {map[string]string{"mod/.mvn/wrapper/x.properties": "", ".mvn/maven.config": "-Dfake.version=1.0\n", "pom.xml": root},
			nil, 1},
		"both say the same": {map[string]string{"mod/.mvn/maven.config": "-Dfake.version=1.0\n", ".mvn/maven.config": "-B\n-Dfake.version=1.0\n", "pom.xml": root},
			[]string{g("fake-x", "1.0")}, 0},
		"the two say apart": {map[string]string{"mod/.mvn/maven.config": "-Dfake.version=1.0\n", ".mvn/maven.config": "-Dfake.version=1.5\n", "pom.xml": root},
			nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"mod/pom.xml": mod}
			for k, v := range tc.files {
				if v != "" || k != "pom.xml" {
					files[k] = v
				}
			}
			got, s := mvnTree(t, "mod/pom.xml", files)
			if !slices.Equal(got, tc.want) || s.Unresolved != tc.unresolved {
				t.Errorf("%v, %d unresolved; want %v, %d", got, s.Unresolved, tc.want, tc.unresolved)
			}
		})
	}
}

// .mvn/extensions.xml loads code into Maven that may read the pom in its own
// way: what the pom says is reported, and counted as not sure.
func TestMavenExtensionsAreUnresolved(t *testing.T) {
	files := map[string]string{"pom.xml": fakeXPom, ".mvn/extensions.xml": "<extensions/>"}
	if got, s := mvnTree(t, "pom.xml", files); !slices.Equal(got, []string{g("fake-x", "2.0")}) || s.Unresolved != 1 {
		t.Errorf("%v, %d unresolved; want fake-x@2.0 and 1", got, s.Unresolved)
	}
}

// The mvn script passes .mvn/jvm.config to java, so a -D there is a system
// property. Those come after the pom's properties and before the model's
// fields named with no prefix (${version}), so they change only those.
func TestMavenJVMConfig(t *testing.T) {
	bare := pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-app</artifactId><version>3.0</version>",
		"<properties><fake.version>2.0</fake.version></properties>",
		"<dependencies>"+dep("fake-x", "${fake.version}")+dep("fake-y", "${version}")+"</dependencies>")
	withProp := strings.Replace(bare, "<fake.version>2.0</fake.version>", "<fake.version>2.0</fake.version><version>4.0</version>", 1)
	for name, tc := range map[string]struct {
		pom        string
		files      map[string]string
		want       []string
		unresolved int
	}{
		"no config":           {bare, nil, []string{g("fake-x", "2.0"), g("fake-y", "3.0")}, 0},
		"a jvm.config":        {bare, map[string]string{".mvn/jvm.config": "-Dfake.version=9.0\n"}, []string{g("fake-x", "2.0")}, 1},
		"a pom property wins": {withProp, nil, []string{g("fake-x", "2.0"), g("fake-y", "4.0")}, 0},
		"and over jvm.config": {withProp, map[string]string{".mvn/jvm.config": "-Dversion=9.0\n"}, []string{g("fake-x", "2.0"), g("fake-y", "4.0")}, 0},
		"a -D wins over both": {withProp, map[string]string{".mvn/maven.config": "-Dversion=5.0\n"}, []string{g("fake-x", "2.0"), g("fake-y", "5.0")}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"pom.xml": tc.pom}
			for k, v := range tc.files {
				files[k] = v
			}
			got, s := mvnTree(t, "pom.xml", files)
			if !slices.Equal(got, tc.want) || s.Unresolved != tc.unresolved {
				t.Errorf("%v, %d unresolved; want %v, %d", got, s.Unresolved, tc.want, tc.unresolved)
			}
		})
	}
}

// Whatever a maven.config holds, the engine keeps only property names and
// values of the shape it takes, and one -D line of that shape is read as it
// is written, unless it holds a quote, which leaves nothing known.
func FuzzMavenConfig(f *testing.F) {
	for _, s := range []string{"-Dfake.version=1.0\n", "-D\nfake=1\n-T 1C\n", "--define=a=b -Dc=d\n# x\r\n", "-s\nx.xml\n", "\"-Dx=1\"\n", "clean\n"} {
		f.Add([]byte(s), "fake.version", "1.0")
	}
	f.Add([]byte("-D00!"), "0", `"`)
	f.Fuzz(func(t *testing.T, src []byte, name, value string) {
		u := parseMavenConfig(src)
		for n, v := range u.props {
			if !mavenPropertyName.MatchString(n) || !mavenPlainValue(v) || u.unknown[n] {
				t.Fatalf("%q: kept %q = %q", src, n, v)
			}
		}
		if !mavenPropertyName.MatchString(name) || !mavenPlainValue(value) {
			return
		}
		u = parseMavenConfig([]byte("-D" + name + "=" + value + "\n"))
		v, set, known := u.value(name)
		if strings.Contains(value, `"`) {
			if known {
				t.Fatalf("-D%s=%s: known, though it holds a quote", name, value)
			}
			return
		}
		if !known || !set || v != value {
			t.Fatalf("-D%s=%s: %q, %v, %v", name, value, v, set, known)
		}
	})
}
