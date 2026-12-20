package dependency

import (
	"path"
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
	for f := range files {
		if path.Base(f) == "pom.xml" {
			sib.pomFiles = append(sib.pomFiles, f)
		}
	}
	slices.Sort(sib.pomFiles)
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

// aggregator writes a pom that builds the folders or files of modules, in
// its own <modules> or in a profile's when profile is set.
func aggregator(artifact string, profile bool, modules ...string) string {
	list := "<modules>"
	for _, m := range modules {
		list += "<module>" + m + "</module>"
	}
	list += "</modules>"
	if profile {
		list = "<profiles><profile><id>fake-p</id>" + list + "</profile></profiles>"
	}
	return pom("<groupId>"+fakeGroup+"</groupId><artifactId>"+artifact+"</artifactId><version>3.0</version><packaging>pom</packaging>", list)
}

// mvn may start in the folder of any pom that builds the pom as a module, in
// any profile and through other poms that build that one, and in the folder
// of each of its parents: the .mvn of each such start counts. A pom whose
// modules the engine cannot place may build any pom, so its .mvn counts for
// every pom. Where two of them read a property the pom uses apart, it is not
// known.
func TestMavenConfigOfEveryFolderMvnMayStartIn(t *testing.T) {
	conflict := map[string]string{"build/.mvn/maven.config": "-Dfake.version=1.0\n"}
	for name, tc := range map[string]struct {
		files      map[string]string
		want       []string
		unresolved int
	}{
		"a sister that builds it":        {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../app")}, nil, 1},
		"in a profile":                   {map[string]string{"build/pom.xml": aggregator("fake-build", true, "../app")}, nil, 1},
		"by its file":                    {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../app/pom.xml")}, nil, 1},
		"through another":                {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../mid"), "mid/pom.xml": aggregator("fake-mid", false, "../app")}, nil, 1},
		"its parent":                     {map[string]string{"build/pom.xml": aggregator("fake-build", false), "app/pom.xml": strings.Replace(fakeXPom, "<groupId>", parentOf("fake-build", "3.0", "../build/pom.xml")+"<groupId>", 1)}, nil, 1},
		"modules it cannot place":        {map[string]string{"build/pom.xml": aggregator("fake-build", false, "${fake.dir}")}, nil, 1},
		"a module out of the root":       {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../../fake-root/app")}, nil, 1},
		"a module that is another file":  {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../app/fake-other.xml"), "app/fake-other.xml": fakeXPom}, nil, 1},
		"an aggregator that is not read": {map[string]string{"build/pom.xml": "<project><modules></project>"}, nil, 1},
		"a sister that builds another":   {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../other"), "other/pom.xml": fakeXPom}, []string{g("fake-x", "2.0")}, 0},
		"a module that is not there":     {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../none")}, []string{g("fake-x", "2.0")}, 0},
		"one that sets another property": {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../app"), "build/.mvn/maven.config": "-Dunused=1.0\n"}, []string{g("fake-x", "2.0")}, 0},
		"both say the same":              {map[string]string{"build/pom.xml": aggregator("fake-build", false, "../app"), "app/.mvn/maven.config": "-Dfake.version=1.0\n"}, []string{g("fake-x", "1.0")}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"app/pom.xml": fakeXPom}
			for k, v := range conflict {
				files[k] = v
			}
			for k, v := range tc.files {
				files[k] = v
			}
			got, s := mvnTree(t, "app/pom.xml", files)
			if !slices.Equal(got, tc.want) || s.Unresolved != tc.unresolved {
				t.Errorf("%v, %d unresolved; want %v, %d", got, s.Unresolved, tc.want, tc.unresolved)
			}
		})
	}
}

// The mvn script asks [ -d .mvn ], so a .mvn that is a file is passed over
// and the search goes on up; mvn.cmd asks IF EXIST, which a file passes, and
// stops there. Where the two read a pom apart, and where the engine cannot
// look into a .mvn, no property is known.
func TestMavenConfigWhereMvnAndMvnCmdDiffer(t *testing.T) {
	files := map[string]string{"app/pom.xml": fakeXPom, "app/.mvn": "", ".mvn/maven.config": "-Dfake.version=1.0\n"}
	if got, s := mvnTree(t, "app/pom.xml", files); got != nil || s.Unresolved != 2 {
		t.Errorf("a .mvn that is a file: %v, %d unresolved; want nothing and 2", got, s.Unresolved)
	}
	delete(files, "app/.mvn")
	if got, s := mvnTree(t, "app/pom.xml", files); !slices.Equal(got, []string{g("fake-x", "1.0")}) || s.Unresolved != 0 {
		t.Errorf("no .mvn in app: %v, %d unresolved; want fake-x@1.0 and 0", got, s.Unresolved)
	}
}

// -Dchangelist= sets the property to the empty string (populateProperties
// keeps what follows "="), Maven's own idiom for ${revision}${changelist}.
func TestMavenConfigEmptyValue(t *testing.T) {
	files := map[string]string{
		"pom.xml": pom("<groupId>"+fakeGroup+"</groupId><artifactId>fake-app</artifactId><version>${revision}${changelist}</version>",
			"<properties><revision>0.1</revision><changelist>-SNAPSHOT</changelist></properties>",
			"<dependencies>"+dep("fake-x", "${project.version}")+"</dependencies>"),
		".mvn/maven.config": "-Drevision=1.2\n-Dchangelist=\n",
	}
	if got, s := mvnTree(t, "pom.xml", files); !slices.Equal(got, []string{g("fake-x", "1.2")}) || s.Unresolved != 0 {
		t.Errorf("%v, %d unresolved; want fake-x@1.2", got, s.Unresolved)
	}
}

// The Maven wrapper runs the Maven its distributionUrl names. The engine
// reads poms as Maven 3.8 and 3.9 read them, so a wrapper of any other
// Maven, or one whose Maven the engine cannot tell, leaves nothing known. Any
// wrapper at or above a folder mvn may start in counts: mvnw finds its
// properties beside itself, which may be above the nearest .mvn.
func TestMavenWrapperNamesTheMaven(t *testing.T) {
	url := func(host, v string) string {
		return "distributionUrl=https://" + host + "/maven2/org/apache/maven/apache-maven/" + v + "/apache-maven-" + v + "-bin.zip\n"
	}
	for name, tc := range map[string]struct {
		at, props string
		complete  bool
	}{
		"3.9.9":                {".mvn", "wrapperVersion=3.3.2\n" + url("repo.example.invalid", "3.9.9"), true},
		"3.8.8, escaped colon": {".mvn", `distributionUrl=https\://repo.example.invalid/maven2/org/apache/maven/apache-maven/3.8.8/apache-maven-3.8.8-bin.zip` + "\n", true},
		"a mirror of 3.9.6":    {".mvn", url("repo.example.invalid/nexus/repository", "3.9.6"), true},
		"a tar.gz":             {".mvn", "distributionUrl = https://repo.example.invalid/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.tar.gz\n", true},
		"maven 4":              {".mvn", url("repo.example.invalid", "4.0.0"), false},
		"maven 3.6":            {".mvn", url("repo.example.invalid", "3.6.3"), false},
		"two versions":         {".mvn", "distributionUrl=https://repo.example.invalid/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-4.0.0-bin.zip\n", false},
		"another file":         {".mvn", "distributionUrl=https://repo.example.invalid/fake-maven.zip\n", false},
		"the last wins":        {".mvn", url("repo.example.invalid", "3.9.9") + url("repo.example.invalid", "4.0.0"), false},
		// java.util.Properties joins the last line to fake's value, the
		// mvnw script does not: the two run another Maven.
		"a line that goes on":   {".mvn", url("repo.example.invalid", "4.0.0") + "fake=a\\\n" + url("repo.example.invalid", "3.9.9"), false},
		"another form":          {".mvn", "distributionUrl https://repo.example.invalid/fake-maven.zip\n", false},
		"no url":                {".mvn", "wrapperVersion=3.3.2\n", true},
		"above the nearer .mvn": {"../.mvn", url("repo.example.invalid", "4.0.0"), false},
		// Properties.load drops a backslash before any other character, so
		// the URL mvnw uses is not the one that is written.
		"a backslash in the path": {".mvn", `distributionUrl=https://repo.example.invalid/mirror\x/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip` + "\n", false},
		"a backslash in the host": {".mvn", `distributionUrl=https://repo\.example.invalid/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip` + "\n", false},
		"an escaped equals sign":  {".mvn", `distributionUrl=https://repo.example.invalid/mirror\=x/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip` + "\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"app/pom.xml": fakeXPom, "app/.mvn/maven.config": "-B\n"}
			at := "app/.mvn"
			if tc.at == "../.mvn" {
				at = ".mvn"
			}
			files[at+"/wrapper/maven-wrapper.properties"] = tc.props
			got, s := mvnTree(t, "app/pom.xml", files)
			if complete := slices.Equal(got, []string{g("fake-x", "2.0")}) && s.Unresolved == 0; complete != tc.complete {
				t.Errorf("%q: %v, %d unresolved; want complete %v", tc.props, got, s.Unresolved, tc.complete)
			}
		})
	}
}

// The ordinary layout: a root pom that builds its modules, with the .mvn and
// the wrapper beside it. Every start finds the same .mvn, so the -D is known.
func TestMavenConfigOfAnOrdinaryMultiModuleProject(t *testing.T) {
	files := map[string]string{
		"pom.xml":                               aggregator("fake-root", false, "app", "lib"),
		"app/pom.xml":                           fakeXPom,
		"lib/pom.xml":                           pom("<groupId>" + fakeGroup + "</groupId><artifactId>fake-lib</artifactId><version>3.0</version>"),
		".mvn/maven.config":                     "-B\n-Dfake.version=1.0\n",
		".mvn/wrapper/maven-wrapper.properties": "distributionUrl=https://repo.example.invalid/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\n",
	}
	if got, s := mvnTree(t, "app/pom.xml", files); !slices.Equal(got, []string{g("fake-x", "1.0")}) || s.Unresolved != 0 {
		t.Errorf("%v, %d unresolved; want fake-x@1.0 and 0", got, s.Unresolved)
	}
}

// Whatever a maven-wrapper.properties holds, reading it does not fail, and a
// distributionUrl of no Maven the engine reads, at the end, leaves it not
// known: the last one wins.
func FuzzMavenWrapper(f *testing.F) {
	for _, s := range []string{"distributionUrl=https://repo.example.invalid/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\n",
		`distributionUrl=https\://repo1.example.invalid/maven2/org/apache/maven/apache-maven/3.8.8/apache-maven-3.8.8-bin.tar.gz`, "wrapperVersion=3.3.2\n", "a=b\\\n", "# x\n! y\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		known := mavenWrapperKnown(src)
		after := append(slices.Clone(src), "\ndistributionUrl=https://repo.example.invalid/fake-maven.zip\n"...)
		if known && mavenWrapperKnown(after) {
			t.Fatalf("%q: known with another Maven named last", src)
		}
	})
}
