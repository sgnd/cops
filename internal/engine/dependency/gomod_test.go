package dependency

import (
	"slices"
	"strings"
	"testing"
)

const fakeGoMod = `module example.invalid/fake/app

go 1.22

require example.invalid/fake/direct v1.2.3

require (
	example.invalid/fake/indirect v0.0.0-20200101000000-aaaaaaaaaaaa // indirect
	"example.invalid/fake/quoted" v2.0.0+incompatible
	example.invalid/fake/replaced v1.0.0
	example.invalid/fake/local v1.0.0 // a comment
	example.invalid/fake/pinned v1.1.0
)

replace example.invalid/fake/replaced => example.invalid/fake/fork v1.0.1
replace example.invalid/fake/local => ../fake-local
replace (
	example.invalid/fake/pinned v1.0.0 => example.invalid/fake/other v9.0.0
	example.invalid/fake/pinned v1.1.0 => example.invalid/fake/pinned v1.1.1
)

exclude example.invalid/fake/direct v1.0.0
retract v0.1.0
toolchain go1.22.1
`

func goPkgs(t *testing.T, mod, sum string) ([]Package, Summary) {
	t.Helper()
	mf, err := parseGoMod([]byte(mod))
	if err != nil {
		t.Fatalf("parseGoMod: %v", err)
	}
	s, err := parseGoSum([]byte(sum))
	if err != nil {
		t.Fatalf("parseGoSum: %v", err)
	}
	var sm Summary
	return goPackages(mf, s, "go.mod", &sm), sm
}

func names(pkgs []Package) []string {
	var out []string
	for _, p := range pkgs {
		out = append(out, p.Name+"@"+p.Version)
	}
	return out
}

func TestGoModRequiresAndReplaces(t *testing.T) {
	pkgs, sum := goPkgs(t, fakeGoMod, "")
	want := []string{
		"example.invalid/fake/direct@v1.2.3",
		"example.invalid/fake/indirect@v0.0.0-20200101000000-aaaaaaaaaaaa",
		"example.invalid/fake/quoted@v2.0.0+incompatible",
		"example.invalid/fake/fork@v1.0.1",
		"example.invalid/fake/pinned@v1.1.1", // the exact-version replace wins
	}
	if got := names(pkgs); !slices.Equal(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}
	if sum.NotRegistry != 1 {
		t.Errorf("not_registry = %d, want 1 (the folder replace)", sum.NotRegistry)
	}
	if pkgs[0].Indirect || !pkgs[1].Indirect {
		t.Errorf("indirect = %v, %v; want false, true", pkgs[0].Indirect, pkgs[1].Indirect)
	}
	if pkgs[2].PURL != "pkg:golang/example.invalid/fake/quoted@v2.0.0%2Bincompatible" {
		t.Errorf("purl = %s", pkgs[2].PURL)
	}
}

// Before Go 1.17 go.mod does not list every module of the build: go.sum
// adds the others, each at its highest version, and the lines for a
// go.mod file alone are not modules of the build.
func TestGoSumForOldGoLines(t *testing.T) {
	mod := "module example.invalid/fake/app\ngo 1.16\nrequire example.invalid/fake/direct v1.2.3\n"
	sum := `example.invalid/fake/direct v1.2.3 h1:fake=
example.invalid/fake/direct v1.3.0 h1:fake=
example.invalid/fake/direct v1.1.0 h1:fake=
example.invalid/fake/direct v1.2.3/go.mod h1:fake=
example.invalid/fake/deep v1.0.0 h1:fake=
example.invalid/fake/deep v1.10.0 h1:fake=
example.invalid/fake/deep v1.9.0 h1:fake=
example.invalid/fake/modonly v3.0.0/go.mod h1:fake=
`
	pkgs, _ := goPkgs(t, mod, sum)
	// go.mod's version is kept, and every version go.sum holds is checked
	// too: a line go.sum keeps but the build does not use can only add a
	// finding, never hide one.
	want := []string{
		"example.invalid/fake/direct@v1.2.3", "example.invalid/fake/direct@v1.1.0", "example.invalid/fake/direct@v1.3.0",
		"example.invalid/fake/deep@v1.0.0", "example.invalid/fake/deep@v1.9.0", "example.invalid/fake/deep@v1.10.0",
	}
	if got := names(pkgs); !slices.Equal(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}
	// From 1.17 on, go.sum is not read.
	pkgs, _ = goPkgs(t, "go 1.17\nrequire example.invalid/fake/direct v1.2.3\n", sum)
	if len(pkgs) != 1 {
		t.Errorf("go 1.17 read go.sum: %v", names(pkgs))
	}
}

func TestGoModRefused(t *testing.T) {
	for name, src := range map[string]string{
		"open block":           "require (\n\texample.invalid/fake/a v1.0.0\n",
		"stray paren":          "require example.invalid/fake/a v1.0.0 )\n",
		"no version":           "require example.invalid/fake/a\n",
		"three args":           "require example.invalid/fake/a v1.0.0 v2.0.0\n",
		"version without v":    "require example.invalid/fake/a 1.0.0\n",
		"version a range":      "require example.invalid/fake/a >=v1.0.0\n",
		"path traversal":       "require ../../etc/passwd v1.0.0\n",
		"absolute path":        "require /etc/passwd v1.0.0\n",
		"dot element":          "require example.invalid/./a v1.0.0\n",
		"control character":    "require \"example.invalid/fake/a\\x1b[31m\" v1.0.0\n",
		"newline in quotes":    "require \"example.invalid/fake/a\\nb\" v1.0.0\n",
		"quote not closed":     "require \"example.invalid/fake/a v1.0.0\n",
		"bad replace":          "replace example.invalid/fake/a v1.0.0\n",
		"replace no left":      "replace => example.invalid/fake/b v1.0.0\n",
		"replace bad version":  "replace example.invalid/fake/a => example.invalid/fake/b 1.0.0\n",
		"unicode in path":      "require example.invalid/f\u0430ke v1.0.0\n",
		"bidi in path":         "require example.invalid/fake\u202e v1.0.0\n",
		"path too long":        "require example.invalid/" + string(make([]byte, 0)) + longPath() + " v1.0.0\n",
		"block inside a block": "require (\nrequire (\n)\n)\n",
	} {
		if _, err := parseGoMod([]byte(src)); err == nil {
			t.Errorf("%s: parseGoMod = ok, want an error", name)
		} else if err != errGoMod {
			t.Errorf("%s: error is not the fixed text", name)
		}
	}
}

func longPath() string {
	b := make([]byte, maxModulePath)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}

func TestGoSumRefused(t *testing.T) {
	for _, src := range []string{
		"example.invalid/fake/a v1.0.0\n",
		"example.invalid/fake/a v1.0.0 h1:x extra\n",
		"example.invalid/fake/a 1.0.0 h1:x\n",
		"../a v1.0.0 h1:x\n",
		"example.invalid/fake/a v1.0.0 sha1:x\n",
		"example.invalid/fake/a bad/go.mod h1:x\n",
	} {
		if _, err := parseGoSum([]byte(src)); err == nil {
			t.Errorf("parseGoSum(%q) = ok", src)
		}
	}
}

func TestPrunedGraph(t *testing.T) {
	for line, want := range map[string]bool{
		"": false, "1.16": false, "1.17": true, "1.21.0": true, "1.9": false, "2.0": true, "1.22rc1": true, "x": false,
	} {
		if got := prunedGraph(line); got != want {
			t.Errorf("prunedGraph(%q) = %v, want %v", line, got, want)
		}
	}
}

func FuzzParseGoMod(f *testing.F) {
	f.Add([]byte(fakeGoMod))
	f.Add([]byte("require (\n\"a\" v1.0.0 // indirect\n)"))
	f.Fuzz(func(t *testing.T, src []byte) {
		mf, err := parseGoMod(src)
		if err != nil {
			return
		}
		var s Summary
		for _, p := range goPackages(mf, nil, "go.mod", &s) {
			if !goPath(p.Name) || !goVersion(p.Version) {
				t.Fatalf("a package out of shape: %q %q", p.Name, p.Version)
			}
		}
	})
}

// The go.mod reader reads exactly what Go reads: "require(" without a
// space opens a block.
func TestGoModBlocksWithoutSpace(t *testing.T) {
	src := "module example.invalid/fake/app\n\ngo 1.22\n\nrequire(\n\texample.invalid/fake/mod v1.4.0\n)\n\n" +
		"replace(\n\texample.invalid/fake/old => example.invalid/fake/new v1.0.1\n)\n\nrequire example.invalid/fake/old v1.0.0\n"
	pkgs, _ := goPkgs(t, src, "")
	want := []string{"example.invalid/fake/mod@v1.4.0", "example.invalid/fake/new@v1.0.1"}
	if got := names(pkgs); !slices.Equal(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}
}

// A go.mod that Go refuses fails the engine.
func TestGoModGoRefuses(t *testing.T) {
	for name, src := range map[string]string{
		"byte order mark":    "\xef\xbb\xbfmodule example.invalid/fake/app\n",
		"two module lines":   "module example.invalid/fake/app\nmodule example.invalid/fake/other\n",
		"unknown verb":       "module example.invalid/fake/app\nfakeverb example.invalid/fake/a v1.0.0\n",
		"unknown verb block": "module example.invalid/fake/app\nfakeverb (\n\texample.invalid/fake/a v1.0.0\n)\n",
	} {
		if _, err := parseGoMod([]byte(src)); err != errGoMod {
			t.Errorf("%s: err = %v, want the fixed error", name, err)
		}
	}
}

// The Go a module is checked at is the later of its go line and its toolchain
// line, and only when that names a release.
func TestGoLowest(t *testing.T) {
	for _, c := range []struct {
		lines, want string // "" for none
	}{
		{"", ""},
		{"go 1.22\n", ""},
		{"go 1.22.3\n", "1.22.3"},
		{"go 1.20\n", "1.20.0"},
		{"go 1.9\n", "1.9.0"},
		{"go 1.20rc1\n", "1.20.0-rc.1"},
		{"go 1.21\n", ""},
		{"go 1.19\ntoolchain go1.20\n", "1.20.0"},
		{"go 1.22.0\n", "1.22.0"},
		{"go 1.22rc1\n", "1.22.0-rc.1"},
		{"go 1.22\ntoolchain go1.22.5\n", "1.22.5"},
		{"go 1.22\ntoolchain go1.22rc2\n", "1.22.0-rc.2"},
		{"go 1.22.3\ntoolchain go1.23.1\n", "1.23.1"},
		{"go 1.23.4\ntoolchain go1.23.1\n", "1.23.4"},
		{"go 1.24\ntoolchain go1.23.1\n", ""},
		{"go 1.22.3\ntoolchain go1.23\n", ""},
		{"go 1.22.3\ntoolchain default\n", "1.22.3"},
		{"go 1.22\ntoolchain default\n", ""},
		{"go 1.22.3\ntoolchain go1.23.1-fake\n", ""},
		{"toolchain go1.23.1\n", "1.23.1"},
		{"go 1.22." + strings.Repeat("9", 200) + "\n", ""},
	} {
		mf, err := parseGoMod([]byte("module example.invalid/fake/app\n" + c.lines))
		if err != nil {
			t.Errorf("%q: %v", c.lines, err)
			continue
		}
		var s Summary
		pkgs := goItself(mf, "go.mod", &s)
		switch {
		case c.want == "" && (len(pkgs) != 0 || s.GoUnknown != 1):
			t.Errorf("%q: %v, %d unknown; want none and 1", c.lines, names(pkgs), s.GoUnknown)
		case c.want != "" && (!slices.Equal(names(pkgs), []string{"stdlib@" + c.want, "toolchain@" + c.want}) || s.GoUnknown != 0):
			t.Errorf("%q: %v, %d unknown; want version %s", c.lines, names(pkgs), s.GoUnknown, c.want)
		}
	}
}
