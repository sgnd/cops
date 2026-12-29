package dependency

import (
	"slices"
	"strings"
	"testing"
)

const fakeComposer = `{
  "_readme": ["This file locks the dependencies of your project to a known state"],
  "content-hash": "00000000000000000000000000000000",
  "packages": [
    {"name": "fake-vendor/fake-a", "version": "v1.2.3",
     "source": {"type": "git", "url": "https://git.example.invalid/a.git", "reference": "abc"},
     "dist": {"type": "zip", "url": "https://api.example.invalid/a.zip", "reference": "abc"}, "type": "library"},
    {"name": "Fake-Vendor/Fake-B", "version": "2.0.0-RC1"},
    {"name": "fake-vendor/fake-mono", "version": "4.4.0",
     "replace": {"fake-vendor/fake-sub1": "self.version", "fake-vendor/fake-sub2": "4.4.0",
                 "fake-vendor/fake-poly": "*", "fake-vendor/fake-range": ">=1.0 <3"}},
    {"name": "fake-vendor/fake-dev", "version": "dev-main", "source": {"type": "git", "url": "https://git.example.invalid/d.git", "reference": "def"}},
    {"name": "fake-vendor/fake-branch", "version": "1.x-dev"},
    {"name": "fake-vendor/fake-local", "version": "dev-main", "dist": {"type": "path", "url": "../local", "reference": null}},
    {"name": "fake-vendor/fake-patch", "version": "1.0.0-p1"},
    {"name": "fake-vendor/fake-odd", "version": "20120601-x"},
    {"name": "fake-vendor/fake-meta", "version": "1.0.0", "type": "metapackage", "dist": null, "source": null}
  ],
  "packages-dev": [{"name": "fake-vendor/fake-test", "version": "3.0.1"}],
  "aliases": [{"package": "fake-vendor/fake-dev", "version": "dev-main", "alias": "1.0.x-dev", "alias_normalized": "1.0.9999999.9999999-dev"},
              {"package": "fake-vendor/fake-ghost", "version": "9.9.9", "alias": "9.9.10", "alias_normalized": "9.9.10.0"}],
  "minimum-stability": "stable",
  "platform": {"php": ">=8.1", "ext-json": "*"}
}`

func TestComposerLock(t *testing.T) {
	want := []string{
		"fake-vendor/fake-a@v1.2.3", "fake-vendor/fake-b@2.0.0-RC1", "fake-vendor/fake-meta@1.0.0",
		"fake-vendor/fake-mono@4.4.0", "fake-vendor/fake-patch@1.0.0-p1", "fake-vendor/fake-sub1@4.4.0",
		"fake-vendor/fake-sub2@4.4.0", "fake-vendor/fake-test@3.0.1",
	}
	got, s := lockPkgs(t, composerPackages, fakeComposer)
	if !slices.Equal(got, want) {
		t.Errorf("packages = %v\nwant %v", got, want)
	}
	// A path repository is not from a registry. A branch and a version that
	// is none are not a version to look up: dev-main, 1.x-dev, 20120601-x.
	// A replace of any version of a package names no version of it, and an
	// alias names no package that is installed: neither is counted.
	if s.NotRegistry != 1 || s.Unresolved != 3 {
		t.Errorf("not_registry %d, unresolved %d; want 1 and 3", s.NotRegistry, s.Unresolved)
	}
}

func TestComposerLockShapes(t *testing.T) {
	for name, c := range map[string]struct {
		src  string
		want []string
		unr  int
	}{
		"empty lock":             {`{"packages": [], "packages-dev": []}`, nil, 0},
		"null lists":             {`{"packages": null, "packages-dev": null}`, nil, 0},
		"no dev list":            {`{"packages": [{"name": "a/b", "version": "1.0.0"}]}`, []string{"a/b@1.0.0"}, 0},
		"the same package twice": {`{"packages": [{"name": "a/b", "version": "1.0.0"}], "packages-dev": [{"name": "a/b", "version": "1.0.0"}]}`, []string{"a/b@1.0.0"}, 0},
		"two versions":           {`{"packages": [{"name": "a/b", "version": "1.0.0"}, {"name": "a/b", "version": "1.0.1"}]}`, []string{"a/b@1.0.0", "a/b@1.0.1"}, 0},
		"build metadata":         {`{"packages": [{"name": "a/b", "version": "1.0.0+build.5"}]}`, []string{"a/b@1.0.0+build.5"}, 0},
		"no version":             {`{"packages": [{"name": "a/b"}]}`, nil, 1},
		"an empty version":       {`{"packages": [{"name": "a/b", "version": ""}]}`, nil, 1},
		"a control character":    {`{"packages": [{"name": "a/b", "version": "1.0\u001b[0m"}]}`, nil, 1},
		"a replace by name":      {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "self.version", "e/f": "v2.0.0"}}]}`, []string{"a/b@1.0.0", "c/d@1.0.0", "e/f@v2.0.0"}, 0},
		"a replace out of shape": {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"../x": "self.version", "c/d": "self.version\u001b"}}]}`, []string{"a/b@1.0.0"}, 1}, // the name is the one that is out of shape: the other says no version
		"a replace by a branch":  {`{"packages": [{"name": "a/b", "version": "dev-main", "replace": {"c/d": "self.version"}}]}`, nil, 2},
		"a path source":          {`{"packages": [{"name": "a/b", "version": "1.0.0", "source": {"type": "path", "url": "../b"}}]}`, nil, 0},
		"old and new keys":       {`{"packages": [{"name": "a/b", "version": "1.0.0", "unknown": {"x": [1, 2, {"y": null}]}}], "extra": 1}`, []string{"a/b@1.0.0"}, 0},
	} {
		got, s := lockPkgs(t, composerPackages, c.src)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
	}
}

// Composer reads "1.0.0-dev" as a version: 1.0.0.0 of the dev stability, which
// orders below 1.0.0.0-alpha1 (VersionParser::normalize takes a dev suffix after
// the numbers). It is a development version, a branch head, and the lock holds
// the commit that was installed, not the code the version string names. Matched
// as a version, it sorts below the alphas of its own number, so a range that
// starts there or later would pass it over as not affected, though the code in
// it may be any later one. It is refused and counted as unresolved, as 1.x-dev
// and dev-main are, also when it is the version of a package that replaces
// another.
func TestComposerLockDevSuffixIsUnresolved(t *testing.T) {
	for name, c := range map[string]struct {
		src  string
		want []string
		unr  int
	}{
		"a dev suffix":             {`{"packages": [{"name": "a/b", "version": "1.0.0-dev"}]}`, nil, 1},
		"four numbers":             {`{"packages": [{"name": "a/b", "version": "1.0.0.0-dev"}]}`, nil, 1},
		"one number":               {`{"packages": [{"name": "a/b", "version": "2-dev"}]}`, nil, 1},
		"a v and capitals":         {`{"packages": [{"name": "a/b", "version": "v1.2-DEV"}]}`, nil, 1},
		"a dot before dev":         {`{"packages": [{"name": "a/b", "version": "1.0.0.dev"}]}`, nil, 1},
		"a stability and dev":      {`{"packages": [{"name": "a/b", "version": "1.0.0-alpha1-dev"}]}`, nil, 1},
		"beside a version":         {`{"packages": [{"name": "a/b", "version": "1.0.0-dev"}, {"name": "a/c", "version": "1.0.0-alpha1"}]}`, []string{"a/c@1.0.0-alpha1"}, 1},
		"in the list of dev":       {`{"packages": [], "packages-dev": [{"name": "a/b", "version": "1.0.0-dev"}]}`, nil, 1},
		"a replace at its version": {`{"packages": [{"name": "a/b", "version": "1.0.0-dev", "replace": {"c/d": "self.version"}}]}`, nil, 2},
		"a release that replaces":  {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "self.version"}}]}`, []string{"a/b@1.0.0", "c/d@1.0.0"}, 0},
		"a numbered branch":        {`{"packages": [{"name": "a/b", "version": "1.0.x-dev"}]}`, nil, 1},
	} {
		got, s := lockPkgs(t, composerPackages, c.src)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
	}
}

// A replace at an exact version names a package the lock does not list on its
// own and stands for it, so an exact development version or a branch given
// there names a branch head cops cannot order: it is counted unresolved, as
// the development version of a package is. A range or a wildcard, by contrast,
// names no one version of the replaced package, so it adds nothing and is not
// counted.
func TestComposerReplaceAtDevVersionIsUnresolved(t *testing.T) {
	for name, c := range map[string]struct {
		src  string
		want []string
		unr  int
	}{
		"a dev suffix":       {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "1.0.0-dev"}}]}`, []string{"a/b@1.0.0"}, 1},
		"a branch alias":     {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "1.0.x-dev"}}]}`, []string{"a/b@1.0.0"}, 1},
		"a named branch":     {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "dev-main"}}]}`, []string{"a/b@1.0.0"}, 1},
		"capitals":           {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "DEV-main"}}]}`, []string{"a/b@1.0.0"}, 1},
		"a caret range":      {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "^2.0"}}]}`, []string{"a/b@1.0.0"}, 0},
		"any version":        {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "*"}}]}`, []string{"a/b@1.0.0"}, 0},
		"a bounded range":    {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": ">=1.0 <3"}}]}`, []string{"a/b@1.0.0"}, 0},
		"a resolved version": {`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "2.0.0"}}]}`, []string{"a/b@1.0.0", "c/d@2.0.0"}, 0},
	} {
		got, s := lockPkgs(t, composerPackages, c.src)
		if !slices.Equal(got, c.want) || s.Unresolved != c.unr {
			t.Errorf("%s: %v, %d unresolved; want %v, %d", name, got, s.Unresolved, c.want, c.unr)
		}
	}
}

// Anything that does not read as a Composer lock fails: a lock that is not
// one must not look like a clean one.
func TestComposerLockRefused(t *testing.T) {
	deep := strings.Repeat("[", 20000)
	for name, src := range map[string]string{
		"empty":                      "",
		"not JSON":                   "fake-hostile-name",
		"an array":                   `[]`,
		"a string":                   `"packages"`,
		"no packages":                `{"packages-dev": []}`,
		"packages is a string":       `{"packages": "x"}`,
		"packages is an object":      `{"packages": {"a/b": {"name": "a/b", "version": "1.0.0"}}}`,
		"dev is an object":           `{"packages": [], "packages-dev": {}}`,
		"an entry is a string":       `{"packages": ["a/b"]}`,
		"no name":                    `{"packages": [{"version": "1.0.0"}]}`,
		"a name that is a number":    `{"packages": [{"name": 1, "version": "1.0.0"}]}`,
		"a version that is a number": `{"packages": [{"name": "a/b", "version": 1}]}`,
		"a path as name":             `{"packages": [{"name": "../../etc/passwd", "version": "1.0.0"}]}`,
		"no vendor":                  `{"packages": [{"name": "ab", "version": "1.0.0"}]}`,
		"three parts":                `{"packages": [{"name": "a/b/c", "version": "1.0.0"}]}`,
		"a space in the name":        `{"packages": [{"name": "a/b c", "version": "1.0.0"}]}`,
		"a control in the name":      `{"packages": [{"name": "a/b\u001b]0;x\u0007", "version": "1.0.0"}]}`,
		"a dot at the start":         `{"packages": [{"name": ".a/b", "version": "1.0.0"}]}`,
		"a long name":                `{"packages": [{"name": "a/` + strings.Repeat("b", 300) + `", "version": "1.0.0"}]}`,
		"text after the lock":        `{"packages": []} x`,
		"two locks":                  `{"packages": []}{"packages": []}`,
		"too deep":                   deep,
		"a conflict":                 "<<<<<<< HEAD\n{\"packages\": []}\n=======\n",
	} {
		var s Summary
		if pkgs, err := composerPackages([]byte(src), "composer.lock", &s); err != errComposer || pkgs != nil {
			t.Errorf("%s: %v, %v", name, names(pkgs), err)
		}
	}
}

func FuzzComposerPackages(f *testing.F) {
	f.Add([]byte(fakeComposer))
	f.Add([]byte(`{"packages": [{"name": "a/b", "version": "1.0.0", "replace": {"c/d": "self.version"}}]}`))
	f.Fuzz(func(t *testing.T, src []byte) {
		var s Summary
		pkgs, err := composerPackages(src, "lock", &s)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if _, err := parseVersionIn(ecosystemPackagist, p.Version); err != nil || !composerName(p.Name) || p.Name != strings.ToLower(p.Name) ||
				p.Ecosystem != ecosystemPackagist || !strings.HasPrefix(p.PURL, "pkg:composer/") {
				t.Fatalf("out of shape: %+v", p)
			}
		}
	})
}

// Composer reads its lock with PHP's json_decode, which tells keys apart by
// their case and keeps the last value of a key that comes twice. A key in
// another case is another key, so it changes nothing.
func TestComposerLockKeysAsPHPReadsThem(t *testing.T) {
	for name, c := range map[string]struct {
		src  string
		want []string
	}{
		"a list in another case":    {`{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1"}], "PACKAGES": []}`, []string{"fake-vendor/fake-pkg@1.4.1"}},
		"a version in another case": {`{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1", "Version": "9.9.9"}]}`, []string{"fake-vendor/fake-pkg@1.4.1"}},
		"a name in another case":    {`{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1", "Name": "fake-vendor/other"}]}`, []string{"fake-vendor/fake-pkg@1.4.1"}},
		"dev lists in other cases": {`{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1"}], "Packages-Dev": [], "packages-dev": [{"name": "fake-vendor/dev", "version": "1.0.0"}], "PACKAGES-DEV": []}`,
			[]string{"fake-vendor/dev@1.0.0", "fake-vendor/fake-pkg@1.4.1"}},
		"a replace in another case":   {`{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1", "Replace": {"fake-vendor/fake-sub": "self.version"}}]}`, []string{"fake-vendor/fake-pkg@1.4.1"}},
		"a dist type in another case": {`{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1", "dist": {"Type": "path"}}]}`, []string{"fake-vendor/fake-pkg@1.4.1"}},
		"a key twice, the last kept":  {`{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1", "version": "9.9.9"}]}`, []string{"fake-vendor/fake-pkg@9.9.9"}},
		"a list twice, the last kept": {`{"packages": [{"name": "fake-vendor/old", "version": "1.0.0"}], "packages": [{"name": "fake-vendor/new", "version": "2.0.0"}]}`, []string{"fake-vendor/new@2.0.0"}},
	} {
		var s Summary
		pkgs, err := composerPackages([]byte(c.src), "composer.lock", &s)
		got := names(pkgs)
		slices.Sort(got)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, %v; want %v", name, got, err, c.want)
		}
	}
	// json_decode refuses bytes that are not UTF-8, where Go would put
	// U+FFFD in their place.
	var s Summary
	if _, err := composerPackages([]byte("{\"packages\": [{\"name\": \"fake-vendor/fake-pkg\", \"version\": \"1.4.1\", \"x\": \"\xff\"}]}"), "composer.lock", &s); err != errComposer {
		t.Errorf("not UTF-8: %v", err)
	}
}
