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
