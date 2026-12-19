package dependency

import (
	"slices"
	"strings"
	"testing"
)

const fakeLockV3 = `{
  "name": "fake-app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "fake-app", "version": "1.0.0"},
    "node_modules/fake-a": {"version": "1.2.3"},
    "node_modules/@fake-scope/fake-b": {"version": "2.0.0-rc.1"},
    "node_modules/fake-a/node_modules/fake-c": {"version": "0.1.0"},
    "node_modules/fake-alias": {"name": "fake-real", "version": "3.0.0"},
    "node_modules/fake-linked": {"resolved": "packages/fake-ws", "link": true},
    "node_modules/fake-folder": {"resolved": "file:../fake-folder"},
    "node_modules/fake-gitdep": {"resolved": "git+ssh://git@example.invalid/fake.git#abc", "version": "1.0.0"},
    "packages/fake-ws": {"name": "fake-ws", "version": "0.0.1"},
    "packages/fake-ws/node_modules/fake-a": {"version": "1.2.3"}
  }
}`

func npmPkgs(t *testing.T, src string) ([]Package, Summary) {
	t.Helper()
	var s Summary
	pkgs, err := npmPackages([]byte(src), "package-lock.json", &s)
	if err != nil {
		t.Fatalf("npmPackages: %v", err)
	}
	return pkgs, s
}

func TestNPMLockV3(t *testing.T) {
	pkgs, sum := npmPkgs(t, fakeLockV3)
	got := names(pkgs)
	slices.Sort(got)
	want := []string{"@fake-scope/fake-b@2.0.0-rc.1", "fake-a@1.2.3", "fake-a@1.2.3", "fake-c@0.1.0", "fake-real@3.0.0"}
	if !slices.Equal(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}
	if sum.NotRegistry != 3 {
		t.Errorf("not_registry = %d, want 3 (the link, the folder and the git source)", sum.NotRegistry)
	}
	for _, p := range pkgs {
		if p.Name == "@fake-scope/fake-b" && p.PURL != "pkg:npm/%40fake-scope/fake-b@2.0.0-rc.1" {
			t.Errorf("purl = %s", p.PURL)
		}
	}
	// Version 2 is read the same way, from "packages".
	v2, _ := npmPkgs(t, strings.Replace(fakeLockV3, `"lockfileVersion": 3`, `"lockfileVersion": 2, "dependencies": {"x": {"version": "9.9.9"}}`, 1))
	if len(v2) != len(pkgs) {
		t.Errorf("v2 read %d packages, want %d", len(v2), len(pkgs))
	}
}

func TestNPMLockV1(t *testing.T) {
	src := `{"lockfileVersion": 1, "dependencies": {
	  "fake-a": {"version": "1.0.0", "dependencies": {"fake-b": {"version": "2.0.0"}}},
	  "fake-alias": {"version": "npm:@fake-scope/fake-real@3.0.0"},
	  "fake-git": {"version": "git+https://example.invalid/fake.git#abc"},
	  "fake-file": {"version": "file:../fake"}
	}}`
	pkgs, sum := npmPkgs(t, src)
	want := []string{"fake-a@1.0.0", "fake-b@2.0.0", "@fake-scope/fake-real@3.0.0"}
	if got := names(pkgs); !slices.Equal(got, want) {
		t.Errorf("packages = %v, want %v", got, want)
	}
	if sum.NotRegistry != 2 {
		t.Errorf("not_registry = %d, want 2", sum.NotRegistry)
	}
}

func TestNPMLockRefused(t *testing.T) {
	big := "1" + strings.Repeat("0", 400)
	for name, src := range map[string]string{
		"not json":             `{"lockfileVersion": 3,`,
		"no version field":     `{"packages": {}}`,
		"unknown version":      `{"lockfileVersion": 4, "packages": {}}`,
		"huge version":         `{"lockfileVersion": ` + big + `, "packages": {}}`,
		"float version":        `{"lockfileVersion": 3.5, "packages": {}}`,
		"no packages":          `{"lockfileVersion": 3}`,
		"array":                `[1, 2, 3]`,
		"path-like name":       `{"lockfileVersion": 3, "packages": {"node_modules/../../etc": {"version": "1.0.0"}}}`,
		"path-like alias":      `{"lockfileVersion": 3, "packages": {"node_modules/a": {"name": "../../etc", "version": "1.0.0"}}}`,
		"control char name":    `{"lockfileVersion": 3, "packages": {"node_modules/fake\u001b[31m": {"version": "1.0.0"}}}`,
		"bidi name":            `{"lockfileVersion": 3, "packages": {"node_modules/fake\u202e": {"version": "1.0.0"}}}`,
		"range version":        `{"lockfileVersion": 3, "packages": {"node_modules/fake": {"version": "^1.0.0"}}}`,
		"v version":            `{"lockfileVersion": 3, "packages": {"node_modules/fake": {"version": "v1.0.0"}}}`,
		"number version":       `{"lockfileVersion": 3, "packages": {"node_modules/fake": {"version": 1}}}`,
		"long name":            `{"lockfileVersion": 3, "packages": {"node_modules/` + strings.Repeat("a", 300) + `": {"version": "1.0.0"}}}`,
		"v1 bad alias":         `{"lockfileVersion": 1, "dependencies": {"a": {"version": "npm:@1.0.0"}}}`,
		"no version, registry": `{"lockfileVersion": 3, "packages": {"node_modules/fake": {"resolved": "https://registry.example.invalid/fake/-/fake-1.0.0.tgz"}}}`,
		"no version, nothing":  `{"lockfileVersion": 3, "packages": {"node_modules/fake": {}}}`,
		"v1 no version":        `{"lockfileVersion": 1, "dependencies": {"fake": {}}}`,
		"v1 bad name":          `{"lockfileVersion": 1, "dependencies": {"../x": {"version": "1.0.0"}}}`,
		"deep nesting":         `{"lockfileVersion": 1, "dependencies": ` + strings.Repeat(`{"a": {"version": "1.0.0", "dependencies": `, 20000) + `{}` + strings.Repeat(`}}`, 20000) + `}`,
	} {
		var s Summary
		if _, err := npmPackages([]byte(src), "package-lock.json", &s); err != errNPM {
			t.Errorf("%s: err = %v, want the fixed error", name, err)
		}
	}
}

func FuzzNPMPackages(f *testing.F) {
	f.Add([]byte(fakeLockV3))
	f.Add([]byte(`{"lockfileVersion": 1, "dependencies": {"a": {"version": "npm:b@1.0.0"}}}`))
	f.Fuzz(func(t *testing.T, src []byte) {
		var s Summary
		pkgs, err := npmPackages(src, "package-lock.json", &s)
		if err != nil {
			return
		}
		for _, p := range pkgs {
			if !npmName(p.Name) {
				t.Fatalf("a name out of shape: %q", p.Name)
			}
			if _, err := parseVersion(p.Version); err != nil {
				t.Fatalf("a version out of shape: %q", p.Version)
			}
		}
	})
}

// npm reads its lock with JavaScript's JSON.parse, which tells keys apart by
// their case and keeps the last value of a key that comes twice.
func TestNPMLockKeysAsJavaScriptReadsThem(t *testing.T) {
	const entry = `"resolved": "https://registry.example.invalid/fake-a/-/fake-a-1.0.0.tgz"`
	for name, c := range map[string]struct {
		src  string
		want []string
	}{
		"a version in another case":        {`{"lockfileVersion": 3, "packages": {"": {}, "node_modules/fake-a": {"version": "1.0.0", "Version": "9.9.9", ` + entry + `}}}`, []string{"fake-a@1.0.0"}},
		"a name in another case":           {`{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.0.0", "Name": "fake-other"}}}`, []string{"fake-a@1.0.0"}},
		"a link in another case":           {`{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.0.0", "Link": true}}}`, []string{"fake-a@1.0.0"}},
		"packages in another case":         {`{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.0.0"}}, "PACKAGES": {"": {}}}`, []string{"fake-a@1.0.0"}},
		"the lock version in another case": {`{"lockfileVersion": 3, "LockfileVersion": 1, "packages": {"node_modules/fake-a": {"version": "1.0.0"}}}`, []string{"fake-a@1.0.0"}},
		"v1, a version in another case":    {`{"lockfileVersion": 1, "dependencies": {"fake-a": {"version": "1.0.0", "Version": "9.9.9"}}}`, []string{"fake-a@1.0.0"}},
		"v1, a tree in another case":       {`{"lockfileVersion": 1, "dependencies": {"fake-a": {"version": "1.0.0"}}, "Dependencies": {}}`, []string{"fake-a@1.0.0"}},
		"a key twice, the last kept":       {`{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.0.0", "version": "9.9.9"}}}`, []string{"fake-a@9.9.9"}},
	} {
		pkgs, _ := npmPkgs(t, c.src)
		got := names(pkgs)
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v; want %v", name, got, c.want)
		}
	}
	var s Summary
	if _, err := npmPackages([]byte("{\"lockfileVersion\": 3, \"packages\": {\"node_modules/fake-a\": {\"version\": \"1.0.0\", \"x\": \"\xff\"}}}"), "package-lock.json", &s); err != errNPM {
		t.Errorf("not UTF-8: %v", err)
	}
}
