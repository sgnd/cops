package dependency

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const fakePNPM9 = `---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 11.0.0
        version: 11.0.0
packages:
  pnpm@11.0.0:
    resolution: {integrity: sha512-fake}
---
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      fake-a:
        specifier: ^1.0.0
        version: 1.2.3

packages:

  '@fake-scope/fake-b@2.0.0-rc.1':
    resolution: {integrity: sha512-fake}
    cpu: [x64]
    deprecated: |-
      No longer kept. [see] {this}
      another@9.9.9:

  fake-a@1.2.3:
    resolution: {integrity: sha512-fake}

  fake-dir@file:packages/fake-dir:
    resolution: {directory: packages/fake-dir, type: directory}

  fake-git@git+https://git.example.invalid/fake.git#abc:
    resolution: {commit: abc, repo: https://git.example.invalid/fake.git, type: git}
    version: 1.0.0

  fake-web@https://files.example.invalid/fake-web.tgz:
    resolution: {tarball: https://files.example.invalid/fake-web.tgz}
    version: 4.0.0

snapshots:

  '@fake-scope/fake-b@2.0.0-rc.1(fake-a@1.2.3(fake-peer@7.0.0))':
    dependencies:
      fake-a: 1.2.3

  fake-a@1.2.3(patch_hash=abc): {}

  fake-dir@file:packages/fake-dir: {}

  fake-hidden@5.0.0: {}
`

func lockPkgs(t *testing.T, read func([]byte, string, *Summary) ([]Package, error), src string) ([]string, Summary) {
	t.Helper()
	var s Summary
	pkgs, err := read([]byte(src), "lock", &s)
	if err != nil {
		t.Fatalf("%v:\n%s", err, src)
	}
	got := names(pkgs)
	slices.Sort(got)
	return slices.Compact(got), s
}

func TestPNPMLock(t *testing.T) {
	long := "fake-long@1.0.0" + strings.Repeat("(fake-peer@1.0.0)", 100)
	for name, c := range map[string]struct {
		src   string
		want  []string
		other int
	}{
		"9": {fakePNPM9, []string{"@fake-scope/fake-b@2.0.0-rc.1", "fake-a@1.2.3", "fake-hidden@5.0.0", "fake-web@4.0.0", "pnpm@11.0.0"}, 2},
		"6": {`lockfileVersion: '6.0'
packages:
  /fake-a@1.2.3:
    resolution: {integrity: sha512-fake}
  /@fake-scope/fake-b@2.0.0(fake-a@1.2.3):
    resolution: {integrity: sha512-fake}
  file:packages/fake-dir:
    resolution: {directory: packages/fake-dir, type: directory}
    name: fake-dir
    version: 1.0.0
  registry.example.invalid/fake-c@3.0.0:
    resolution: {integrity: sha512-fake}
    name: fake-c
    version: 3.0.0
`, []string{"@fake-scope/fake-b@2.0.0", "fake-a@1.2.3", "fake-c@3.0.0"}, 1},
		"5": {`lockfileVersion: 5.4
packages:
  /fake-a/1.2.3:
    resolution: {integrity: sha512-fake}
  /@fake-scope/fake-b/2.0.0_fake-a@1.2.3:
    resolution: {integrity: sha512-fake}
  /fake-c/3.0.0/fake-a@1.2.3:
    resolution: {integrity: sha512-fake}
`, []string{"@fake-scope/fake-b@2.0.0", "fake-a@1.2.3", "fake-c@3.0.0"}, 0},
		"a key of more than 1024 characters": {"lockfileVersion: '9.0'\nsnapshots:\n  ? " + long + "\n  : dependencies:\n      fake-a: 1.2.3\n  fake-a@1.2.3: {}\n", []string{"fake-a@1.2.3", "fake-long@1.0.0"}, 0},
		"no packages":                        {"lockfileVersion: '9.0'\nimporters:\n  .: {}\n", nil, 0},
		"one package":                        {"lockfileVersion: '9.0'\npackages:\n  fake-a@1.2.3: {}\n", []string{"fake-a@1.2.3"}, 0},
		"a comment":                          {"lockfileVersion: '9.0' # x\npackages: # y\n  # z\n  fake-a@1.2.3: # w\n    resolution: {integrity: sha512-x}\n", []string{"fake-a@1.2.3"}, 0},
		"empty ones":                         {"lockfileVersion: '9.0'\npackages: {}\nsnapshots: {}\n", nil, 0},
		"a byte order mark":                  {"\ufefflockfileVersion: '9.0'\npackages:\n  fake-a@1.2.3: {}\n", []string{"fake-a@1.2.3"}, 0},
		"version field (9)":                  {"lockfileVersion: '9.0'\npackages:\n  fake-safe@1.0.0:\n    resolution: {integrity: x}\n    version: 1.2.3\n", []string{"fake-safe@1.0.0", "fake-safe@1.2.3"}, 0},
		"name field (6)":                     {"lockfileVersion: '6.0'\npackages:\n  /fake-safe@1.0.0:\n    resolution: {integrity: x}\n    name: fake-a\n    version: 1.2.3\n", []string{"fake-a@1.2.3", "fake-safe@1.0.0"}, 0},
		"name field (5)":                     {"lockfileVersion: 5.4\npackages:\n  /fake-safe/1.0.0:\n    name: fake-a\n", []string{"fake-a@1.0.0", "fake-safe@1.0.0"}, 0},
		"a snapshot alone":                   {"lockfileVersion: '9.0'\npackages: {}\nsnapshots:\n  fake-a@https://r.example.invalid/fake-a-1.2.3.tgz:\n    resolution: {tarball: https://r.example.invalid/fake-a-1.2.3.tgz}\n    version: 1.2.3\n", []string{"fake-a@1.2.3"}, 0},
		"a runtime key, a version":           {"lockfileVersion: '9.0'\npackages:\n  fake-a@runtime:1.2.3:\n    resolution: {integrity: x}\n    version: 1.2.3\n", []string{"fake-a@1.2.3"}, 0},
		"a named registry":                   {"lockfileVersion: '9.0'\npackages:\n  fake-a@work:1.2.3:\n    resolution: {integrity: x}\n", []string{"fake-a@1.2.3"}, 0},
		"a runtime":                          {"lockfileVersion: '9.0'\npackages:\n  node@runtime:22.0.0:\n    hasBin: true\n    resolution:\n      type: variations\n", nil, 1},
		"a host key (6)":                     {"lockfileVersion: '6.0'\npackages:\n  registry.example.invalid/fake-a@1.2.3:\n    resolution: {integrity: x}\n", []string{"fake-a@1.2.3"}, 0},
		"a host key (5)":                     {"lockfileVersion: 5.4\npackages:\n  registry.example.invalid/fake-a/1.2.3:\n    resolution: {integrity: x}\n", []string{"fake-a@1.2.3"}, 0},
		"inline specifiers":                  {"lockfileVersion: 5.4-inlineSpecifiers\npackages:\n  /fake-a/1.2.3: {}\n", []string{"fake-a@1.2.3"}, 0},
		"a git shorthand":                    {"lockfileVersion: '9.0'\npackages:\n  fake-x@someone/x:\n    resolution: {type: git, repo: x}\n", nil, 1},
		"a block resolution":                 {"lockfileVersion: '9.0'\npackages:\n  fake-dir@file:x:\n    resolution:\n      directory: x\n      type: directory\n", nil, 1},
		"a long field":                       {"lockfileVersion: '9.0'\npackages:\n  fake-a@1.2.3:\n    ? engines\n    : node: x\n      more: y\n", []string{"fake-a@1.2.3"}, 0},
		"block scalars":                      {"lockfileVersion: '9.0'\npackages:\n  fake-a@1.2.3:\n    deprecated: >+ # x\n       '\n\n      {\n    os: [a, 'b', \"c\"]\n", []string{"fake-a@1.2.3"}, 0},
		"CRLF":                               {"lockfileVersion: '9.0'\r\npackages:\r\n  fake-a@1.2.3: {}\r\n", []string{"fake-a@1.2.3"}, 0},
	} {
		got, s := lockPkgs(t, pnpmPackages, c.src)
		if !slices.Equal(got, c.want) || s.NotRegistry != c.other {
			t.Errorf("%s: %v, %d others; want %v, %d", name, got, s.NotRegistry, c.want, c.other)
		}
	}
}

func TestPNPMLockRefused(t *testing.T) {
	const head = "lockfileVersion: '9.0'\npackages:\n"
	for name, src := range map[string]string{
		"empty":                      "",
		"a comment":                  "# nothing\n",
		"no version":                 "packages:\n  fake-a@1.2.3: {}\n",
		"a newer version":            "lockfileVersion: '10.0'\npackages: {}\n",
		"a list":                     "- a\n- b\n",
		"three documents":            strings.Repeat("---\nlockfileVersion: '9.0'\n", 3),
		"packages is a list":         "lockfileVersion: '9.0'\npackages:\n  - fake-a@1.2.3\n",
		"packages is cut":            head,
		"no version in a key":        head + "  fake-a: {}\n",
		"a range":                    head + "  fake-a@^1.2.3: {}\n",
		"a path as name":             head + "  '../../etc@1.0.0': {}\n",
		"a control character":        head + "  \"fake\\e[31m@1.0.0\": {}\n",
		"an anchor":                  head + "  fake-a@1.2.3: &a {}\n",
		"an alias":                   head + "  fake-a@1.2.3: &a {}\n  fake-b@1.2.3: *a\n",
		"a merge key":                head + "  <<: {fake-a@1.2.3: {}}\n",
		"a tag":                      head + "  !!str fake-a@1.2.3: {}\n",
		"a conflict":                 head + "<<<<<<< HEAD\n  fake-a@1.2.3: {}\n=======\n  fake-a@1.2.4: {}\n>>>>>>> x\n",
		"cut in the middle":          head + "  fake-a@1.2.3:\n    resolution: {integrity: sha",
		"a NUL byte":                 head + "  fake-a@1.2.3: {}\n\x00",
		"all in braces":              "{lockfileVersion: '9.0', packages: {fake-a@1.2.3: {}}}",
		"packages in braces":         "lockfileVersion: '9.0'\npackages: {fake-a@1.2.3: {}}\n",
		"braces over lines":          "lockfileVersion: '9.0'\npackages: {\n  fake-a@1.2.3: {}}\n",
		"an entry in braces":         head + "  fake-a@1.2.3: {version: 1.0.0}\n",
		"one space":                  head + " fake-a@1.2.3: {}\n",
		"three spaces":               head + "   fake-a@1.2.3: {}\n",
		"four spaces":                head + "    fake-a@1.2.3: {}\n",
		"all indented":               "  lockfileVersion: '9.0'\n  packages:\n    fake-a@1.2.3: {}\n",
		"fields at six":              head + "  fake-a@file:x:\n      version: 1.0.0\n",
		"a lone CR":                  "lockfileVersion: '9.0'\nsettings: {}\rpackages:\r  fake-a@1.2.3: {}\n",
		"a lone CR, as a key":        "lockfileVersion: '9.0'\nsettings:\r  x\rpackages:\r  fake-a@1.2.3: {}\n",
		"a space before colon":       "lockfileVersion: '9.0'\npackages :\n  fake-a@1.2.3: {}\n",
		"an escaped key":             "lockfileVersion: '9.0'\n\"pack\\x61ges\":\n  fake-a@1.2.3: {}\n",
		"a tagged section":           "lockfileVersion: '9.0'\n!!str packages:\n  fake-a@1.2.3: {}\n",
		"a long section key":         "lockfileVersion: '9.0'\n? packages\n: {fake-a@1.2.3: {}}\n",
		"a section by alias":         "lockfileVersion: '9.0'\nsettings: &a\n  fake-a@1.2.3: {}\npackages: *a\n",
		"merged at the top":          "lockfileVersion: '9.0'\n<<: {packages: {fake-a@1.2.3: {}}}\n",
		"a long key, then the end":   head + "  fake-b@1.2.3: {}\n  ? fake-a@1.2.3\n",
		"a long key, other level":    head + "  fake-b@1.2.3: {}\n  ? fake-a@1.2.3\n: {}\n",
		"a NUL byte passed over":     "lockfileVersion: '9.0'\nsettings:\n  a: \x00\n",
		"a comment in a key":         "lockfileVersion: '9.0'\nx # y:\n  a: b\n",
		"a document without version": "settings: {}\n---\nlockfileVersion: '9.0'\n",
		"packages is text":           "lockfileVersion: '9.0'\npackages: x\n  fake-a@1.2.3: {}\n",
		"version after packages":     "packages:\n  /fake-a@1.2.3: {}\nlockfileVersion: '6.0'\n",
		"an empty key":               head + "  fake-b@1.2.3: {}\n  \"\":\n    version: 1.0.0\n",
		"a long key alone":           head + "  ? fake-a@1.2.3\n",
		"a long key, no colon":       head + "  ? fake-a@1.2.3\n  fake-b@1.2.3: {}\n",
		"an end of document":         "lockfileVersion: '9.0'\n...\n---\npackages:\n  fake-a@1.2.3: {}\n",
		"version given twice":        "lockfileVersion: '9.0'\nlockfileVersion: '6.0'\n",
		"a tarball, no version":      head + "  fake-a@https://x.example.invalid/a.tgz:\n    resolution: {tarball: https://x.example.invalid/a.tgz}\n",
		"type said in a field":       head + "  fake-a@https://x.example.invalid/a.tgz:\n    resolution: {tarball: https://x.example.invalid/a.tgz}\n    note: 'type: git'\n",
		"type said in a comment":     head + "  fake-a@https://x.example.invalid/a.tgz:\n    resolution: {tarball: x} # {type: git}\n",
		"type given twice":           head + "  fake-a@x:\n    resolution: {type: git, type: npm}\n",
		"a resolution as text":       head + "  fake-a@x:\n    resolution: git\n",
		"version as a tag":           head + "  fake-a@x:\n    resolution: {tarball: x}\n    version: !!str 1.2.3\n",
		"version by anchor":          head + "  fake-a@x:\n    resolution: {tarball: x}\n    version: &a 1.2.3\n",
		"version on the next line":   head + "  fake-a@x:\n    resolution: {tarball: x}\n    version:\n      1.2.3\n",
		"version with a colon":       head + "  fake-a@1.0.0:\n    version: 1.2.3: 4\n",
		"a snapshot alone, unsaid":   "lockfileVersion: '9.0'\nsnapshots:\n  fake-a@https://x.example.invalid/a.tgz: {}\n",
		"braces over lines, inside":  head + "  fake-b@1.0.0:\n    engines: {\nnode: '>=1'}\n  fake-a@1.2.3: {}\n",
		"a quote over lines":         "lockfileVersion: '9.0'\nimporters:\n  .:\n    x: \"a\nsettings:\n  y\"\npackages:\n  fake-a@1.2.3: {}\n",
		"a bracket over lines":       "lockfileVersion: '9.0'\nsettings:\n  a:\n    b: [\npackages:\n  fake-a@1.2.3: {}\n]\n",
		"a comment in braces":        head + "  fake-a@1.2.3:\n    os: [a, # b\n      c]\n",
		"a tab in a value":           head + "  fake-a@1.2.3:\n    x: a\tb\n",
		"a block scalar indented":    head + "  fake-a@1.2.3:\n    x: |2\n      y\n",
		"text after a quote":         head + "  fake-a@1.2.3:\n    x: 'a' b\n",
		"a new document deeper":      head + "  fake-a@1.2.3: {}\n---\n  fake-b@1.0.0: {}\n",
		"a long value, no space":     head + "  ? fake-a@1.2.3\n  :{}\n",
		"text after a quote, comma":  head + "  fake-a@1.2.3:\n    x: 'a', b\n",
		"brackets that differ":       head + "  fake-a@1.2.3:\n    os: [a}\n",
		"an anchor passed over":      "lockfileVersion: '9.0'\nsettings:\n  a: &x b\n",
		"an alias passed over":       "lockfileVersion: '9.0'\nsettings:\n  a: *x\n",
		"a tag passed over":          "lockfileVersion: '9.0'\nsettings:\n  a: !!str b\n",
		"a list sign in brackets":    head + "  fake-a@1.2.3:\n    os: [- a]\n",
		"a bracket open at the end":  head + "  fake-a@1.2.3: {}\nsettings: [\n",
		"a runtime key, no type":     head + "  fake-a@runtime:1.2.3:\n    resolution: {integrity: x}\n",
		"version 5, no slash":        "lockfileVersion: 5.4\npackages:\n  /@fake-scope: {}\n",
		"version 6, no name":         "lockfileVersion: '6.0'\npackages:\n  /: {}\n",
	} {
		var s Summary
		if pkgs, err := pnpmPackages([]byte(src), "pnpm-lock.yaml", &s); err != errPNPM || pkgs != nil {
			t.Errorf("%s: %v, %v", name, names(pkgs), err)
		}
	}
}

// A file made to keep the reader busy is refused, or read, in seconds.
func TestLockfilesMadeToBeSlow(t *testing.T) {
	const head = "lockfileVersion: '9.0'\npackages:\n"
	many := strings.Builder{}
	for i := range 60_000 {
		many.WriteString("  fake-" + strings.Repeat("a", 1+i%20) + "@1.0." + strconv.Itoa(i) + ": {}\n")
	}
	for name, src := range map[string]string{
		"brackets":         head + "  a@1.0.0: " + strings.Repeat("[", 1<<20),
		"braces":           head + "  a@1.0.0: " + strings.Repeat("{a: ", 1<<18),
		"lists":            head + strings.Repeat("- ", 1<<20),
		"spaced lists":     head + strings.Repeat("-   ", 1<<19),
		"question marks":   head + strings.Repeat("? ", 1<<19),
		"deep indentation": head + stairs(3000),
		"one long line":    head + "  " + strings.Repeat("a", 8<<20) + "@1.0.0: {}\n",
		"a wide object":    head + "  a@1.0.0: {" + strings.Repeat("b,", 1<<22) + "}\n",
		"quotes":           head + strings.Repeat("  \"a\"\n", 1<<18),
		"many packages":    head + many.String(),
	} {
		start := time.Now()
		var s Summary
		pkgs, err := pnpmPackages([]byte(src), "pnpm-lock.yaml", &s)
		if (err == nil) != (name == "many packages") {
			t.Errorf("%s: %d packages, %v", name, len(pkgs), err)
		}
		if d := time.Since(start); d > 60*time.Second { // under a second alone
			t.Errorf("%s took %v", name, d)
		} else {
			t.Log(name, d, len(src))
		}
	}
}

func stairs(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(strings.Repeat(" ", i+2) + "a:\n")
	}
	return b.String()
}

func FuzzPNPMPackages(f *testing.F) {
	f.Add([]byte(fakePNPM9))
	f.Add([]byte("lockfileVersion: 5.4\npackages:\n  /fake-a/1.2.3_x: {}\n"))
	f.Fuzz(func(t *testing.T, src []byte) { wellFormed(t, pnpmPackages, src) })
}

// wellFormed fails when a reader gives a package out of shape.
func wellFormed(t *testing.T, read func([]byte, string, *Summary) ([]Package, error), src []byte) {
	var s Summary
	pkgs, err := read(src, "lock", &s)
	if err != nil {
		return
	}
	for _, p := range pkgs {
		if _, err := parseVersion(p.Version); err != nil || !npmName(p.Name) {
			t.Fatalf("out of shape: %q %q", p.Name, p.Version)
		}
	}
}
