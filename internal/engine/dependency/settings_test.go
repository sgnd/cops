package dependency

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// readAll reads the lockfiles under a root made of files: the packages, in
// order, and the summary.
func readAll(t *testing.T, files map[string]string) ([]string, Summary) {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		write(t, root, rel, content)
	}
	var sum Summary
	pkgs, _, err := readLockfiles(context.Background(), root, 1<<20, &sum)
	if err != nil {
		t.Fatal(err)
	}
	got := names(pkgs)
	slices.Sort(got)
	return got, sum
}

// A settings file beside a lockfile, or above it for Yarn, can make the
// package manager pass the lockfile over: npm's package-lock=false (its
// definitions.js: "ignore package-lock.json files when installing"), pnpm's
// lockfile: false and the settings that move the lockfile or name it after a
// branch (pnpm.io, settings), Yarn 3's lockfileFilename and Yarn 1's
// --no-lockfile, and Composer's "lock": false (06-config.md: "will ignore it
// if one is present"). The lockfile is still read, and counted as not sure.
func TestSettingsThatPassALockfileOver(t *testing.T) {
	lockNPM := `{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.2.3"}}}`
	lockComposer := `{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.0.0"}]}`
	for name, tc := range map[string]struct {
		lock, lockFile string
		settings       map[string]string
		unsure         bool
	}{
		"npm, package-lock=false":            {"app/package-lock.json", lockNPM, map[string]string{"app/.npmrc": "package-lock=false\n"}, true},
		"npm, package-lock = false ; x":      {"app/package-lock.json", lockNPM, map[string]string{"app/.npmrc": "; a comment\npackage-lock = false ; x\n"}, true},
		"npm, shrinkwrap=false":              {"app/npm-shrinkwrap.json", lockNPM, map[string]string{"app/.npmrc": "shrinkwrap=false\n"}, true},
		"npm, a value from the env":          {"app/package-lock.json", lockNPM, map[string]string{"app/.npmrc": "package-lock=${FAKE}\n"}, true},
		"npm, package-lock=true":             {"app/package-lock.json", lockNPM, map[string]string{"app/.npmrc": "package-lock=true\nregistry=https://registry.example.invalid/\n"}, false},
		"npm, frozen and others":             {"app/package-lock.json", lockNPM, map[string]string{"app/.npmrc": "# package-lock=false\nsave-exact=true\n"}, false},
		"npm, an .npmrc above":               {"app/package-lock.json", lockNPM, map[string]string{".npmrc": "package-lock=false\n"}, false},
		"pnpm, .npmrc lockfile=false":        {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/.npmrc": "lockfile=false\n"}, true},
		"pnpm, lockfile: false":              {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/pnpm-workspace.yaml": "packages:\n  - 'fake-*'\nlockfile: false\n"}, true},
		"pnpm, lockfileDir":                  {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/pnpm-workspace.yaml": "lockfileDir: ../fake\n"}, true},
		"pnpm, sharedWorkspaceLockfile":      {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/pnpm-workspace.yaml": "sharedWorkspaceLockfile: false\n"}, true},
		"pnpm, gitBranchLockfile":            {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/pnpm-workspace.yaml": "gitBranchLockfile: true # by branch\n"}, true},
		"pnpm, in braces":                    {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/pnpm-workspace.yaml": "{lockfile: false}\n"}, true},
		"pnpm, a comment after":              {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/pnpm-workspace.yaml": "lockfile: true # kept\n"}, false},
		"pnpm, lockfile: true":               {"app/pnpm-lock.yaml", fakePNPM9, map[string]string{"app/pnpm-workspace.yaml": "packages:\n  - 'fake-*'\nlockfile: true\nfrozenLockfile: true\n"}, false},
		"yarn 3, lockfileFilename above":     {"app/yarn.lock", fakeYarn4, map[string]string{".yarnrc.yml": "lockfileFilename: fake.lock\n"}, true},
		"yarn 3, lockfileFilename yarn.lock": {"app/yarn.lock", fakeYarn4, map[string]string{"app/.yarnrc.yml": "lockfileFilename: \"yarn.lock\"\n"}, false},
		"yarn 1, --no-lockfile":              {"app/yarn.lock", fakeYarn1, map[string]string{".yarnrc": "--install.no-lockfile true\n"}, true},
		"yarn 1, --frozen-lockfile":          {"app/yarn.lock", fakeYarn1, map[string]string{"app/.yarnrc": "--install.frozen-lockfile true\n"}, false},
		"composer, lock false":               {"app/composer.lock", lockComposer, map[string]string{"app/composer.json": `{"config": {"lock": false}}`}, true},
		"composer, lock \"false\"":           {"app/composer.lock", lockComposer, map[string]string{"app/composer.json": `{"config": {"lock": "false"}}`}, true},
		"composer, lock 0":                   {"app/composer.lock", lockComposer, map[string]string{"app/composer.json": `{"config": {"lock": 0}}`}, true},
		"composer, the last lock wins":       {"app/composer.lock", lockComposer, map[string]string{"app/composer.json": `{"config": {"lock": true, "lock": false}}`}, true},
		"composer, json not read":            {"app/composer.lock", lockComposer, map[string]string{"app/composer.json": `{"config": `}, true},
		"composer, lock true":                {"app/composer.lock", lockComposer, map[string]string{"app/composer.json": `{"config": {"lock": true, "Lock": false}}`}, false},
		"composer, no config":                {"app/composer.lock", lockComposer, map[string]string{"app/composer.json": `{"require": {}}`}, false},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{tc.lock: tc.lockFile}
			for k := range tc.settings {
				if k == "app/composer.json" {
					files[k] = `{"require": {}}` // the base has a manifest too
				}
			}
			base, baseSum := readAll(t, files)
			for k, v := range tc.settings {
				files[k] = v
			}
			got, sum := readAll(t, files)
			want := baseSum.Unresolved
			if tc.unsure {
				want++
			}
			if !slices.Equal(got, base) || sum.Unresolved != want || sum.Unsupported != baseSum.Unsupported {
				t.Errorf("%v, %d unresolved, %d unsupported; want %v, %d, %d", got, sum.Unresolved, sum.Unsupported, base, want, baseSum.Unsupported)
			}
		})
	}
}

// A settings file the engine does not read (a link, inside the root or out
// of it) is not known either.
func TestSettingsThatAreALink(t *testing.T) {
	for name, target := range map[string]func(root string) string{
		"inside":   func(string) string { return filepath.Join("..", "other.txt") },
		"absolute": func(root string) string { return filepath.Join(root, "other.txt") },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "app/package-lock.json", `{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.2.3"}}}`)
			write(t, root, "other.txt", "package-lock=true\n")
			symlink(t, target(root), filepath.Join(root, "app", ".npmrc"))
			var sum Summary
			if _, _, err := readLockfiles(context.Background(), root, 1<<20, &sum); err != nil || sum.Unresolved != 1 {
				t.Errorf("unresolved %d, %v; want 1", sum.Unresolved, err)
			}
		})
	}
}

// node_modules is passed over as the folder npm, pnpm or Yarn fills from the
// lockfile of its folder or of one above it. One with no lockfile there holds
// packages no lockfile gives, so it counts as unsupported, once.
func TestNodeModulesWithNoLockfile(t *testing.T) {
	inside := map[string]string{
		"web/node_modules/fake-a/package.json":      `{"name": "fake-a", "version": "1.0.0"}`,
		"web/node_modules/fake-a/package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/fake-b": {"version": "1.0.0"}}}`,
		"web/node_modules/fake-b/package.json":      `{"name": "fake-b", "version": "1.0.0"}`,
	}
	for name, tc := range map[string]struct {
		lock        string
		unsupported int
	}{
		"no lockfile":            {"", 1},
		"a lockfile beside":      {"web/package-lock.json", 0},
		"a lockfile above":       {"yarn.lock", 0},
		"a lockfile in a sister": {"other/pnpm-lock.yaml", 1},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{}
			for k, v := range inside {
				files[k] = v
			}
			switch tc.lock {
			case "web/package-lock.json":
				files[tc.lock] = `{"lockfileVersion": 3, "packages": {}}`
				files["web/package.json"] = `{"name": "fake-web"}`
			case "yarn.lock":
				files[tc.lock] = fakeYarn1
			case "other/pnpm-lock.yaml":
				files[tc.lock] = fakePNPM9
			}
			got, sum := readAll(t, files)
			if slices.Contains(got, "fake-b@1.0.0") || sum.Unsupported != tc.unsupported {
				t.Errorf("%v, %d unsupported; want nothing of node_modules and %d", got, sum.Unsupported, tc.unsupported)
			}
		})
	}
}

// Whatever a settings file holds, reading it does not fail, and one that
// names none of the settings, in any case and form, never makes a lockfile
// unsure.
func FuzzLockfileSettings(f *testing.F) {
	for _, s := range []string{"package-lock=false\n", "lockfile: false\n", "{lockfile: false}\n", "lockfileFilename: x\n", "--install.no-lockfile true\n", "registry=https://registry.example.invalid/\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, content string) {
		names := []string{"packagelock", "shrinkwrap", "lockfile", "lockfiledir", "sharedworkspacelockfile", "gitbranchlockfile", "mergegitbranchlockfilesbranchpattern", "lockfilefilename", "nolockfile"}
		plain := strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(content))
		named := false
		for _, n := range names {
			named = named || strings.Contains(plain, n)
		}
		for lock, settings := range map[string]string{"package-lock.json": ".npmrc", "pnpm-lock.yaml": "pnpm-workspace.yaml", "yarn.lock": ".yarnrc.yml"} {
			tr := &tree{files: map[string]string{"a/" + lock: "", "a/" + settings: content, ".yarnrc": content}}
			sib := newSiblings(tr.read)
			sib.kind = tr.kind
			if lockfilePassedOver("a/"+lock, sib) && !named {
				t.Fatalf("%s with %s %q: unsure, though it names no setting", lock, settings, content)
			}
		}
	})
}
