package dependency

import (
	"strings"
	"testing"
)

// affectedBy parses one advisory and says whether the package of ecosystem
// eco, named name, at version ver is covered, and the fix it names.
func affectedBy(t *testing.T, src, eco, name, ver string) (bool, string) {
	t.Helper()
	a, err := parseAdvisory([]byte(src))
	if err != nil {
		t.Fatalf("parseAdvisory: %v", err)
	}
	v, err := parseVersionIn(eco, ver)
	if err != nil {
		t.Fatalf("%s %q: %v", eco, ver, err)
	}
	hit, fix := false, ""
	for _, af := range a.affected {
		if af.ecosystem != eco || af.name != name {
			continue
		}
		if af.broken {
			t.Fatalf("entry is broken: %+v", af)
		}
		in, f := af.affects(v)
		hit = hit || in
		if in {
			fix = f
		}
	}
	return hit, fix
}

func TestMavenAdvisoryRangesUseMavenOrder(t *testing.T) {
	const src = `{"id": "GHSA-fake-mvn1-aaaa", "affected": [{"package": {"ecosystem": "Maven", "name": "org.example.invalid:fake-core"},
	  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}, {"introduced": "2.4"}, {"fixed": "2.12.2"}]}]}]}`
	for ver, want := range map[string]bool{
		"1.2.17": false, "2.0-alpha1": false, "2.0-beta9": true, "2.0": true, "2.3.0": true, "2.3.1": false,
		"2.3.1-sp1": false, "2.3": true, "2.4": true, "2.4-rc1": false, "2.10.0": true, "2.12.1": true, "2.12.2": false,
		"2.12.2.RELEASE": false, "3.0": false,
	} {
		if got, _ := affectedBy(t, src, ecosystemMaven, "org.example.invalid:fake-core", ver); got != want {
			t.Errorf("%s: covered = %v, want %v", ver, got, want)
		}
	}
	if _, fix := affectedBy(t, src, ecosystemMaven, "org.example.invalid:fake-core", "2.10.0"); fix != "2.12.2" {
		t.Errorf("fix = %q, want 2.12.2", fix)
	}
}

func TestPyPIAdvisoryUsesPEP440AndNormalizedNames(t *testing.T) {
	const src = `{"id": "GHSA-fake-pypi-aaaa", "affected": [{"package": {"ecosystem": "PyPI", "name": "Fake_Pkg.Extras"},
	  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0rc1"}]}],
	  "versions": ["3.0.post1"]}]}`
	name := "fake-pkg-extras"
	for ver, want := range map[string]bool{
		"0.1": true, "1.1.9": true, "1.2.0.dev1": true, "1.2.0a3": true, "1.2.0rc1": false, "1.2": false, "1.2.0.post1": false,
		"3.0.post1": true, "3.0": false,
	} {
		if got, _ := affectedBy(t, src, ecosystemPyPI, name, ver); got != want {
			t.Errorf("%s: covered = %v, want %v", ver, got, want)
		}
	}
	if _, fix := affectedBy(t, src, ecosystemPyPI, name, "1.0"); fix != "1.2.0rc1" {
		t.Errorf("fix = %q", fix)
	}
}

func TestPackagistAdvisoryUsesComposerOrderAndLowerCaseNames(t *testing.T) {
	const src = `{"id": "GHSA-fake-php1-aaaa", "affected": [{"package": {"ecosystem": "Packagist", "name": "Fake-Vendor/Fake-Pkg"},
	  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0-beta1"}, {"fixed": "1.4.2"}]}]}]}`
	for ver, want := range map[string]bool{
		"1.0.0-alpha2": false, "1.0.0-beta1": true, "v1.0.0": true, "1.4.1": true, "v1.4.2": false, "1.4.2-RC1": true,
		"1.4.2-p1": false, "2.0.0": false,
	} {
		if got, _ := affectedBy(t, src, ecosystemPackagist, "fake-vendor/fake-pkg", ver); got != want {
			t.Errorf("%s: covered = %v, want %v", ver, got, want)
		}
	}
}

// crates.io orders versions as Cargo does, by semantic versioning: the
// ordering rules of semver.org (item 11) decide, with build metadata left
// out. A range of type SEMVER or ECOSYSTEM is read the same way, and so is a
// list of versions.
func TestCratesIOAdvisoryRangesUseSemverOrder(t *testing.T) {
	const name = "fake-crate"
	for _, typ := range []string{"SEMVER", "ECOSYSTEM"} {
		src := `{"id": "RUSTSEC-2099-0001", "affected": [{"package": {"ecosystem": "crates.io", "name": "` + name + `"},
		  "ranges": [{"type": "` + typ + `", "events": [{"introduced": "1.0.0-alpha.1"}, {"fixed": "1.0.0-rc.1"}, {"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]}]}]}`
		for ver, want := range map[string]bool{
			"0.9.9": false, "1.0.0-alpha": false, "1.0.0-alpha.1": true, "1.0.0-alpha.beta": true, "1.0.0-beta": true,
			"1.0.0-beta.2": true, "1.0.0-beta.11": true, "1.0.0-rc.1": false, "1.0.0-rc.1+build.5": false, "1.0.0": false,
			"1.0.0-beta.2+exp.sha.5114f85": true, "1.9.0": false, "2.0.0-rc.1": false, "2.0.0": true, "2.0.0+build.1": true,
			"2.1.0": true, "2.1.0+build.1": true, "2.1.1": false, "10.0.0": false,
		} {
			if got, _ := affectedBy(t, src, ecosystemCratesIO, name, ver); got != want {
				t.Errorf("%s range, %s: covered = %v, want %v", typ, ver, got, want)
			}
		}
	}
	// A range that starts at 0.0.0-0, the lowest version in the order, and a
	// list of versions beside it.
	const src = `{"id": "RUSTSEC-2099-0002", "affected": [{"package": {"ecosystem": "crates.io", "name": "fake-crate"},
	  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}, {"fixed": "0.3.1"}]}], "versions": ["1.5.0", "1.6.0-pre.1"]}]}`
	for ver, want := range map[string]bool{
		"0.0.0-0": true, "0.0.0": true, "0.3.0": true, "0.3.1": false, "0.3.1-rc.1": true, "1.5.0": true, "1.5.0+build.1": true,
		"1.5.1": false, "1.6.0-pre.1": true, "1.6.0-pre.2": false,
	} {
		if got, _ := affectedBy(t, src, ecosystemCratesIO, name, ver); got != want {
			t.Errorf("list, %s: covered = %v, want %v", ver, got, want)
		}
	}
	if _, fix := affectedBy(t, src, ecosystemCratesIO, name, "0.2.0"); fix != "0.3.1" {
		t.Errorf("fix = %q, want 0.3.1", fix)
	}
}

// The names of crates.io are compared as the lock writes them.
func TestCratesIONamesAreAsGiven(t *testing.T) {
	if got := normalizeName(ecosystemCratesIO, "Fake_Crate-X"); got != "Fake_Crate-X" {
		t.Errorf("normalizeName = %q", got)
	}
}

// An entry whose version is out of shape for its ecosystem is broken, as one
// of Go or npm is, and its text is not kept.
func TestExtAdvisoryOutOfShapeIsBroken(t *testing.T) {
	for eco, events := range map[string]string{
		"Maven":     `{"introduced": "0"}, {"fixed": "1.0 beta"}`,
		"PyPI":      `{"introduced": "0"}, {"fixed": "one"}`,
		"Packagist": `{"introduced": "0"}, {"fixed": "dev-main"}`,
	} {
		src := `{"id": "GHSA-fake-ext0-aaaa", "affected": [{"package": {"ecosystem": "` + eco + `", "name": "fake"},
		  "ranges": [{"type": "ECOSYSTEM", "events": [` + events + `]}]}]}`
		a, err := parseAdvisory([]byte(src))
		if err != nil {
			t.Fatalf("%s: %v", eco, err)
		}
		if len(a.affected) != 1 || !a.affected[0].broken || len(a.affected[0].ranges) != 0 {
			t.Errorf("%s: %+v", eco, a.affected)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	for _, c := range []struct{ eco, in, want string }{
		{ecosystemPyPI, "Fake_Pkg.Extras", "fake-pkg-extras"},
		{ecosystemPyPI, "a--b__c..d-_.e", "a-b-c-d-e"},
		{ecosystemPyPI, "Django", "django"},
		{ecosystemPackagist, "Fake/Pkg_X", "fake/pkg_x"},
		{ecosystemMaven, "Org.Example:Fake-Core", "Org.Example:Fake-Core"},
		{ecosystemNPM, "Fake-A", "Fake-A"},
		{ecosystemGo, "Example.Invalid/Fake", "Example.Invalid/Fake"},
	} {
		if got := normalizeName(c.eco, c.in); got != c.want {
			t.Errorf("%s %q = %q, want %q", c.eco, c.in, got, c.want)
		}
	}
}

// What the advisory data of these ecosystems says about a package is held to
// the same text rules as the others: the fix is a version, shown as it is.
func TestExtFixTextHoldsOnlyAVersion(t *testing.T) {
	src := `{"id": "GHSA-fake-ext1-aaaa", "affected": [{"package": {"ecosystem": "Maven", "name": "a:b"},
	  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2\u001b[31m"}]}]}]}`
	a, err := parseAdvisory([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if !a.affected[0].broken {
		t.Error("an escape sequence in a version was kept")
	}
	if strings.Contains(fixText(ecosystemMaven, "1.0", "1.2", false), "\x1b") {
		t.Error("fix text")
	}
}
