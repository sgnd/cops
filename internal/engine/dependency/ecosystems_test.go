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
