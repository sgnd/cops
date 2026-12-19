package dependency

import (
	"strings"
	"testing"
)

func extCompare(t *testing.T, eco, a, b string) int {
	t.Helper()
	va, err := parseVersionIn(eco, a)
	if err != nil {
		t.Fatalf("%s %q: %v", eco, a, err)
	}
	vb, err := parseVersionIn(eco, b)
	if err != nil {
		t.Fatalf("%s %q: %v", eco, b, err)
	}
	return compareVersion(va, vb)
}

// ascending says each version is lower than every one after it.
func ascending(t *testing.T, eco string, list ...string) {
	t.Helper()
	for i, a := range list {
		for _, b := range list[i+1:] {
			if c := extCompare(t, eco, a, b); c >= 0 {
				t.Errorf("%s: %q against %q = %d, want lower", eco, a, b, c)
			}
			if c := extCompare(t, eco, b, a); c <= 0 {
				t.Errorf("%s: %q against %q = %d, want higher", eco, b, a, c)
			}
		}
	}
}

// same says the versions are the same version, written two ways.
func same(t *testing.T, eco string, list ...string) {
	t.Helper()
	for _, b := range list[1:] {
		if c := extCompare(t, eco, list[0], b); c != 0 {
			t.Errorf("%s: %q against %q = %d, want equal", eco, list[0], b, c)
		}
	}
}

// The order of Maven's own ComparableVersion test, qualifiers first.
func TestMavenVersionOrder(t *testing.T) {
	ascending(t, ecosystemMaven,
		"1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11", "1-rc", "1-cr2",
		"1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123", "1-abc", "1-def", "1-pom-1", "1-1-snapshot", "1-1",
		"1-2", "1-123")
	ascending(t, ecosystemMaven, "1", "1.1", "1.2", "1.10", "2", "10")
	ascending(t, ecosystemMaven, "2.14.0", "2.14.1", "2.15.0", "2.16.0")
	ascending(t, ecosystemMaven, "5.3.20.RELEASE-snapshot", "5.3.20.RELEASE", "5.3.21")
	same(t, ecosystemMaven, "1", "1.0", "1.0.0", "1-ga", "1-final", "1-release", "1.0-0", "01")
	same(t, ecosystemMaven, "1.0-RC1", "1.0-rc1", "1.0-cr1")
	same(t, ecosystemMaven, "1-a1", "1-alpha-1")
	same(t, ecosystemMaven, "1-b2", "1-beta-2")
	same(t, ecosystemMaven, "1-m3", "1-milestone-3")
	// A list compares with nothing item by item, not by its first item only
	// (ComparableVersion of Maven 3.9, MNG-6964), so these are above 1.
	ascending(t, ecosystemMaven, "1", "1-ga.1")
	ascending(t, ecosystemMaven, "1", "1-0.1")
	ascending(t, ecosystemMaven, "1-ga-alpha", "1")
	// Maven's order is not transitive, and cops keeps it as it is: a string
	// is below a list, alpha below nothing, and a qualifier Maven does not
	// know above nothing (ComparableVersion of Maven 3.9.9). So a < 0a0 < 00
	// < a, where 0a0 is [[alpha]] and 00 is [].
	ascending(t, ecosystemMaven, "a", "0a0")
	ascending(t, ecosystemMaven, "0a0", "00")
	ascending(t, ecosystemMaven, "00", "a")
}

// The order PEP 440 gives as its example.
func TestPEP440VersionOrder(t *testing.T) {
	ascending(t, ecosystemPyPI,
		"1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2",
		"1.0b2.post345.dev456", "1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0+abc.7",
		"1.0+5", "1.0.post456.dev34", "1.0.post456", "1.1.dev1")
	ascending(t, ecosystemPyPI, "2.0", "1!0.5", "1!1.0", "2!0.1")
	ascending(t, ecosystemPyPI, "2.9", "2.10", "2.10.1", "10.0")
	same(t, ecosystemPyPI, "1.0", "1.0.0", "v1.0", "1.0.0.0")
	same(t, ecosystemPyPI, "1.0rc1", "1.0RC1", "1.0-c1", "1.0.pre1", "1.0_preview.1")
	same(t, ecosystemPyPI, "1.0-1", "1.0.post1", "1.0-rev1", "1.0r1")
	same(t, ecosystemPyPI, "1.0alpha", "1.0a0", "1.0.a")
	same(t, ecosystemPyPI, "1.0.post", "1.0.post0")
	same(t, ecosystemPyPI, "1.0.dev", "1.0.dev0")
}

func TestComposerVersionOrder(t *testing.T) {
	ascending(t, ecosystemPackagist, "1.0.0-alpha1", "1.0.0-alpha2", "1.0.0-beta1", "1.0.0-RC1", "1.0.0-RC2", "1.0.0",
		"1.0.0-p1", "1.0.0-p2", "1.0.1", "1.1.0", "1.10.0", "2.0.0")
	ascending(t, ecosystemPackagist, "1.0.0-alpha", "1.0.0-alpha1", "1.0.0-beta")
	same(t, ecosystemPackagist, "1.2.3", "v1.2.3", "1.2.3.0", "1.2.3-stable", "V1.2.3+build.5")
	same(t, ecosystemPackagist, "1.2", "1.2.0", "1.2.0.0")
	same(t, ecosystemPackagist, "2.0.0-a1", "2.0.0-alpha1", "2.0.0.0-alpha.1")
	same(t, ecosystemPackagist, "1.0.0-b2", "1.0.0-beta2")
	same(t, ecosystemPackagist, "1.0.0-pl1", "1.0.0-patch1", "1.0.0-p1")
	same(t, ecosystemPackagist, "1.0.0-rc1", "1.0.0-RC1")
	ascending(t, ecosystemPackagist, "5.4.0", "v5.4.1", "5.10.0")
}

// A version out of shape is refused, with no part of it kept.
func TestExtVersionsRefused(t *testing.T) {
	long := strings.Repeat("1.", 100) + "1"
	for eco, list := range map[string][]string{
		ecosystemMaven: {"", ".", "-", "1 0", "1\n0", "1\x1b[0m", "1;2", "1/2", "${v}", "1,2", "[1.0]", "é", long},
		ecosystemPyPI: {"", "x", "1.", ".1", "1..2", "1.0 0", "1.0\n", "1.0+", "1.0+a..b", "1.0-foo", "1.0.dev-x",
			"==1.0", "1.*", "1\x00", "1.0!", "1!", long},
		ecosystemPackagist: {"", "dev-main", "1.x-dev", "dev-main#abc", "abc", "1.2.3.4.5", "1..2", "1.0.0-dev",
			"1.0.0-beta1-dev", "1.0.0 beta", "1.0.0\n", "1.0.0-foo", "123456.0.0", "v", long},
	} {
		for _, s := range list {
			if v, err := parseVersionIn(eco, s); err == nil {
				t.Errorf("%s %q parsed: %+v", eco, s, v)
			}
		}
	}
}

// The "0" of an OSV range is lower than every version of any ecosystem.
func TestExtZeroIsLowest(t *testing.T) {
	for eco, low := range map[string]string{ecosystemMaven: "0.0.1", ecosystemPyPI: "0.dev1", ecosystemPackagist: "0.0.0-alpha1"} {
		z, err := parseVersionIn(eco, "0")
		if err != nil {
			t.Fatalf("%s: %v", eco, err)
		}
		v, err := parseVersionIn(eco, low)
		if err != nil {
			t.Fatalf("%s %q: %v", eco, low, err)
		}
		if compareVersion(z, v) >= 0 || compareVersion(v, z) <= 0 {
			t.Errorf("%s: zero against %q is not lower", eco, low)
		}
	}
}

// Go and npm still read by semantic versioning, so a version that is none is
// still refused for them.
func TestSemanticEcosystemsUnchanged(t *testing.T) {
	for _, eco := range []string{ecosystemGo, ecosystemNPM} {
		if _, err := parseVersionIn(eco, "1.0"); err == nil {
			t.Errorf("%s: 1.0 parsed", eco)
		}
		if _, err := parseVersionIn(eco, "1.0.0"); err != nil {
			t.Errorf("%s: %v", eco, err)
		}
	}
}

func FuzzExtVersionOrder(f *testing.F) {
	for _, s := range []string{"1.0", "1.0-rc1", "1.0.post1", "1!2.0+a.1", "1.2.3-p1", "1-alpha-2", "0", "v1.0.0-beta", "1-ga.1", "1-0.1"} {
		f.Add(s, "1.0", "1")
	}
	f.Fuzz(func(t *testing.T, a, b, c string) {
		for _, eco := range []string{ecosystemMaven, ecosystemPyPI, ecosystemPackagist} {
			va, ea := parseVersionIn(eco, a)
			vb, eb := parseVersionIn(eco, b)
			vc, ec := parseVersionIn(eco, c)
			if ea != nil || eb != nil || ec != nil {
				continue
			}
			if compareVersion(va, va) != 0 || compareVersion(va, vb) != -compareVersion(vb, va) {
				t.Fatalf("%s: %q against %q is not an order", eco, a, b)
			}
			// Transitive: a <= b <= c gives a <= c, and the same for >= and
			// =. Maven's own order is not (TestMavenVersionOrder).
			if eco == ecosystemMaven {
				continue
			}
			ab, bc, ac := compareVersion(va, vb), compareVersion(vb, vc), compareVersion(va, vc)
			if ab <= 0 && bc <= 0 && ac > 0 || ab >= 0 && bc >= 0 && ac < 0 || ab == 0 && bc == 0 && ac != 0 {
				t.Fatalf("%s: %q, %q, %q are not in order: %d %d %d", eco, a, b, c, ab, bc, ac)
			}
		}
	})
}
