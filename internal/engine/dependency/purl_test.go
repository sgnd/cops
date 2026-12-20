package dependency

import "testing"

func TestPURL(t *testing.T) {
	for _, c := range []struct{ eco, name, ver, want string }{
		{ecosystemGo, "example.invalid/fake/mod", "v1.2.3", "pkg:golang/example.invalid/fake/mod@v1.2.3"},
		{ecosystemGo, "example.invalid/Fake/mod", "v2.0.0+incompatible", "pkg:golang/example.invalid/Fake/mod@v2.0.0%2Bincompatible"},
		{ecosystemNPM, "fake-pkg", "1.0.0", "pkg:npm/fake-pkg@1.0.0"},
		{ecosystemNPM, "@fake-scope/fake-pkg", "1.0.0-rc.1", "pkg:npm/%40fake-scope/fake-pkg@1.0.0-rc.1"},
		{ecosystemNPM, "FakeLegacy", "0.1.0", "pkg:npm/fakelegacy@0.1.0"},
		{ecosystemMaven, "org.example.invalid:fake-core", "2.14.1", "pkg:maven/org.example.invalid/fake-core@2.14.1"},
		{ecosystemMaven, "Org.Example:Fake_Core", "1.0-SNAPSHOT+x", "pkg:maven/Org.Example/Fake_Core@1.0-SNAPSHOT%2Bx"},
		{ecosystemPyPI, "fake-pkg", "1.0.0", "pkg:pypi/fake-pkg@1.0.0"},
		{ecosystemPyPI, "fake-pkg", "1!2.0+local.1", "pkg:pypi/fake-pkg@1%212.0%2Blocal.1"},
		{ecosystemPackagist, "fake-vendor/fake-pkg", "v1.2.3", "pkg:composer/fake-vendor/fake-pkg@v1.2.3"},
		{ecosystemPackagist, "Fake-Vendor/Fake-Pkg", "1.2.3", "pkg:composer/fake-vendor/fake-pkg@1.2.3"},
		{ecosystemCratesIO, "fake-crate", "1.2.3", "pkg:cargo/fake-crate@1.2.3"},
		{ecosystemCratesIO, "Fake_Crate", "2.0.0-rc.1+build.5", "pkg:cargo/Fake_Crate@2.0.0-rc.1%2Bbuild.5"},
	} {
		if got := purlOf(c.eco, c.name, c.ver); got != c.want {
			t.Errorf("purlOf(%s, %s, %s) = %s, want %s", c.eco, c.name, c.ver, got, c.want)
		}
	}
}
