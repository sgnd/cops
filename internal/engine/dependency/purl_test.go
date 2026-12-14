package dependency

import "testing"

func TestPURL(t *testing.T) {
	for _, c := range []struct{ eco, name, ver, want string }{
		{ecosystemGo, "example.invalid/fake/mod", "v1.2.3", "pkg:golang/example.invalid/fake/mod@v1.2.3"},
		{ecosystemGo, "example.invalid/Fake/mod", "v2.0.0+incompatible", "pkg:golang/example.invalid/Fake/mod@v2.0.0%2Bincompatible"},
		{ecosystemNPM, "fake-pkg", "1.0.0", "pkg:npm/fake-pkg@1.0.0"},
		{ecosystemNPM, "@fake-scope/fake-pkg", "1.0.0-rc.1", "pkg:npm/%40fake-scope/fake-pkg@1.0.0-rc.1"},
		{ecosystemNPM, "FakeLegacy", "0.1.0", "pkg:npm/fakelegacy@0.1.0"},
	} {
		if got := purlOf(c.eco, c.name, c.ver); got != c.want {
			t.Errorf("purlOf(%s, %s, %s) = %s, want %s", c.eco, c.name, c.ver, got, c.want)
		}
	}
}
