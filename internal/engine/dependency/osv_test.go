package dependency

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// adv is a fake OSV advisory with one npm entry for fake-pkg.
func adv(id, entry string) string {
	return `{"id": "` + id + `", "summary": "Fake flaw in fake-pkg",
	  "affected": [{"package": {"ecosystem": "npm", "name": "fake-pkg"}, ` + entry + `}]}`
}

func mustAdvisory(t *testing.T, src string) *advisory {
	t.Helper()
	a, err := parseAdvisory([]byte(src))
	if err != nil {
		t.Fatalf("parseAdvisory: %v", err)
	}
	return a
}

// Each row is one entry and the versions it does and does not cover.
func TestAffects(t *testing.T) {
	for _, c := range []struct {
		name, entry string
		in, out     []string
		fixFor      map[string]string // version -> lowest fix above it
	}{
		{
			name:   "introduced 0, fixed exclusive",
			entry:  `"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]`,
			in:     []string{"0.0.0", "0.0.0-0", "1.1.9", "1.2.0-rc.1"},
			out:    []string{"1.2.0", "1.2.1", "2.0.0", "1.2.0+build"},
			fixFor: map[string]string{"1.1.9": "1.2.0"},
		},
		{
			name:   "last_affected inclusive",
			entry:  `"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.4.0"}]}]`,
			in:     []string{"1.0.0", "1.4.0", "1.4.0+build"},
			out:    []string{"0.9.9", "1.0.0-rc.1", "1.4.1", "1.4.1-0"},
			fixFor: map[string]string{"1.4.0": ""},
		},
		{
			name:   "two windows in one range, events out of order",
			entry:  `"ranges": [{"type": "SEMVER", "events": [{"fixed": "3.1.0"}, {"introduced": "1.0.0"}, {"introduced": "3.0.0"}, {"fixed": "1.5.0"}]}]`,
			in:     []string{"1.0.0", "1.4.9", "3.0.0", "3.0.9"},
			out:    []string{"0.1.0", "1.5.0", "2.9.9", "3.1.0"},
			fixFor: map[string]string{"1.2.0": "1.5.0", "3.0.5": "3.1.0"},
		},
		{
			name:  "introduced with no end",
			entry: `"ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}]}]`,
			in:    []string{"2.0.0", "99.0.0"},
			out:   []string{"1.9.9", "2.0.0-alpha"},
		},
		{
			name: "two ranges, the lowest fix above the version",
			entry: `"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]},
			                  {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}]`,
			in:     []string{"1.0.0", "1.6.0"},
			out:    []string{"2.0.0"},
			fixFor: map[string]string{"1.0.0": "1.5.0", "1.6.0": "2.0.0"},
		},
		{
			name:  "explicit versions",
			entry: `"versions": ["1.0.0", "1.0.2"]`,
			in:    []string{"1.0.0", "1.0.2", "1.0.2+build"},
			out:   []string{"1.0.1", "1.0.3", "1.0.0-rc.1"},
		},
		{
			name:  "git ranges are not read",
			entry: `"ranges": [{"type": "GIT", "repo": "https://example.invalid/fake", "events": [{"introduced": "0"}, {"fixed": "abc123"}]}]`,
			out:   []string{"1.0.0"},
		},
		{
			name:  "same version introduced and fixed is empty",
			entry: `"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.0"}]}]`,
			out:   []string{"1.0.0", "0.9.0", "1.1.0"},
		},
		{
			name:  "pseudo-versions of Go",
			entry: `"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.0.0-20210101000000-bbbbbbbbbbbb"}]}]`,
			in:    []string{"v0.0.0-20200101000000-aaaaaaaaaaaa"},
			out:   []string{"v0.0.0-20220101000000-aaaaaaaaaaaa", "v0.1.0"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := mustAdvisory(t, adv("GHSA-fake-fake-fake", c.entry))
			if len(a.affected) != 1 {
				t.Fatalf("%d entries", len(a.affected))
			}
			for _, s := range c.in {
				if hit, _ := a.affected[0].affects(mustVersion(t, s)); !hit {
					t.Errorf("%s is not covered, want covered", s)
				}
			}
			for _, s := range c.out {
				if hit, _ := a.affected[0].affects(mustVersion(t, s)); hit {
					t.Errorf("%s is covered, want not covered", s)
				}
			}
			for s, want := range c.fixFor {
				if _, fix := a.affected[0].affects(mustVersion(t, s)); fix != want {
					t.Errorf("fix for %s = %q, want %q", s, fix, want)
				}
			}
		})
	}
}

func TestAdvisoryFields(t *testing.T) {
	src := `{"id": "GHSA-fake-fake-fake", "aliases": ["CVE-2099-20001", "CVE-2099-10001", "OSV-FAKE-1", "CVE-bad"],
	  "summary": "Fake\u202e flaw\n\u200bin fake-pkg",
	  "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
	               {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"}],
	  "database_specific": {"severity": "LOW"},
	  "affected": [
	    {"package": {"ecosystem": "npm", "name": "fake-pkg"}, "versions": ["1.0.0"],
	     "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
	    {"package": {"ecosystem": "RubyGems", "name": "../not read"}, "versions": ["not a version"]}
	  ]}`
	a := mustAdvisory(t, src)
	if !slices.Equal(a.cves, []string{"CVE-2099-10001", "CVE-2099-20001"}) {
		t.Errorf("cve = %q, want the CVE aliases in order", a.cves)
	}
	if a.title != "Fake flaw in fake-pkg" {
		t.Errorf("title = %q", a.title)
	}
	if a.severity != finding.SeverityCritical {
		t.Errorf("severity = %v, want critical from the highest CVSS 3 vector", a.severity)
	}
	if len(a.affected) != 1 {
		t.Errorf("%d entries, want the npm one only", len(a.affected))
	}
}

func TestAdvisorySeverityFallbacks(t *testing.T) {
	for _, c := range []struct {
		extra string
		want  finding.Severity
	}{
		{`"database_specific": {"severity": "MODERATE"}`, finding.SeverityMedium},
		{`"database_specific": {"severity": "HIGH"}, "severity": [{"type": "CVSS_V3", "score": "not a vector"}]`, finding.SeverityHigh},
		{`"database_specific": {"severity": 7}`, finding.SeverityUnrated},
		{`"database_specific": {"severity": "a fake word"}`, finding.SeverityUnrated},
		{`"database_specific": ["odd"]`, finding.SeverityUnrated},
		{`"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}]`, finding.SeverityInfo},
		{`"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]`, finding.SeverityHigh},
		{`"aliases": []`, finding.SeverityUnrated},
	} {
		src := `{"id": "GHSA-fake-fake-fake", ` + c.extra + `, "affected": []}`
		if got := mustAdvisory(t, src).severity; got != c.want {
			t.Errorf("%s: severity = %v, want %v", c.extra, got, c.want)
		}
	}
}

func TestAdvisoryEdges(t *testing.T) {
	a := mustAdvisory(t, `{"id": "GO-2099-0001", "affected": [{"package": {"ecosystem": "Go", "name": "example.invalid/fake"}, "versions": ["1.0.0"]}]}`)
	if a.title != "known vulnerability GO-2099-0001" || len(a.cves) != 0 {
		t.Errorf("title %q cves %q", a.title, a.cves)
	}
	w := mustAdvisory(t, `{"id": "GHSA-fake-fake-fake", "withdrawn": "2099-01-01T00:00:00Z", `+
		`"affected": [{"package": {"ecosystem": "npm", "name": "fake-pkg"}, "versions": ["1.0.0"]}]}`)
	if len(w.affected) != 0 {
		t.Error("a withdrawn advisory has entries")
	}
	long := mustAdvisory(t, adv("GHSA-fake-fake-fake", `"versions": []`))
	long.title = cleanTitle(strings.Repeat("x", 10_000))
	if len(long.title) != maxTitle {
		t.Errorf("title of %d bytes", len(long.title))
	}
}

func TestAdvisoryRefused(t *testing.T) {
	big := "1" + strings.Repeat("0", 400)
	for name, src := range map[string]string{
		"not json":            `{"id": `,
		"array":               `[{"id": "GHSA-fake-fake-fake"}]`,
		"no id":               `{"affected": []}`,
		"id with space":       `{"id": "GHSA fake"}`,
		"id with newline":     `{"id": "GHSA-fake\n"}`,
		"id too long":         `{"id": "` + strings.Repeat("A", 200) + `"}`,
		"id a number":         `{"id": ` + big + `}`,
		"no package name":     `{"id": "GHSA-fake-fake-fake", "affected": [{"package": {"ecosystem": "npm"}}]}`,
		"event number":        adv("GHSA-fake-fake-fake", `"ranges": [{"type": "SEMVER", "events": [{"introduced": 0}]}]`),
		"huge number version": adv("GHSA-fake-fake-fake", `"versions": [`+big+`]`),
		"deep nesting":        `{"id": "GHSA-fake-fake-fake", "x": ` + strings.Repeat("[", 20000) + strings.Repeat("]", 20000) + `}`,
	} {
		if _, err := parseAdvisory([]byte(src)); err != errAdvisory {
			t.Errorf("%s: err = %v, want the fixed error", name, err)
		}
	}
}

// What does not parse in an entry leaves the rest of it in use, and the
// entry says so.
func TestAdvisoryBrokenEntry(t *testing.T) {
	for name, src := range map[string]string{
		"nothing to match":      adv("GHSA-fake-fake-fake", `"versions": []`),
		"only commits":          adv("GHSA-fake-fake-fake", `"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]`),
		"no start":              adv("GHSA-fake-fake-fake", `"versions": ["1.0.0"], "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.0.0"}]}]`),
		"another kind of range": adv("GHSA-fake-fake-fake", `"versions": ["1.0.0"], "ranges": [{"type": "FAKE", "events": [{"introduced": "0"}]}]`),
		"event two keys":        adv("GHSA-fake-fake-fake", `"ranges": [{"type": "SEMVER", "events": [{"introduced": "0", "fixed": "1.0.0"}]}]`),
		"event unknown key":     adv("GHSA-fake-fake-fake", `"ranges": [{"type": "SEMVER", "events": [{"started": "0"}]}]`),
		"event empty":           adv("GHSA-fake-fake-fake", `"ranges": [{"type": "SEMVER", "events": [{}]}]`),
		"event bad version":     adv("GHSA-fake-fake-fake", `"ranges": [{"type": "SEMVER", "events": [{"introduced": "^1.0.0"}]}]`),
		"fixed at 0":            adv("GHSA-fake-fake-fake", `"ranges": [{"type": "SEMVER", "events": [{"fixed": "0"}]}]`),
		"bad listed version":    adv("GHSA-fake-fake-fake", `"versions": ["1.0.0.0"]`),
	} {
		a, err := parseAdvisory([]byte(src))
		if err != nil || len(a.affected) != 1 || !a.affected[0].broken {
			t.Errorf("%s: %+v, %v; want one broken entry", name, a, err)
		}
	}
	a := mustAdvisory(t, adv("GHSA-fake-fake-fake", `"versions": ["odd", "3.0.0"], "ranges": [{"type": "SEMVER", "events": [{"introduced": "odd"}]},
	  {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]`))
	for v, want := range map[string]bool{"1.5.0": true, "2.0.0": false, "3.0.0": true} {
		if got, _ := a.affected[0].affects(mustVersion(t, v)); got != want {
			t.Errorf("%s = %v, want %v", v, got, want)
		}
	}
}

// Advisories are written by hand and often leave out the last numbers.
func TestAdvisoryShortVersions(t *testing.T) {
	a := mustAdvisory(t, adv("GHSA-fake-fake-fake", `"versions": ["9.1"], "ranges": [
	  {"type": "SEMVER", "events": [{"introduced": "4"}, {"last_affected": "4.2"}]},
	  {"type": "SEMVER", "events": [{"introduced": "6.0"}, {"fixed": "v6.5"}]},
	  {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc"}]},
	  {"type": "SEMVER", "events": [{"introduced": "20"}, {"last_affected": "20"}]},
	  {"type": "SEMVER", "events": [{"introduced": "8.1-rc2"}, {"last_affected": "8.1rc4"}]}]`))
	if a.affected[0].broken {
		t.Fatal("a short version is not read")
	}
	for v, want := range map[string]string{"3.9.9": "", "4.0.0": "yes", "4.2.17": "yes", "4.2." + strings.Repeat("9", 100): "yes", "4.3.0": "", "20.7.1": "yes", "21.0.0": "", "5.9.0": "",
		"6.0.0": "6.5.0", "6.4.9": "6.5.0", "6.5.0": "", "8.1.0-rc1": "", "8.1.0-rc3": "yes", "8.1.0": "", "9.1.0": "yes", "9.1.1": ""} {
		hit, fix := a.affected[0].affects(mustVersion(t, v))
		if hit != (want != "") || want != "yes" && fix != want {
			t.Errorf("%s = %v, fix %q; want %q", v, hit, fix, want)
		}
	}
}

func FuzzParseAdvisory(f *testing.F) {
	f.Add([]byte(adv("GHSA-fake-fake-fake", `"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]`)))
	f.Add([]byte(adv("GHSA-fake-fake-fake", `"versions": ["1.0.0"]`)))
	f.Fuzz(func(t *testing.T, src []byte) {
		a, err := parseAdvisory(src)
		if err != nil {
			return
		}
		if !advisoryIDRe.MatchString(a.id) || slices.ContainsFunc(a.cves, func(c string) bool { return !cveRe.MatchString(c) }) || a.title != cleanTitle(a.title) {
			t.Fatalf("an advisory field out of shape")
		}
		for _, af := range a.affected {
			for _, v := range []string{"0.0.0", "1.0.0", "1.0.0-rc.1"} {
				if _, fix := af.affects(mustVersion(t, v)); fix != "" {
					if _, err := parseVersion(fix); err != nil {
						t.Fatalf("a fix out of shape: %q", fix)
					}
				}
			}
		}
	})
}

// The versions lists of Maven, PyPI and Packagist advisories hold tags that
// are no version of the ecosystem, such as 2.6.0-cu124 or release-1.7.4. No
// version cops reads can equal one, so they are passed over and the entry
// stays in use. A range stays strict, and so do Go and npm.
func TestAdvisoryVersionsThatAreNoVersion(t *testing.T) {
	entry := func(eco, body string) string {
		return `{"id": "GHSA-fake-fake-fake", "summary": "Fake", "affected": [{"package": {"ecosystem": "` + eco + `", "name": "fake-pkg"}, ` + body + `}]}`
	}
	for eco, c := range map[string]struct{ odd, hit, miss string }{
		ecosystemPyPI:      {`"2.6.0-cu124", "release-1.7.4"`, "1.0", "1.1"},
		ecosystemMaven:     {`"release~1.7.4", "1.0 beta"`, "1.0", "1.1"},
		ecosystemPackagist: {`"release/1.7.4", "2.x branch"`, "1.0.0", "1.1.0"},
	} {
		a := mustAdvisory(t, entry(eco, `"versions": [`+c.odd+`, " `+c.hit+` "]`))
		af := a.affected[0]
		if af.broken {
			t.Errorf("%s: a tag in the list breaks the entry", eco)
		}
		for v, want := range map[string]bool{c.hit: true, c.miss: false} {
			pv, err := parseVersionIn(eco, v)
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := af.affects(pv); got != want {
				t.Errorf("%s %s = %v, want %v", eco, v, got, want)
			}
		}
		// A version too long to read may still equal one that is not.
		long := mustAdvisory(t, entry(eco, `"versions": ["2.0", "1`+strings.Repeat(".0", maxVersionLen)+`"]`))
		if !long.affected[0].broken {
			t.Errorf("%s: a version over the length limit is passed over", eco)
		}
		// A range is not passed over.
		r := mustAdvisory(t, entry(eco, `"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1~x"}]}]`))
		if !r.affected[0].broken {
			t.Errorf("%s: a range that does not parse is not broken", eco)
		}
	}
	for _, eco := range []string{ecosystemGo, ecosystemNPM} {
		if a := mustAdvisory(t, entry(eco, `"versions": ["release-1.7.4", "1.0.0"]`)); !a.affected[0].broken {
			t.Errorf("%s: a version that does not parse is passed over", eco)
		}
	}
}
