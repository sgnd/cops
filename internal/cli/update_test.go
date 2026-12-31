package cli

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/advisory"
	"github.com/sgnd/cops/internal/out"
)

func TestUpdate(t *testing.T) {
	defer func() { updateData = advisory.Update }()
	var dir string
	updateData = func(_ context.Context, d string, say func(string)) ([]advisory.Result, error) {
		dir = d
		say("fetching fake")
		return []advisory.Result{{Name: "fake", Entries: 7}}, nil
	}
	r := run(t, true, "update", "--data")
	if e := decode(t, r.stdout); r.code != out.ExitOK || !e.OK || !strings.Contains(string(e.Data), `"entries":7`) || !strings.Contains(r.stderr, "fetching fake") {
		t.Errorf("update --data: %+v", r)
	}
	if dir != filepath.Join(os.Getenv("COPS_HOME"), "data") {
		t.Errorf("the folder is %q", dir)
	}
	updateData = func(context.Context, string, func(string)) ([]advisory.Result, error) {
		return []advisory.Result{{Name: "fake", Error: "broken line"}}, errors.New("1 of 1 files were not updated")
	}
	r = run(t, true, "update", "--data")
	if e := decode(t, r.stdout); r.code != out.ExitError || e.Error == nil || e.Error.Code != "DATA" || !strings.Contains(e.Error.Message, "broken line") {
		t.Errorf("a failed update: %+v", r)
	}
	// cops itself is not updated, and nothing is fetched for a wrong flag.
	updateData = func(context.Context, string, func(string)) ([]advisory.Result, error) {
		t.Error("fetched")
		return nil, nil
	}
	if e := decode(t, run(t, true, "update").stdout); e.Error == nil || e.Error.Code != "COMING_SOON" {
		t.Errorf("update = %+v", e)
	}
	for _, args := range [][]string{{"--data", "hunter2"}, {"--hunter2"}, {"--data", "--timeout", "0s"}} {
		r := run(t, true, append([]string{"update"}, args...)...)
		if r.code != out.ExitUsage || strings.Contains(r.stdout, "hunter2") {
			t.Errorf("update %v: %+v", args, r)
		}
	}
}

// Without --data the answer stays COMING_SOON, and its hint says how to get a
// newer cops today: the install line of the README, and what the installer
// takes for a version. It names no version of its own, which would go stale.
func TestUpdateSaysHowToGetANewerCops(t *testing.T) {
	updateData = func(context.Context, string, func(string)) ([]advisory.Result, error) {
		t.Error("fetched")
		return nil, nil
	}
	t.Cleanup(func() { updateData = advisory.Update })
	const install = "curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/cops/main/install.sh | sh"
	if !strings.Contains(readFile(t, "../../README.md"), "\n"+install) {
		t.Errorf("the README does not have the install line %q", install)
	}
	r := run(t, true, "update")
	e := decode(t, r.stdout)
	if r.code != out.ExitError || e.Error == nil || e.Error.Code != "COMING_SOON" {
		t.Fatalf("update: %+v", r)
	}
	person := run(t, false, "update")
	if person.code != out.ExitError || !strings.Contains(person.stderr, "\nhint: "+e.Error.Hint+"\n") {
		t.Errorf("person: %+v, want the hint %q", person, e.Error.Hint)
	}
	for _, want := range []string{
		install, "newest release candidate while there is no full release", "| COPS_VERSION=vX.Y.Z sh", "vX.Y.Z-rc.N",
		"cops_windows_amd64.zip from https://github.com/sgnd/cops/releases", "cops update --data",
	} {
		if !strings.Contains(e.Error.Hint, want) {
			t.Errorf("the hint lacks %q: %s", want, e.Error.Hint)
		}
	}
	if v := regexp.MustCompile(`v[0-9]+\.[0-9]`).FindString(strings.ReplaceAll(e.Error.Hint, "--tlsv1.2", "")); v != "" {
		t.Errorf("the hint names the version %s: %s", v, e.Error.Hint)
	}
}

// The data in the cops folder is used without a flag, and says its age.
func TestBlueCheckUsesTheDataOfTheHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("COPS_HOME", home)
	root := tree(t, map[string]string{"package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/fake-a": {"version": "1.2.3"}}}`})
	_, _, stdout := check(t, "blue", "check", root)
	if !strings.Contains(stdout, "cops update --data once") {
		t.Errorf("without data: %s", stdout)
	}

	zipped := func(name, content string) {
		p := filepath.Join(home, "data", "osv", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		z := zip.NewWriter(f)
		w, err := z.Create("a.json")
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, content)
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	}
	zipped("npm.zip", `{"id": "MAL-2099-1", "aliases": ["CVE-2000-1111"], "affected": [{"package": {"ecosystem": "npm", "name": "fake-a"}, "versions": ["1.2.3"]}]}`)
	// With a part of the data the packages fail, and the rest is checked.
	code, a, stdout := check(t, "blue", "check", root)
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-failed"}) || !strings.Contains(stdout, "a part of the advisory data is missing") || !strings.Contains(stdout, "packages were not checked") ||
		!strings.Contains(stdout, "a file of the advisory data is missing or damaged; run cops update --data to fetch it again") {
		t.Errorf("with a part of the data: exit %d, %s", code, stdout)
	}
	for _, k := range a.Kinds {
		if (k.Status == "failed") != (k.Kind == "dependency") {
			t.Errorf("%s is %s", k.Kind, k.Status)
		}
	}

	// Go's file also has advisories that name an npm package. They do not
	// make up for npm's own file.
	npmFile := filepath.Join(home, "data", "osv", "npm.zip")
	if err := os.Rename(npmFile, npmFile+".away"); err != nil {
		t.Fatal(err)
	}
	zipped("Go.zip", `{"id": "GHSA-2", "affected": [{"package": {"ecosystem": "Go", "name": "x"}, "versions": ["1.2.3"]}, {"package": {"ecosystem": "npm", "name": "other"}, "versions": ["1.2.3"]}]}`)
	for _, n := range []string{"kev.json", "epss.csv.gz"} {
		data := []byte(`{"count": 1, "vulnerabilities": [{"cveID": "CVE-2000-1111"}]}`)
		if n != "kev.json" {
			var b bytes.Buffer
			g := gzip.NewWriter(&b)
			io.WriteString(g, "cve,epss,percentile\nCVE-2000-1111,0.5,0.5\n")
			g.Close()
			data = b.Bytes()
		}
		if err := os.WriteFile(filepath.Join(home, "data", n), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code, a, stdout := check(t, "blue", "check", root); code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-failed"}) {
		t.Errorf("without npm's file: exit %d, %s", code, stdout)
	}
	gomod := tree(t, map[string]string{"go.mod": "module m\n\ngo 1.21\n\nrequire example.com/y v1.0.0\n"})
	if code, _, stdout := check(t, "blue", "check", gomod); code != out.ExitOK {
		t.Errorf("a Go project without npm's file: exit %d, %s", code, stdout)
	}
	if err := os.Rename(npmFile+".away", npmFile); err != nil {
		t.Fatal(err)
	}

	zipped("Go.zip", `{"id": "GO-1", "affected": [{"package": {"ecosystem": "Go", "name": "x"}, "versions": ["1.2.3"]}]}`)
	if err := os.WriteFile(filepath.Join(home, "data", "kev.json"), []byte(`{"count": 1, "vulnerabilities": [{"cveID": "CVE-2000-1111"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(home, "data", "epss.csv.gz"))
	if err != nil {
		t.Fatal(err)
	}
	g := gzip.NewWriter(f)
	io.WriteString(g, "cve,epss,percentile\nCVE-2000-1111,0.5,0.5\n")
	if err := errors.Join(g.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"osv/npm.zip", "osv/Go.zip", "kev.json", "epss.csv.gz"} {
		if err := os.WriteFile(filepath.Join(home, "data", n+".fetched"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, a, stdout = check(t, "blue", "check", root)
	if len(a.Findings) != 1 || !strings.Contains(stdout, `"epss":0.5`) {
		t.Errorf("findings %s", stdout)
	}
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"severity-high", "known-exploited"}) || len(a.Findings) != 1 || !strings.Contains(stdout, "fetched on "+time.Now().UTC().Format(time.DateOnly)) {
		t.Errorf("exit %d, %s", code, stdout)
	}

	// A folder that is named is used in its place.
	other := tree(t, map[string]string{"a.json": `{"id": "GHSA-1", "affected": [{"package": {"ecosystem": "npm", "name": "other"}, "versions": ["1.0.0"]}]}`})
	if code, a, stdout := check(t, "blue", "check", root, "--advisories", other); code != out.ExitOK || len(a.Findings) != 0 || strings.Contains(stdout, "fetched on") {
		t.Errorf("--advisories: exit %d, %s", code, stdout)
	}
}

func TestAgeNote(t *testing.T) {
	now := time.Date(2099, 1, 20, 12, 0, 0, 0, time.UTC)
	if n := ageNote(now.Add(-6*24*time.Hour), now); !strings.Contains(n, "fetched on 2099-01-14") {
		t.Error(n)
	}
	for _, at := range []time.Time{{}, now.Add(48 * time.Hour)} {
		if n := ageNote(at, now); !strings.Contains(n, "not known how old") {
			t.Error(n)
		}
	}
	if n := ageNote(now.Add(-7*24*time.Hour), now); !strings.Contains(n, "7 days old") || !strings.Contains(n, "cops update --data") {
		t.Error(n)
	}
}

// zipOf writes a zip file with one advisory in it, as OSV gives its data out.
func zipOf(t *testing.T, p, advisory string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	w, err := z.Create("a.json")
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(w, advisory)
	if err := errors.Join(z.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
}

// A project of Maven, PyPI, Packagist or crates.io is checked with the data of
// its own ecosystem, and fails, never clean, when that file was not fetched:
// data fetched before these ecosystems were read has only Go and npm.
func TestBlueCheckReadsPomRequirementsComposerAndCargoWithTheirData(t *testing.T) {
	home := t.TempDir()
	t.Setenv("COPS_HOME", home)
	osvDir := filepath.Join(home, "data", "osv")
	zipOf(t, filepath.Join(osvDir, "Go.zip"), `{"id": "GO-1", "affected": [{"package": {"ecosystem": "Go", "name": "x"}, "versions": ["1.2.3"]}]}`)
	zipOf(t, filepath.Join(osvDir, "npm.zip"), `{"id": "GHSA-1", "affected": [{"package": {"ecosystem": "npm", "name": "x"}, "versions": ["1.2.3"]}]}`)
	var epss bytes.Buffer
	g := gzip.NewWriter(&epss)
	io.WriteString(g, "cve,epss,percentile\nCVE-2000-1111,0.5,0.5\n")
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	for n, data := range map[string][]byte{"kev.json": []byte(`{"count": 1, "vulnerabilities": [{"cveID": "CVE-2000-1111"}]}`), "epss.csv.gz": epss.Bytes()} {
		if err := os.WriteFile(filepath.Join(home, "data", n), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := tree(t, map[string]string{
		"pom.xml":          `<project><dependencies><dependency><groupId>org.example.invalid</groupId><artifactId>fake-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`,
		"requirements.txt": "fake-py==1.0\nfake-open\n",
		"composer.lock":    `{"packages": [{"name": "fake-vendor/fake-pkg", "version": "1.4.1"}]}`,
		"Cargo.lock":       "version = 4\n\n[[package]]\nname = \"fake-crate\"\nversion = \"1.4.1\"\nsource = \"sparse+https://index.crates.io/\"\n",
	})
	code, a, stdout := check(t, "blue", "check", root)
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-failed"}) || !strings.Contains(stdout, "a part of the advisory data is missing") {
		t.Errorf("with the data of Go and npm only: exit %d, %s", code, stdout)
	}
	zipOf(t, filepath.Join(osvDir, "Maven.zip"), `{"id": "GHSA-m", "database_specific": {"severity": "HIGH"}, "affected": [{"package": {"ecosystem": "Maven", "name": "org.example.invalid:fake-core"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.15.0"}]}]}]}`)
	zipOf(t, filepath.Join(osvDir, "PyPI.zip"), `{"id": "GHSA-p", "database_specific": {"severity": "HIGH"}, "affected": [{"package": {"ecosystem": "PyPI", "name": "Fake_Py"}, "versions": ["1.0"]}]}`)
	zipOf(t, filepath.Join(osvDir, "Packagist.zip"), `{"id": "GHSA-c", "database_specific": {"severity": "HIGH"}, "affected": [{"package": {"ecosystem": "Packagist", "name": "fake-vendor/fake-pkg"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.4.2"}]}]}]}`)
	code, a, stdout = check(t, "blue", "check", root)
	if code != out.ExitGateFailed || !slices.Equal(a.Gate.FailedRules, []string{"kind-failed"}) || !strings.Contains(stdout, "a part of the advisory data is missing") {
		t.Errorf("without the data of crates.io: exit %d, %s", code, stdout)
	}
	zipOf(t, filepath.Join(osvDir, "crates.io.zip"), `{"id": "RUSTSEC-2099-0001", "database_specific": {"severity": "HIGH"}, "affected": [{"package": {"ecosystem": "crates.io", "name": "fake-crate"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}, {"fixed": "1.4.2"}]}]}]}`)
	code, a, stdout = check(t, "blue", "check", root)
	var rules []string
	for _, f := range a.Findings {
		rules = append(rules, f.Rule)
	}
	slices.Sort(rules)
	// One requirement has no version, so the kind is incomplete as well.
	if code != out.ExitGateFailed || !slices.Equal(rules, []string{"GHSA-c", "GHSA-m", "GHSA-p", "RUSTSEC-2099-0001"}) ||
		!slices.Equal(a.Gate.FailedRules, []string{"kind-incomplete", "severity-high"}) || !strings.Contains(stdout, `"unresolved":1`) ||
		!strings.Contains(stdout, "dependency: 1 dependency has no version cops can tell") {
		t.Errorf("with their data: exit %d, rules %v, %s", code, rules, stdout)
	}
}
