package dependency

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// zipOf is a zip file with the given files, as OSV gives its data out.
func zipOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, content := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const malware = `{"id": "MAL-2099-1", "summary": "Malicious code in fake-a (npm)",
  "affected": [{"package": {"ecosystem": "npm", "name": "fake-a"}, "versions": ["1.2.3"]}]}`

func rules(fs []finding.Finding) []string {
	var rs []string
	for _, f := range fs {
		rs = append(rs, f.Rule)
	}
	return rs
}

// A zip file gives what its files give in a folder, and every one of many
// is read.
func TestPackInAZipFile(t *testing.T) {
	root, pack := fixture(t)
	want, _ := scan(t, New(Config{Pack: pack}), root)
	files := map[string]string{"a.json": advNPM, "b.json": advGo, "c.json": advOther, "notes.txt": "x"}
	for i := range 9000 {
		files[fmt.Sprintf("n%d.json", i)] = adv(fmt.Sprintf("GHSA-n-%d", i), `"versions": ["1.0.0"]`)
	}
	zipped := t.TempDir()
	write(t, zipped, "npm.zip", zipOf(t, files))
	got, sum := scan(t, New(Config{Pack: zipped}), root)
	if fmt.Sprint(got) != fmt.Sprint(want) || sum.Advisories != 9003 || sum.Unreadable != 0 {
		t.Errorf("%d findings, %+v; want those of the folder", len(got), sum)
	}
	if n, err := CheckPack(context.Background(), filepath.Join(zipped, "npm.zip"), "npm"); n.Total() != 9002 || n.Kinds["GHSA"] != 9002 || n.Unreadable != 0 || err != nil {
		t.Errorf("CheckPack = %v, %v", n, err)
	}
	if n, err := CheckPack(context.Background(), writeTo(t, zipOf(t, map[string]string{"a.json": advNPM, "b.json": advGo, "c.json": malware, "d.json": "x", "e.json": `{"id": "PART-1", "affected": [{"package": {"ecosystem": "Go", "name": "x"}, "ranges": [{"type": "NEW", "events": [{"introduced": "0"}]}], "versions": ["1.0.0"]}]}`})), "npm"); n.Broken != 1 || n.Kinds["GHSA"] != 1 || n.Kinds["MAL"] != 1 || n.Total() != 2 || n.Unreadable != 1 || err != nil {
		t.Errorf("CheckPack = %v, %v", n, err)
	}
	if _, err := CheckPack(context.Background(), filepath.Join(zipped, "npm.zip"), "crates.io"); err != errPackEcosystem {
		t.Errorf("an ecosystem that is not there = %v", err)
	}
}

func TestADamagedZipFileFails(t *testing.T) {
	root, _ := fixture(t)
	whole := zipOf(t, map[string]string{"a.json": advNPM, "b.json": advGo, "c.json": `{"id": "GO-1"}`})
	flipped := []byte(whole)
	flipped[60] ^= 0xff // in the content of the first file
	for name, content := range map[string]string{"cut short": whole[:len(whole)-30], "not a zip file": "x", "a changed byte": string(flipped)} {
		pack := t.TempDir()
		write(t, pack, "a.zip", content)
		if fs, _, err := New(Config{Pack: pack}).Scan(context.Background(), root); err != errPackRead || fs != nil {
			t.Errorf("%s = %v, %v", name, fs, err)
		}
	}
	// One that is too large or not an advisory is counted, as in a folder.
	pack := t.TempDir()
	write(t, pack, "a.zip", zipOf(t, map[string]string{"a.json": advNPM, "b.json": advGo, "big.json": advOther + strings.Repeat(" ", 5000), "odd.json": "x"}))
	if _, sum := scan(t, New(Config{Pack: pack, MaxAdvisorySize: 4000}), root); sum.Unreadable != 2 || sum.Advisories != 2 {
		t.Errorf("summary %+v", sum)
	}
}

// A package that is malware is critical, comes first and says what to do:
// the data itself gives no severity.
func TestMalwareIsCritical(t *testing.T) {
	root, pack := fixture(t)
	write(t, pack, "mal.json", malware)
	fs, _ := scan(t, New(Config{Pack: pack}), root)
	if len(fs) != 3 || fs[0].Rule != "MAL-2099-1" || fs[0].Severity != finding.SeverityCritical || fs[0].CWE != finding.CWEMalware ||
		!strings.Contains(fs[0].Fix, "replace the passwords, keys and tokens") {
		t.Errorf("findings = %v", fs)
	}
	// So is one that only GitHub knows, which rates some of them moderate.
	write(t, pack, "mal.json", strings.Replace(strings.Replace(malware, "MAL-2099-1", "GHSA-m", 1), `"affected"`, `"database_specific": {"severity": "MODERATE", "cwe_ids": ["CWE-20", "CWE-506"]}, "affected"`, 1))
	if fs, _ := scan(t, New(Config{Pack: pack}), root); fs[0].Rule != "GHSA-m" || fs[0].Severity != finding.SeverityCritical || fs[0].CWE != finding.CWEMalware {
		t.Errorf("findings = %v", fs)
	}
	// npm's own empty package in the place of malware is told apart.
	root = t.TempDir()
	write(t, root, "package-lock.json", strings.ReplaceAll(lockWeb, "1.2.3", npmHolding))
	write(t, pack, "mal.json", strings.ReplaceAll(malware, "1.2.3", npmHolding))
	if fs, _ := scan(t, New(Config{Pack: pack}), root); fs[0].Rule != "MAL-2099-1" || fs[0].Severity != finding.SeverityCritical || !strings.Contains(fs[0].Fix, "empty one npm puts") {
		t.Errorf("findings = %v", fs)
	}
}

// writeTo is a file with content.
func writeTo(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, "f", content)
	return filepath.Join(dir, "f")
}

func gz(t *testing.T, s string) string {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(s))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const (
	kevList  = `{"count": 2, "vulnerabilities": [{"cveID": "CVE-2099-0002"}, {"cveID": "CVE-2000-1111"}]}`
	epssList = "#model_version:v1,score_date:2099-01-01\ncve,epss,percentile\nCVE-2000-1111,0.9,0.9\nCVE-2099-0001,0.25,0.5\nCVE-2099-0002,0.5,0.7\n"
)

func TestKnownAttacksAreTold(t *testing.T) {
	root, pack := fixture(t)
	d := t.TempDir()
	write(t, d, "kev", kevList)
	write(t, d, "epss", gz(t, epssList))
	cfg := Config{Pack: pack, KEV: filepath.Join(d, "kev"), EPSS: filepath.Join(d, "epss")}
	fs, _ := scan(t, New(cfg), root)
	// The exploited one is first, though it is the less severe.
	if len(fs) != 2 || fs[0].CVE != "CVE-2099-0002" || !fs[0].KEV || fs[0].EPSS != 0.5 || fs[1].KEV || fs[1].EPSS != 0.25 {
		t.Fatalf("findings = %v", fs)
	}
	if n, err := CheckKEV(cfg.KEV); n.Total() != 2 || err != nil {
		t.Errorf("CheckKEV = %v, %v", n, err)
	}
	if n, err := CheckEPSS(context.Background(), cfg.EPSS); n.Total() != 3 || err != nil {
		t.Errorf("CheckEPSS = %v, %v", n, err)
	}
	whole := maxEPSS
	maxEPSS = 60 // ends in the middle of the second row's line
	_, _, err := New(cfg).Scan(context.Background(), root)
	maxEPSS = int64(len(epssList)) // at the end of a line: nothing else tells
	_, _, atEnd := New(cfg).Scan(context.Background(), root)
	maxEPSS = whole
	if err != errEPSS || atEnd != errEPSS {
		t.Errorf("scores over the limit = %v, %v", err, atEnd)
	}
	// Of several CVEs the exploited one is shown.
	write(t, pack, "go/GO-2099-0001.json", strings.Replace(advGo, `"CVE-2099-0002"`, `"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"`, 1))
	if fs, _ := scan(t, New(cfg), root); fs[0].CVE != "CVE-2099-0002" || !fs[0].KEV || fs[0].EPSS != 0.5 {
		t.Errorf("first finding = %v", fs[0])
	}

	for name, bad := range map[string]string{
		"missing": "", "not json": "x", "empty": `{"count": 0, "vulnerabilities": []}`,
		"fewer than it says": `{"count": 3, "vulnerabilities": [{"cveID": "CVE-2000-1111"}]}`,
		"odd id":             `{"count": 1, "vulnerabilities": [{"cveID": "x"}]}`,
	} {
		p := filepath.Join(d, "bad-kev")
		os.Remove(p)
		if bad != "" {
			write(t, d, "bad-kev", bad)
		}
		if _, _, err := New(Config{Pack: pack, KEV: p}).Scan(context.Background(), root); err != errKEV {
			t.Errorf("list %s = %v", name, err)
		}
	}
	long := "cve,epss,percentile\n"
	for i := range 50000 {
		long += fmt.Sprintf("CVE-2000-%d,0.%d,0.5\n", 10000+i, i*7919%100000)
	}
	half := gz(t, long)
	half = half[:len(half)/2]
	for name, bad := range map[string]string{
		"missing": "", "not packed": epssList, "cut short": gz(t, epssList)[:40], "no scores": gz(t, "#x\ncve,epss,percentile\n"),
		"other columns": gz(t, "#x\ncve,percentile,epss\nCVE-2000-1111,0.5,0.1\n"), "cut in the middle": half,
		"a line without end": gz(t, "cve,epss,percentile\nCVE-2000-1111,0.5,0.5\n"+strings.Repeat("x", 70000)), "above one": gz(t, "cve,epss,percentile\nCVE-2000-1111,1.5,0\n"),
		"not a number": gz(t, "cve,epss,percentile\nCVE-2000-1111,NaN,0\n"), "odd id": gz(t, "cve,epss,percentile\nx,0.5,0\n"),
	} {
		p := filepath.Join(d, "bad-epss")
		os.Remove(p)
		if bad != "" {
			write(t, d, "bad-epss", bad)
		}
		if _, _, err := New(Config{Pack: pack, EPSS: p}).Scan(context.Background(), root); err != errEPSS {
			t.Errorf("scores %s = %v", name, err)
		}
	}
}

// Two databases on one problem are one finding, and nothing is lost by it.
func TestOneProblemInTwoDatabases(t *testing.T) {
	entry := `"affected": [{"package": {"ecosystem": "Go", "name": "example.invalid/fake/mod"}, "versions": ["1.4.0"]}]}`
	github := func(id, more string) string { return `{"id": "` + id + `", ` + more + entry }
	for _, c := range []struct {
		name  string
		files []string
		want  []string
	}{
		{"the Go one names GitHub's", []string{github("GHSA-a", `"aliases": ["CVE-2099-0002"], `), github("GO-1", `"aliases": ["GHSA-a", "CVE-2099-0002"], `)}, []string{"GHSA-a"}},
		{"GitHub's names the Go one", []string{github("GHSA-a", `"aliases": ["GO-1"], `), github("GO-1", ``)}, []string{"GHSA-a"}},
		{"only a CVE in common", []string{github("GHSA-a", `"aliases": ["CVE-2099-0002"], `), github("GO-1", `"aliases": ["CVE-2099-0002"], `)}, []string{"GHSA-a", "GO-1"}},
		{"a CVE GitHub's lacks", []string{github("GHSA-a", ``), github("GO-1", `"aliases": ["GHSA-a", "CVE-2099-0002"], `)}, []string{"GHSA-a", "GO-1"}},
		{"GitHub's is less severe", []string{github("GHSA-a", `"database_specific": {"severity": "LOW"}, `), github("GO-1", `"aliases": ["GHSA-a"], "database_specific": {"severity": "HIGH"}, `)}, []string{"GHSA-a", "GO-1"}},
		{"GitHub's is rated, the other not", []string{github("GHSA-a", `"database_specific": {"severity": "LOW"}, `), github("GO-1", `"aliases": ["GHSA-a"], `)}, []string{"GHSA-a"}},
		{"GitHub's covers other versions", []string{strings.Replace(github("GHSA-a", ``), "1.4.0", "1.3.0", 1), github("GO-1", `"aliases": ["GHSA-a"], `)}, []string{"GO-1"}},
		{"malware GitHub calls a flaw", []string{github("GHSA-a", `"database_specific": {"severity": "CRITICAL"}, `), github("MAL-1", `"aliases": ["GHSA-a"], `)}, []string{"GHSA-a", "MAL-1"}},
		{"malware by both", []string{github("GHSA-a", `"database_specific": {"cwe_ids": ["CWE-506"]}, `), github("MAL-1", `"aliases": ["GHSA-a"], `)}, []string{"GHSA-a"}},
		{"one names two of GitHub's", []string{github("GHSA-a", ``), github("GHSA-b", ``), github("GO-1", `"aliases": ["GHSA-a", "GHSA-b"], `)}, []string{"GHSA-a", "GHSA-b"}},
	} {
		root, pack := t.TempDir(), t.TempDir()
		write(t, root, "go.mod", modApp)
		for i, f := range c.files {
			write(t, pack, fmt.Sprintf("%d.json", i), f)
		}
		fs, _ := scan(t, New(Config{Pack: pack}), root)
		got := rules(fs)
		slices.Sort(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAStoppedRunReadsNoFurther(t *testing.T) {
	zipped := writeTo(t, zipOf(t, map[string]string{"a.json": advNPM, "b.json": advGo}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l := loader{ctx: ctx, max: 1000, sum: &Summary{}, pack: &pack{perEco: map[string]int{}}}
	if err := l.zip(zipped); !errors.Is(err, context.Canceled) || l.sum.Advisories != 0 {
		t.Errorf("zip = %v, %+v", err, l.sum)
	}
	if _, _, err := readEPSS(ctx, writeTo(t, gz(t, epssList)), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("readEPSS = %v", err)
	}
}

// A Go advisory that names a package is about the module that holds it: the
// one with the longest path, and never a neighbour whose path starts alike.
func TestGoAdvisoriesThatNameAPackage(t *testing.T) {
	const (
		mod    = "example.invalid/fake/mod"
		header = "module example.invalid/fake/app\n\ngo 1.22\n\n"
		one    = header + "require " + mod + " v1.4.0\n"
	)
	about := func(id, name, more string) string {
		return `{"id": "` + id + `", ` + more + `"affected": [{"package": {"ecosystem": "Go", "name": "` + name + `"},
		  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}]}]}`
	}
	medium, high := finding.ConfidenceMedium, finding.ConfidenceHigh
	for _, c := range []struct {
		name       string
		gomod      string
		advisories []string
		want       string // the module of the one finding, or ""
		confidence finding.Confidence
		unreadable int
	}{
		{"the module", one, []string{about("GHSA-a", mod, "")}, mod, high, 0},
		{"a package", one, []string{about("GHSA-a", mod+"/pkg", "")}, mod, medium, 0},
		{"a package further down", one, []string{about("GHSA-a", mod+"/pkg/a/b", "")}, mod, medium, 0},
		{"an API version that is no major version", one, []string{about("GHSA-a", mod+"/apis/v1", "")}, mod, medium, 0},
		{"a neighbour", one, []string{about("GHSA-a", mod+"ule/pkg", "")}, "", 0, 0},
		{"a folder above", one, []string{about("GHSA-a", "example.invalid/fake", "")}, "", 0, 0},
		{"another major version", one, []string{about("GHSA-a", mod+"/v2", "")}, "", 0, 0},
		{"a package of another major version", one, []string{about("GHSA-a", mod+"/v2/pkg", "")}, "", 0, 0},
		{"a package of this major version", header + "require " + mod + "/v2 v2.0.0\n", []string{strings.Replace(about("GHSA-a", mod+"/v2/pkg", ""), "1.5.0", "2.0.1", 1)}, mod + "/v2", medium, 0},
		{"a fixed version", strings.Replace(one, "v1.4.0", "v1.5.0", 1), []string{about("GHSA-a", mod+"/pkg", "")}, "", 0, 0},
		{"the longest path", one + "require " + mod + "/sub v1.3.0\n", []string{about("GHSA-a", mod+"/sub/pkg", "")}, mod + "/sub", medium, 0},
		{"a module replaced by a folder", one + "require " + mod + "/sub v1.3.0\nreplace " + mod + "/sub => ../sub\n", []string{about("GHSA-a", mod+"/sub/pkg", "")}, "", 0, 0},
		{"the project itself", "module " + mod + "/sub\n\ngo 1.22\n\nrequire " + mod + " v1.4.0\n", []string{about("GHSA-a", mod+"/sub/pkg", "")}, "", 0, 0},
		{"a module the Go database names", one, []string{about("GHSA-a", mod+"/sub/pkg", ""), about("GO-1", mod+"/sub", "")}, "", 0, 0},
		{"the Go database names a module below", one, []string{about("GO-1", mod+"/sub", "")}, "", 0, 0},
		{"the Go database names the module too", one, []string{about("GHSA-a", mod+"/pkg", `"aliases": ["GO-1"], `), about("GO-1", mod, "")}, mod, high, 0},
		{"a major version further down", one, []string{about("GHSA-a", mod+"/client/v3", "")}, "", 0, 1},
		{"a major version further down, fixed", strings.Replace(one, "v1.4.0", "v1.5.0", 1), []string{about("GHSA-a", mod+"/client/v3", "")}, "", 0, 0},
		{"malware", one, []string{about("MAL-1", mod+"/pkg", "")}, "", 0, 1},
		{"an entry that does not parse", one, []string{strings.Replace(about("GHSA-a", mod+"/pkg", ""), "1.5.0", "x", 1)}, "", 0, 1},
		{"a neighbour's entry that does not parse", one, []string{strings.Replace(about("GHSA-a", mod+"ule/pkg", ""), "1.5.0", "x", 1)}, "", 0, 0},
	} {
		root, pack := t.TempDir(), t.TempDir()
		write(t, root, "go.mod", c.gomod)
		for i, a := range c.advisories {
			write(t, pack, fmt.Sprintf("%d.json", i), a)
		}
		fs, sum := scan(t, New(Config{Pack: pack}), root)
		got, confidence := "", finding.Confidence(0)
		if len(fs) > 0 {
			got, confidence = fs[0].Locations[0].Package, fs[0].Confidence
		}
		if len(fs) > 1 || got != c.want || confidence != c.confidence || sum.Unreadable != c.unreadable {
			t.Errorf("%s: %d findings, %q with confidence %d, %d unreadable; want %q, %d and %d", c.name, len(fs), got, confidence, sum.Unreadable, c.want, c.confidence, c.unreadable)
		}
	}
}

// A range without an end that names a path below a module is not reported: no
// upgrade clears it, and the path may be another module. It is counted. When
// the advisory says where the known affected versions end, it is reported up to
// there; after a last version known to be affected it is counted again.
func TestGoPackagePathWithoutAnEnd(t *testing.T) {
	const mod = "example.invalid/fake/otel"
	about := func(id, name, events, known string) string {
		return `{"id": "` + id + `", "affected": [{"package": {"ecosystem": "Go", "name": "` + name + `"},
		  "ranges": [{"type": "ECOSYSTEM", "events": [` + events + `]}], "database_specific": {` + known + `"source": "x"}}]}`
	}
	const (
		below   = mod + "/exporters/otlp/otlpmetric"
		endless = `{"introduced": "0.21.0"}`
		two     = `{"introduced": "0"}, {"fixed": "0.5.0"}, {"introduced": "0.21.0"}`
		before  = `"last_known_affected_version_range": "< 0.26.0", `
		upTo    = `"last_known_affected_version_range": "<= 0.26.0", `
	)
	for _, c := range []struct {
		name, version, advisory string
		findings, noEnd         int
	}{
		{"no end", "v1.48.0", about("GHSA-a", below, endless, ""), 0, 1},
		{"no end, before it begins", "v0.20.0", about("GHSA-a", below, endless, ""), 0, 0},
		{"no end, the module itself", "v1.48.0", about("GHSA-a", mod, endless, ""), 1, 0},
		{"an end known, after it", "v1.48.0", about("GHSA-a", below, endless, before), 0, 0},
		{"an end known, at it", "v0.26.0", about("GHSA-a", below, endless, before), 0, 0},
		{"an end known, below it", "v0.25.0", about("GHSA-a", below, endless, before), 1, 0},
		{"a last version, at it", "v0.26.0", about("GHSA-a", below, endless, upTo), 1, 0},
		{"a last version, after it", "v0.26.1", about("GHSA-a", below, endless, upTo), 0, 1},
		{"a last version, before it begins", "v0.20.0", about("GHSA-a", below, endless, upTo), 0, 0},
		{"a last version, two parts, between them", "v0.6.0", about("GHSA-a", below, two, upTo), 0, 0},
		{"a last version, two parts, after it", "v0.27.0", about("GHSA-a", below, two, upTo), 0, 1},
		{"a last version below a fix", "v1.48.0", about("GHSA-a", below, `{"introduced": "0"}, {"fixed": "0.5.0"}`, upTo), 0, 0},
		{"an end known before it begins", "v1.48.0", about("GHSA-a", below, endless, `"last_known_affected_version_range": "< 0.1.0", `), 0, 1},
		{"an end in another form", "v1.48.0", about("GHSA-a", below, endless, `"last_known_affected_version_range": "about 0.26", `), 0, 1},
		{"two parts, in the closed one", "v0.4.0", about("GHSA-a", below, two, ""), 1, 0},
		{"two parts, in the open one", "v0.22.0", about("GHSA-a", below, two, ""), 0, 1},
		{"two parts, between them", "v0.6.0", about("GHSA-a", below, two, ""), 0, 0},
		{"a module further down, no end", "v1.48.0", about("GHSA-a", mod+"/client/v3", endless, ""), 0, 1},
	} {
		root, pack := t.TempDir(), t.TempDir()
		write(t, root, "go.mod", "module example.invalid/fake/app\n\ngo 1.22\n\nrequire "+mod+" "+c.version+"\n")
		write(t, pack, "a.json", c.advisory)
		fs, sum := scan(t, New(Config{Pack: pack}), root)
		if len(fs) != c.findings || sum.NoEnd != c.noEnd || sum.Unreadable != 0 {
			t.Errorf("%s: %d findings, %+v; want %d and no_end %d", c.name, len(fs), sum, c.findings, c.noEnd)
		}
		// The end of what is known is no fix.
		if len(fs) == 1 && c.version != "v0.4.0" && fs[0].Fix != "no fixed version is listed in the advisory data" {
			t.Errorf("%s: fix %q", c.name, fs[0].Fix)
		}
	}
}

// A file of the advisories of one ecosystem names it in at least half of its
// entries. A withdrawn entry names nothing and does not count.
func TestAFileMostlyAboutAnotherEcosystemIsRefused(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package-lock.json", lockWeb)
	files := func(npm, other, withdrawn int) string {
		m := map[string]string{}
		for i := range npm {
			m[fmt.Sprintf("n%d.json", i)] = adv(fmt.Sprintf("GHSA-n-%d", i), `"versions": ["1.0.0"]`)
		}
		for i := range other {
			m[fmt.Sprintf("o%d.json", i)] = strings.Replace(adv(fmt.Sprintf("GHSA-o-%d", i), `"versions": ["1.0.0"]`), `"npm"`, `"Go"`, 1)
		}
		for i := range withdrawn {
			m[fmt.Sprintf("w%d.json", i)] = fmt.Sprintf(`{"id": "GHSA-w-%d", "withdrawn": "2099-01-01T00:00:00Z"}`, i)
		}
		return zipOf(t, m)
	}
	for _, c := range []struct {
		name                  string
		npm, other, withdrawn int
		want                  error
	}{
		{"all", 3, 0, 0, nil},
		{"half", 2, 2, 0, nil},
		{"fewer than half", 2, 3, 0, ErrPackMixed},
		{"many withdrawn", 1, 1, 5, nil},
	} {
		pack := t.TempDir()
		write(t, pack, "npm.zip", files(c.npm, c.other, c.withdrawn))
		if _, err := CheckPack(context.Background(), filepath.Join(pack, "npm.zip"), "npm"); err != c.want {
			t.Errorf("%s: CheckPack = %v, want %v", c.name, err, c.want)
		}
		if _, _, err := New(Config{Pack: pack, Ecosystems: []string{"npm"}}).Scan(context.Background(), root); err != c.want {
			t.Errorf("%s: Scan = %v, want %v", c.name, err, c.want)
		}
		// In a folder of a person's own, the name of a file says nothing.
		if _, _, err := New(Config{Pack: pack}).Scan(context.Background(), root); err != nil {
			t.Errorf("%s: Scan of a folder of one's own = %v", c.name, err)
		}
	}
	// The reason is told, and each file is counted by itself.
	pack := t.TempDir()
	write(t, pack, "Go.zip", zipOf(t, map[string]string{"a.json": advGo}))
	write(t, pack, "npm.zip", files(1, 2, 0))
	_, err := New(Config{Pack: pack, Ecosystems: []string{"Go", "npm"}}).Run(context.Background(), engine.Target{Root: root})
	var f *engine.Failure
	if !errors.As(err, &f) || f.Reason != engine.ReasonDataMixed {
		t.Errorf("Run = %v, want the reason %q", err, engine.ReasonDataMixed)
	}
}
