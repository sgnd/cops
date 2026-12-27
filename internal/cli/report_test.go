package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A blue check with --format sarif --out writes a valid SARIF file and
// reports the path on stdout, while the gate exit code is kept.
func TestCheckWritesSARIFReport(t *testing.T) {
	root := tree(t, map[string]string{"app.env": "GITHUB_TOKEN=" + fakeSecret() + "\n"})
	outPath := filepath.Join(t.TempDir(), "report.sarif")
	r := run(t, true, "blue", "check", "--only", "secret", "--format", "sarif", "--out", outPath, root)

	if r.code != 9 { // a new secret fails the gate
		t.Fatalf("exit = %d, want 9 (gate failed, kept with --format); stderr %s", r.code, r.stderr)
	}
	e := decode(t, r.stdout)
	if e.Error != nil {
		t.Fatalf("envelope carries an error: %+v", e.Error)
	}
	var d struct {
		Path     string `json:"path"`
		Format   string `json:"format"`
		Findings int    `json:"findings"`
	}
	if err := json.Unmarshal(e.Data, &d); err != nil {
		t.Fatalf("data: %v", err)
	}
	if d.Path != outPath || d.Format != "sarif" || d.Findings < 1 {
		t.Errorf("data = %+v, want the path, sarif, at least one finding", d)
	}
	b, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("the SARIF file was not written: %v", err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatalf("the SARIF file is not valid JSON: %v", err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) < 1 {
		t.Errorf("SARIF = %+v, want 2.1.0 with one run and a result", log)
	}
}

// Every file format writes a file; json keeps printing the envelope.
func TestCheckWritesEachFormat(t *testing.T) {
	root := tree(t, map[string]string{"app.env": "GITHUB_TOKEN=" + fakeSecret() + "\n"})
	for _, ext := range []struct{ format, suffix string }{
		{"csv", "csv"}, {"markdown", "md"}, {"html", "html"},
	} {
		outPath := filepath.Join(t.TempDir(), "report."+ext.suffix)
		r := run(t, true, "blue", "check", "--only", "secret", "--format", ext.format, "--out", outPath, root)
		if r.code != 9 {
			t.Fatalf("%s: exit = %d, want 9", ext.format, r.code)
		}
		if _, err := os.ReadFile(outPath); err != nil {
			t.Errorf("%s: no file written: %v", ext.format, err)
		}
	}
}

// --format html must not inject scanned text as live markup even through the
// check path.
func TestCheckHTMLReportEscapes(t *testing.T) {
	root := tree(t, map[string]string{"app.env": "GITHUB_TOKEN=" + fakeSecret() + "\n"})
	outPath := filepath.Join(t.TempDir(), "report.html")
	run(t, true, "blue", "check", "--only", "secret", "--format", "html", "--out", outPath, root)
	b, _ := os.ReadFile(outPath)
	if strings.Contains(string(b), "<script>") {
		t.Error("the HTML report carries a raw <script> tag")
	}
}

// A format word that is not known is a usage error, and so is a file format
// without --out, or --out without a file format.
func TestReportFlagUsage(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"bad format", []string{"blue", "check", "--format", "pdf", "--out", "x", root}},
		{"sarif without out", []string{"blue", "check", "--format", "sarif", root}},
		{"out without file format", []string{"blue", "check", "--out", "x", root}},
		{"red bad format", []string{"red", "check", "--format", "pdf", "--out", "x", "localhost"}},
	} {
		e := decode(t, run(t, true, tc.args...).stdout)
		if e.Error == nil || e.Error.Code != "USAGE" {
			t.Errorf("%s: envelope = %+v, want USAGE", tc.name, e.Error)
		}
	}
}

// A write that fails (a parent folder that is not there) is the REPORT error.
func TestReportWriteFailureIsReportError(t *testing.T) {
	root := tree(t, map[string]string{"app.env": "x=1\n"})
	bad := filepath.Join(t.TempDir(), "no-such-dir", "report.sarif")
	e := decode(t, run(t, true, "blue", "check", "--only", "secret", "--format", "sarif", "--out", bad, root).stdout)
	if e.Error == nil || e.Error.Code != "REPORT" {
		t.Errorf("envelope = %+v, want REPORT", e.Error)
	}
}
