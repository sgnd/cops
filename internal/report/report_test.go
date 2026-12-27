package report

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/gate"
)

// fixed is the one finding set every golden test renders. The times are
// fixed so the output is byte-stable. Finding 3 carries an injection-shaped
// title and fix on purpose, to prove each writer neutralises them.
func fixed() Input {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return Input{
		Tool:    "cops",
		Version: "1.1.0",
		Team:    "blue",
		Gate:    gate.Verdict{Passed: false, Policy: "default", FailedRules: []string{"secret-found", "severity-high"}},
		Findings: []finding.Finding{
			{
				ID: "a1b2c3", Kind: finding.KindSecret, Rule: "aws-access-key-id",
				Severity: finding.SeverityHigh, Confidence: finding.ConfidenceMedium,
				Engines: []string{"secret"}, Title: "AWS access key committed",
				Fix:       "rotate the key and remove it from the file and the history",
				Locations: []finding.Location{{File: "config/app.yaml", Line: 12}},
				Status:    finding.StatusNew, FirstSeen: at, LastSeen: at,
			},
			{
				ID: "d4e5f6", Kind: finding.KindDependency, Rule: "osv-GHSA-1234-abcd-5678",
				Severity: finding.SeverityCritical, Confidence: finding.ConfidenceHigh,
				Engines: []string{"dependency"}, CVE: "CVE-2024-1234", CWE: "CWE-1321", OWASP: "A06:2021",
				Title: "Prototype pollution in lodash", Fix: "upgrade lodash to 4.17.21",
				Locations: []finding.Location{{Package: "lodash", Version: "4.17.0"}},
				Reachable: finding.ReachableYes, EPSS: 0.42, KEV: true,
				Status: finding.StatusNew, FirstSeen: at, LastSeen: at,
			},
			{
				ID: "97531a", Kind: finding.KindIaC, Rule: "iac-open-ingress",
				Severity: finding.SeverityMedium, Confidence: finding.ConfidenceLow,
				Engines:   []string{"config"},
				Title:     "<script>alert(1)</script> ingress =cmd|pipe open to 0.0.0.0/0",
				Fix:       "restrict the ingress CIDR",
				Locations: []finding.Location{{File: "main.tf", Line: 3}},
				Status:    finding.StatusKnown, FirstSeen: at, LastSeen: at,
			},
		},
	}
}

// golden compares got to testdata/<name>, or writes it when COPS_UPDATE_GOLDEN
// is set.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("COPS_UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with COPS_UPDATE_GOLDEN=1 to create it)", name, err)
	}
	if string(got) != string(want) {
		t.Errorf("%s does not match the golden file; got:\n%s", name, got)
	}
}

func render(t *testing.T, f Format) []byte {
	t.Helper()
	b, err := Render(f, fixed())
	if err != nil {
		t.Fatalf("Render(%s): %v", f, err)
	}
	return b
}

func TestSARIFGolden(t *testing.T)    { golden(t, "report.sarif", render(t, FormatSARIF)) }
func TestCSVGolden(t *testing.T)      { golden(t, "report.csv", render(t, FormatCSV)) }
func TestMarkdownGolden(t *testing.T) { golden(t, "report.md", render(t, FormatMarkdown)) }
func TestHTMLGolden(t *testing.T)     { golden(t, "report.html", render(t, FormatHTML)) }

// TestSARIFConformance proves the SARIF is well-formed 2.1.0 that a
// code-scanning service accepts: one run, a rule per finding rule, each
// result pointing at its rule by index, a level in the allowed set, the
// finding id as a fingerprint, and file locations with a 1-based line.
func TestSARIFConformance(t *testing.T) {
	var log struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Message   struct {
					Text string `json:"text"`
				} `json:"message"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(render(t, FormatSARIF), &log); err != nil {
		t.Fatalf("SARIF is not valid JSON: %v", err)
	}
	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", log.Version)
	}
	if !strings.Contains(log.Schema, "sarif") {
		t.Errorf("$schema = %q, does not name sarif", log.Schema)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "cops" {
		t.Errorf("driver name = %q, want cops", run.Tool.Driver.Name)
	}
	rules := run.Tool.Driver.Rules
	if len(rules) != 3 {
		t.Fatalf("rules = %d, want 3 (one per distinct rule)", len(rules))
	}
	for _, r := range rules {
		if _, ok := r.Properties["security-severity"]; !ok {
			t.Errorf("rule %s has no security-severity property", r.ID)
		}
	}
	levels := map[string]bool{"error": true, "warning": true, "note": true, "none": true}
	if len(run.Results) != 3 {
		t.Fatalf("results = %d, want 3", len(run.Results))
	}
	for i, res := range run.Results {
		if res.RuleIndex < 0 || res.RuleIndex >= len(rules) {
			t.Fatalf("result %d ruleIndex %d out of range", i, res.RuleIndex)
		}
		if rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("result %d ruleId %q != rules[%d].id %q", i, res.RuleID, res.RuleIndex, rules[res.RuleIndex].ID)
		}
		if !levels[res.Level] {
			t.Errorf("result %d level %q not in the SARIF set", i, res.Level)
		}
		if res.PartialFingerprints["copsFindingId"] == "" {
			t.Errorf("result %d carries no copsFindingId fingerprint", i)
		}
	}
	// The critical dependency maps to error, the medium IaC to warning, the
	// high secret to error.
	if run.Results[0].Level != "error" || run.Results[1].Level != "error" || run.Results[2].Level != "warning" {
		t.Errorf("levels = %q/%q/%q, want error/error/warning", run.Results[0].Level, run.Results[1].Level, run.Results[2].Level)
	}
	// The file location keeps its path and 1-based line.
	loc := run.Results[0].Locations
	if len(loc) != 1 || loc[0].PhysicalLocation.ArtifactLocation.URI != "config/app.yaml" || loc[0].PhysicalLocation.Region.StartLine != 12 {
		t.Errorf("first result location = %+v, want config/app.yaml:12", loc)
	}
}

// TestHTMLEscapesFindingText proves the injection-shaped title never reaches
// the HTML report as live markup.
func TestHTMLEscapesFindingText(t *testing.T) {
	out := string(render(t, FormatHTML))
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Error("HTML report contains the raw <script> from a finding title")
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Error("HTML report does not carry the escaped title")
	}
}

// TestCSVGuardsFormulaInjection proves a cell that starts with a formula
// lead character is neutralised, and the file still parses as CSV with the
// expected columns.
func TestCSVGuardsFormulaInjection(t *testing.T) {
	rows, err := csv.NewReader(strings.NewReader(string(render(t, FormatCSV)))).ReadAll()
	if err != nil {
		t.Fatalf("CSV does not parse: %v", err)
	}
	if len(rows) != 4 { // header + 3 findings
		t.Fatalf("rows = %d, want 4", len(rows))
	}
	wantHeader := []string{"id", "kind", "rule", "severity", "confidence", "status", "title", "fix", "cve", "cwe", "owasp", "reachable", "epss", "kev", "locations"}
	if strings.Join(rows[0], ",") != strings.Join(wantHeader, ",") {
		t.Errorf("header = %v, want %v", rows[0], wantHeader)
	}
	// The IaC title begins with "<" after escaping, but a title that began
	// with "=" would be guarded; prove the guard directly.
	if got := guardCSV("=cmd"); got == "=cmd" || !strings.HasPrefix(got, "'") {
		t.Errorf("guardCSV(=cmd) = %q, want a leading apostrophe", got)
	}
	for _, lead := range []string{"+", "-", "@", "\t", "\r"} {
		if got := guardCSV(lead + "x"); !strings.HasPrefix(got, "'") {
			t.Errorf("guardCSV(%q) = %q, not guarded", lead+"x", got)
		}
	}
	if guardCSV("safe value") != "safe value" {
		t.Error("guardCSV changed a safe value")
	}
}

func TestParseFormat(t *testing.T) {
	for _, f := range []Format{FormatJSON, FormatSARIF, FormatCSV, FormatMarkdown, FormatHTML} {
		got, err := ParseFormat(string(f))
		if err != nil || got != f {
			t.Errorf("ParseFormat(%q) = %q, %v", f, got, err)
		}
	}
	if _, err := ParseFormat("pdf"); err == nil {
		t.Error("ParseFormat(pdf) did not error")
	}
	// A format word is matched exactly, case-sensitive like the rest of the CLI.
	if _, err := ParseFormat("SARIF"); err == nil {
		t.Error("ParseFormat(SARIF) should not match; words are lower case")
	}
}

// TestRenderRejectsJSON: json is the on-screen envelope, not a file writer.
func TestRenderRejectsJSON(t *testing.T) {
	if _, err := Render(FormatJSON, fixed()); err == nil {
		t.Error("Render(json) should refuse; the envelope is the caller's job")
	}
}
