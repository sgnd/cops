package report

import (
	"bytes"
	"encoding/csv"
	"strconv"

	"github.com/sgnd/cops/internal/finding"
)

// csvHeader is the column order of the CSV report. It is part of the output
// contract: columns are only added, never renamed or reordered.
var csvHeader = []string{
	"id", "kind", "rule", "severity", "confidence", "status",
	"title", "fix", "cve", "cwe", "owasp", "reachable", "epss", "kev", "locations",
}

// renderCSV writes one row per finding. Every cell is cleaned of control
// characters and guarded against spreadsheet formula injection.
func renderCSV(in Input) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write(csvHeader)
	for _, f := range in.Findings {
		row := []string{
			f.ID,
			string(f.Kind),
			f.Rule,
			f.Severity.String(),
			f.Confidence.String(),
			string(f.Status),
			f.Title,
			f.Fix,
			f.CVE,
			f.CWE,
			f.OWASP,
			string(f.Reachable),
			epss(f),
			strconv.FormatBool(f.KEV),
			places(f),
		}
		for i, c := range row {
			row[i] = guardCSV(clean(c))
		}
		_ = w.Write(row)
	}
	w.Flush()
	return b.Bytes()
}

func epss(f finding.Finding) string {
	if f.EPSS <= 0 {
		return ""
	}
	return strconv.FormatFloat(f.EPSS, 'f', -1, 64)
}

// guardCSV neutralises a cell that a spreadsheet would read as a formula. A
// value starting with =, +, -, @, tab or carriage return is prefixed with an
// apostrophe, so the spreadsheet shows the text and runs nothing. This is the
// OWASP guidance for CSV injection.
func guardCSV(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
