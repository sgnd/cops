package report

import (
	"fmt"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// renderMarkdown writes a report shaped to paste into a pull-request comment:
// a heading, the gate verdict, a count by severity, then a table of findings.
// Cell text is cleaned of control characters and its pipes are escaped, so
// scanned text cannot break the table or the comment.
func renderMarkdown(in Input) []byte {
	var b strings.Builder
	team := clean(in.Team)
	fmt.Fprintf(&b, "## cops %s report\n\n", team)

	if in.Gate.Passed {
		b.WriteString("**Gate: passed**\n\n")
	} else {
		fmt.Fprintf(&b, "**Gate: FAILED** (%s)\n\n", mdInline(strings.Join(in.Gate.FailedRules, ", ")))
	}

	if len(in.Findings) == 0 {
		b.WriteString("No findings.\n")
		return []byte(b.String())
	}

	fmt.Fprintf(&b, "%d finding(s): %s\n\n", len(in.Findings), severityCounts(in.Findings))

	b.WriteString("| Severity | Kind | Rule | Title | Location | Fix |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, f := range in.Findings {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			f.Severity, f.Kind, mdCell(f.Rule), mdCell(f.Title), mdCell(places(f)), mdCell(f.Fix))
	}
	return []byte(b.String())
}

// severityCounts summarises the findings as "2 critical, 1 high", most severe
// first, leaving out a level with none.
func severityCounts(fs []finding.Finding) string {
	order := []finding.Severity{
		finding.SeverityCritical, finding.SeverityHigh, finding.SeverityMedium,
		finding.SeverityLow, finding.SeverityInfo, finding.SeverityUnrated,
	}
	count := map[finding.Severity]int{}
	for _, f := range fs {
		count[f.Severity]++
	}
	var parts []string
	for _, s := range order {
		if n := count[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	return strings.Join(parts, ", ")
}

// mdCell cleans a cell and makes it safe inside a Markdown table cell: pipes
// are escaped so they do not end the cell, and newlines become spaces so the
// row stays on one line.
func mdCell(s string) string {
	s = clean(s)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	if s == "" {
		return "-"
	}
	return s
}

// mdInline cleans and escapes text used inline (not in a table cell).
func mdInline(s string) string {
	return strings.ReplaceAll(clean(s), "|", "\\|")
}
