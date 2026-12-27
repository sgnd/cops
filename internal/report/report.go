// Package report renders the findings, the gate verdict and the run context
// of a check into the file formats other tools and people read: SARIF (for a
// code-scanning view), CSV (for a spreadsheet), Markdown (for a pull-request
// comment) and HTML (for a browser). The JSON envelope every command prints
// stays the default and is not this package's job.
//
// A report is a view over findings that already exist. It adds no finding
// and changes no severity: one finding, one report, one gate stays true.
//
// Every string a writer emits comes from what was scanned (a file path, a
// rule name, a finding title or fix). Each writer neutralises that text for
// its format so scanned content cannot inject: HTML is escaped, CSV formula
// leads are quoted, and all control characters are dropped.
package report

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/sgnd/cops/internal/finding"
	"github.com/sgnd/cops/internal/gate"
)

// Format is an output format of a report.
type Format string

// The formats. JSON names the on-screen envelope, so it is a valid flag
// value but Render refuses it: the CLI prints the envelope itself.
const (
	FormatJSON     Format = "json"
	FormatSARIF    Format = "sarif"
	FormatCSV      Format = "csv"
	FormatMarkdown Format = "markdown"
	FormatHTML     Format = "html"
)

// formats is the closed list, in a fixed order, json first as the default.
var formats = []Format{FormatJSON, FormatSARIF, FormatCSV, FormatMarkdown, FormatHTML}

// Formats returns the closed list of formats in their fixed order.
func Formats() []Format { return append([]Format(nil), formats...) }

// ParseFormat returns the format named by s, or an error for a word outside
// the list. The match is exact and case-sensitive, as everywhere in the CLI.
func ParseFormat(s string) (Format, error) {
	for _, f := range formats {
		if string(f) == s {
			return f, nil
		}
	}
	return "", errors.New("format is not json, sarif, csv, markdown or html")
}

// Input is the view a report renders: the findings, the gate verdict and the
// run context. It is built from one check; no field is read from disk.
type Input struct {
	Tool     string // "cops"
	Version  string // the running version, for the tool record of a report
	Team     string // "blue" or "red"
	Gate     gate.Verdict
	Findings []finding.Finding
}

// Render returns in rendered in format f. FormatJSON is refused: the command
// prints the JSON envelope itself, so a report never duplicates it.
func Render(f Format, in Input) ([]byte, error) {
	switch f {
	case FormatSARIF:
		return renderSARIF(in)
	case FormatCSV:
		return renderCSV(in), nil
	case FormatMarkdown:
		return renderMarkdown(in), nil
	case FormatHTML:
		return renderHTML(in)
	case FormatJSON:
		return nil, errors.New("json is the on-screen envelope, not a report file")
	}
	return nil, fmt.Errorf("unknown format %q", f)
}

// clean drops every character that does not print, keeping spaces. A file
// path or a finding title comes from what was scanned, and a control
// character in one could rewrite a terminal that shows the report or hide
// part of a cell. Writers that have their own escaping (HTML) still clean
// first, so no format carries a raw escape sequence.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || unicode.IsGraphic(r) {
			return r
		}
		return -1
	}, s)
}

// place renders one location as a short human string, cleaned.
func place(l finding.Location) string {
	var parts []string
	if l.File != "" {
		p := l.File
		if l.Line > 0 {
			p = fmt.Sprintf("%s:%d", p, l.Line)
		}
		if l.Commit != "" {
			p += " in commit " + l.Commit
		}
		parts = append(parts, p)
	}
	if l.Package != "" {
		parts = append(parts, strings.TrimSpace(l.Package+" "+l.Version))
	}
	if l.URL != "" {
		parts = append(parts, l.URL)
	}
	return clean(strings.Join(parts, " "))
}

// places renders every location of a finding, joined with "; ".
func places(f finding.Finding) string {
	var ps []string
	for _, l := range f.Locations {
		if s := place(l); s != "" {
			ps = append(ps, s)
		}
	}
	if f.MoreLocations > 0 {
		ps = append(ps, fmt.Sprintf("and %d more", f.MoreLocations))
	}
	return strings.Join(ps, "; ")
}

// sarifLevel maps a severity to a SARIF result level. critical and high are
// errors; medium is a warning; low, info and unrated are notes.
func sarifLevel(s finding.Severity) string {
	switch {
	case s >= finding.SeverityHigh:
		return "error"
	case s == finding.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity is the 0.0-10.0 score a code-scanning view reads to place
// a rule in its severity column, by band mid-point. unrated has no score.
func securitySeverity(s finding.Severity) string {
	switch s {
	case finding.SeverityCritical:
		return "9.5"
	case finding.SeverityHigh:
		return "8.0"
	case finding.SeverityMedium:
		return "5.5"
	case finding.SeverityLow:
		return "3.0"
	case finding.SeverityInfo:
		return "0.0"
	}
	return ""
}
