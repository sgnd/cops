package report

import (
	"bytes"
	"html/template"
	"strings"
)

// htmlView is the data the HTML template renders. Every string is already
// cleaned of control characters; html/template escapes it for the page, so a
// finding title that contains markup is shown as text and never runs.
type htmlView struct {
	Team        string
	Tool        string
	Version     string
	GatePassed  bool
	FailedRules string
	Count       int
	Summary     string
	Findings    []htmlRow
}

type htmlRow struct {
	Severity   string
	Kind       string
	Rule       string
	Title      string
	Location   string
	Fix        string
	CVE        string
	CWE        string
	OWASP      string
	Status     string
	Confidence string
}

// htmlTemplate is parsed once. html/template escapes every {{.}} in HTML
// context, which is the defence against injection from scanned text.
var htmlTemplate = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Tool}} {{.Team}} report</title>
<style>
:root { color-scheme: light dark; }
body { font: 15px/1.5 system-ui, sans-serif; margin: 0; padding: 1.5rem; max-width: 1100px; }
h1 { font-size: 1.4rem; margin: 0 0 .5rem; }
.gate { display: inline-block; padding: .2rem .6rem; border-radius: .3rem; font-weight: 600; }
.pass { background: #0a7f3f; color: #fff; }
.fail { background: #b00020; color: #fff; }
.sub { color: #666; margin: .5rem 0 1rem; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: .5rem .6rem; border-bottom: 1px solid #8884; vertical-align: top; }
th { font-weight: 600; }
.sev { font-weight: 600; white-space: nowrap; }
.sev-critical { color: #b00020; }
.sev-high { color: #c0450a; }
.sev-medium { color: #8a6d00; }
.sev-low, .sev-info, .sev-unrated { color: #555; }
code { font-family: ui-monospace, monospace; font-size: 13px; }
.empty { color: #666; }
</style>
</head>
<body>
<h1>{{.Tool}} {{.Team}} report</h1>
{{if .GatePassed}}<span class="gate pass">Gate: passed</span>{{else}}<span class="gate fail">Gate: FAILED</span> <span class="sub">{{.FailedRules}}</span>{{end}}
<p class="sub">{{.Count}} finding(s){{if .Summary}}: {{.Summary}}{{end}}{{if .Version}} &middot; {{.Tool}} {{.Version}}{{end}}</p>
{{if .Findings}}
<table>
<thead><tr><th>Severity</th><th>Kind</th><th>Rule</th><th>Title</th><th>Location</th><th>Fix</th></tr></thead>
<tbody>
{{range .Findings}}<tr>
<td class="sev sev-{{.Severity}}">{{.Severity}}</td>
<td>{{.Kind}}</td>
<td><code>{{.Rule}}</code></td>
<td>{{.Title}}{{if .CVE}} <code>{{.CVE}}</code>{{end}}{{if .CWE}} <code>{{.CWE}}</code>{{end}}{{if .OWASP}} <code>{{.OWASP}}</code>{{end}}</td>
<td>{{if .Location}}<code>{{.Location}}</code>{{else}}<span class="empty">-</span>{{end}}</td>
<td>{{if .Fix}}{{.Fix}}{{else}}<span class="empty">-</span>{{end}}</td>
</tr>
{{end}}</tbody>
</table>
{{else}}<p>No findings.</p>{{end}}
</body>
</html>
`))

func renderHTML(in Input) ([]byte, error) {
	v := htmlView{
		Team:        orText(clean(in.Team), "security"),
		Tool:        orCops(in.Tool),
		Version:     clean(in.Version),
		GatePassed:  in.Gate.Passed,
		FailedRules: clean(strings.Join(in.Gate.FailedRules, ", ")),
		Count:       len(in.Findings),
		Summary:     severityCounts(in.Findings),
	}
	for _, f := range in.Findings {
		v.Findings = append(v.Findings, htmlRow{
			Severity:   f.Severity.String(),
			Kind:       string(f.Kind),
			Rule:       clean(f.Rule),
			Title:      clean(f.Title),
			Location:   places(f),
			Fix:        clean(f.Fix),
			CVE:        clean(f.CVE),
			CWE:        clean(f.CWE),
			OWASP:      clean(f.OWASP),
			Status:     string(f.Status),
			Confidence: f.Confidence.String(),
		})
	}
	var b bytes.Buffer
	if err := htmlTemplate.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func orText(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
