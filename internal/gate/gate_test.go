package gate

import (
	"slices"
	"testing"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

func TestDefault(t *testing.T) {
	kind := func(k finding.Kind, s engine.Status, c map[engine.Count]int) engine.KindReport {
		return engine.KindReport{Kind: k, Status: s, Counts: c}
	}
	skipped := func(k finding.Kind, why engine.Reason) engine.KindReport {
		return engine.KindReport{Kind: k, Status: engine.StatusSkipped, Reason: why}
	}
	ok := kind(finding.KindIaC, engine.StatusOK, nil)
	with := func(f finding.Finding) engine.Report {
		f.Status = finding.StatusNew
		return engine.Report{Kinds: []engine.KindReport{ok}, Findings: []finding.Finding{f}}
	}
	count := func(k finding.Kind, c engine.Count) engine.Report {
		return engine.Report{Kinds: []engine.KindReport{kind(k, engine.StatusOK, map[engine.Count]int{c: 1})}}
	}
	tests := []struct {
		name string
		rep  engine.Report
		want []string
	}{
		{"clean", engine.Report{Kinds: []engine.KindReport{ok}}, nil},
		{"never filled", engine.Report{}, []string{RuleFailed}},
		{"one kind failed", engine.Report{Kinds: []engine.KindReport{ok, kind(finding.KindSecret, engine.StatusFailed, nil)}}, []string{RuleFailed}},
		{"only kinds not asked for", engine.Report{Kinds: []engine.KindReport{skipped(finding.KindSecret, engine.ReasonNotAsked)}}, []string{RuleFailed}},
		{"only skipped", engine.Report{Kinds: []engine.KindReport{skipped(finding.KindDependency, engine.ReasonOffline)}}, []string{RuleFailed, RuleSkipped}},
		{"one not asked for beside one ok", engine.Report{Kinds: []engine.KindReport{ok, skipped(finding.KindSecret, engine.ReasonNotAsked)}}, nil},
		{"one skipped offline beside one ok", engine.Report{Kinds: []engine.KindReport{ok, skipped(finding.KindDependency, engine.ReasonOffline)}}, []string{RuleSkipped}},
		{"one skipped with no reason beside one ok", engine.Report{Kinds: []engine.KindReport{ok, skipped(finding.KindDependency, "")}}, []string{RuleSkipped}},
		{"an unsupported lockfile", count(finding.KindDependency, engine.CountUnsupported), []string{RuleIncomplete}},
		{"an unreadable advisory", count(finding.KindDependency, engine.CountUnreadable), []string{RuleIncomplete}},
		{"a dependency without a version", count(finding.KindDependency, engine.CountUnresolved), []string{RuleIncomplete}},
		{"a linked lockfile", count(finding.KindDependency, engine.CountNotRegular), []string{RuleIncomplete}},
		{"a large text file", count(finding.KindSecret, engine.CountTooLarge), []string{RuleIncomplete}},
		{"capped findings", count(finding.KindWorkflow, engine.CountCapped), []string{RuleIncomplete}},
		{"a host that is silent", count(finding.KindService, engine.CountNotSeen), []string{RuleIncomplete}},
		{"a text file with a NUL byte", count(finding.KindSecret, engine.CountUnreadable), []string{RuleIncomplete}},
		{"a link out of the scan root", count(finding.KindSecret, engine.CountOutOfRoot), []string{RuleIncomplete}},
		{"a link in the tree", count(finding.KindSecret, engine.CountNotRegular), nil},
		{"a picture in the tree", count(finding.KindSecret, engine.CountBinary), nil},
		{"an interpreter link of a virtual environment", count(finding.KindSecret, engine.CountVenvLinks), nil},
		{"a folder of installed packages", count(finding.KindSecret, engine.CountInstalled), nil},
		{"a go.mod file that names no Go release", count(finding.KindDependency, engine.CountGoUnknown), nil},
		{"an advisory without an end that may be about another module", count(finding.KindDependency, engine.CountNoEnd), nil},
		{"an old TLS version that could not be judged", count(finding.KindTLS, engine.CountOldTLS), nil},
		{"a weak cipher that could not be judged", count(finding.KindTLS, engine.CountWeakCipher), nil},
		{"a page that refused", count(finding.KindWeb, engine.CountRefused), nil},
		{"medium", with(finding.Finding{Kind: finding.KindIaC, Severity: finding.SeverityMedium}), nil},
		{"high", with(finding.Finding{Kind: finding.KindIaC, Severity: finding.SeverityHigh}), []string{RuleSeverity}},
		{"critical", with(finding.Finding{Kind: finding.KindIaC, Severity: finding.SeverityCritical}), []string{RuleSeverity}},
		{"low service", with(finding.Finding{Kind: finding.KindService, Severity: finding.SeverityLow}), nil},
		{"waived secret", engine.Report{Kinds: []engine.KindReport{ok}, Findings: []finding.Finding{{Kind: finding.KindSecret, Severity: finding.SeverityHigh, Status: finding.StatusWaived}}}, nil},
		{"unrated", with(finding.Finding{Kind: finding.KindDependency, Severity: finding.SeverityUnrated}), []string{RuleUnrated}},
		{"unrated and known", engine.Report{Kinds: []engine.KindReport{ok}, Findings: []finding.Finding{{Kind: finding.KindDependency, Severity: finding.SeverityUnrated, Status: finding.StatusKnown}}}, nil},
		{"low secret", with(finding.Finding{Kind: finding.KindSecret, Severity: finding.SeverityLow}), []string{RuleSecret}},
		{"low but exploited", with(finding.Finding{Kind: finding.KindDependency, Severity: finding.SeverityLow, KEV: true}), []string{RuleExploited}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Default(tt.rep)
			if !slices.Equal(v.FailedRules, tt.want) {
				t.Errorf("failed rules = %v, want %v", v.FailedRules, tt.want)
			}
			if v.Passed != (len(tt.want) == 0) {
				t.Errorf("passed = %v with failed rules %v", v.Passed, v.FailedRules)
			}
		})
	}
}

// The rule names are part of the output contract: a script reads them in
// data.gate.failed_rules. A rule is only added; a rename or a removal waits
// for a new major version.
func TestRuleNamesAreTheContract(t *testing.T) {
	got := []string{RuleFailed, RuleIncomplete, RuleSkipped, RuleSecret, RuleSeverity, RuleUnrated, RuleExploited}
	want := []string{"kind-failed", "kind-incomplete", "kind-skipped", "secret-found", "severity-high", "severity-unrated", "known-exploited"}
	if !slices.Equal(got, want) {
		t.Errorf("rules = %q, want %q", got, want)
	}
	if v := Default(engine.Report{}); v.Policy != "default" {
		t.Errorf("policy = %q, want default", v.Policy)
	}
}
