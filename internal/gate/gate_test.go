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
		{"only skipped", engine.Report{Kinds: []engine.KindReport{kind(finding.KindSecret, engine.StatusSkipped, nil)}}, []string{RuleFailed}},
		{"one skipped beside one ok", engine.Report{Kinds: []engine.KindReport{ok, kind(finding.KindSecret, engine.StatusSkipped, nil)}}, nil},
		{"an unsupported lockfile", count(finding.KindDependency, engine.CountUnsupported), []string{RuleIncomplete}},
		{"an unreadable advisory", count(finding.KindDependency, engine.CountUnreadable), []string{RuleIncomplete}},
		{"a dependency without a version", count(finding.KindDependency, engine.CountUnresolved), []string{RuleIncomplete}},
		{"a linked lockfile", count(finding.KindDependency, engine.CountNotRegular), []string{RuleIncomplete}},
		{"a large text file", count(finding.KindSecret, engine.CountTooLarge), []string{RuleIncomplete}},
		{"capped findings", count(finding.KindWorkflow, engine.CountCapped), []string{RuleIncomplete}},
		{"a host that is silent", count(finding.KindService, engine.CountNotSeen), []string{RuleIncomplete}},
		{"a link in the tree", count(finding.KindSecret, engine.CountNotRegular), nil},
		{"a picture in the tree", count(finding.KindSecret, engine.CountBinary), nil},
		{"medium", with(finding.Finding{Kind: finding.KindIaC, Severity: finding.SeverityMedium}), nil},
		{"high", with(finding.Finding{Kind: finding.KindIaC, Severity: finding.SeverityHigh}), []string{RuleSeverity}},
		{"low secret", with(finding.Finding{Kind: finding.KindSecret, Severity: finding.SeverityLow}), []string{RuleSecret}},
		{"low but exploited", with(finding.Finding{Kind: finding.KindDependency, Severity: finding.SeverityLow, KEV: true}), []string{RuleExploited}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Default(tt.rep, nil)
			if !slices.Equal(v.FailedRules, tt.want) {
				t.Errorf("failed rules = %v, want %v", v.FailedRules, tt.want)
			}
			if v.Passed != (len(tt.want) == 0) {
				t.Errorf("passed = %v with failed rules %v", v.Passed, v.FailedRules)
			}
		})
	}
}

// A kind somebody asked for by name may not be skipped quietly.
func TestANamedKindMayNotBeSkipped(t *testing.T) {
	rep := engine.Report{Kinds: []engine.KindReport{
		{Kind: finding.KindSecret, Status: engine.StatusOK},
		{Kind: finding.KindDependency, Status: engine.StatusSkipped, Reason: engine.ReasonOffline},
	}}
	if v := Default(rep, []finding.Kind{finding.KindSecret}); !v.Passed {
		t.Errorf("a skipped kind nobody named failed the gate: %v", v.FailedRules)
	}
	if v := Default(rep, []finding.Kind{finding.KindSecret, finding.KindDependency}); !slices.Equal(v.FailedRules, []string{RuleSkipped}) {
		t.Errorf("failed rules = %v, want %s", v.FailedRules, RuleSkipped)
	}
}
