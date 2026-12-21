// Package gate decides whether a run passes: it reads the report of a run
// against a policy. There is one policy for now, the built-in default.
package gate

import (
	"slices"

	"github.com/sgnd/cops/internal/engine"
	"github.com/sgnd/cops/internal/finding"
)

// The rules of the default policy. The names are part of the output
// contract.
const (
	RuleFailed     = "kind-failed"      // a kind failed, or nothing was checked
	RuleIncomplete = "kind-incomplete"  // a kind left out files, ports or findings
	RuleSkipped    = "kind-skipped"     // a kind the run asked for was skipped
	RuleSecret     = "secret-found"     // any new secret, whatever its severity
	RuleSeverity   = "severity-high"    // a new finding of severity high or critical
	RuleUnrated    = "severity-unrated" // a new finding that no one rated
	RuleExploited  = "known-exploited"  // a vulnerability that is being exploited
)

// Verdict is the gate's answer. Passed is true only when FailedRules is
// empty.
type Verdict struct {
	Passed      bool     `json:"passed"`
	Policy      string   `json:"policy"`
	FailedRules []string `json:"failed_rules"`
}

// Default judges a report against the built-in policy. A kind the run asked
// for may not be skipped, whatever the reason, as it was not checked; a
// kind not asked for (reason ReasonNotAsked) is no part of the run.
func Default(r engine.Report) Verdict {
	v := Verdict{Policy: "default", FailedRules: []string{}}
	fail := func(rule string, broken bool) {
		if broken {
			v.FailedRules = append(v.FailedRules, rule)
		}
	}
	found := func(is func(finding.Finding) bool) bool {
		return slices.ContainsFunc(r.Findings, func(f finding.Finding) bool {
			return f.Status == finding.StatusNew && is(f)
		})
	}
	fail(RuleFailed, r.Failed())
	fail(RuleIncomplete, len(r.Incomplete()) > 0)
	fail(RuleSkipped, len(r.AskedSkipped()) > 0)
	fail(RuleSecret, found(func(f finding.Finding) bool { return f.Kind == finding.KindSecret }))
	fail(RuleSeverity, found(func(f finding.Finding) bool { return f.Severity >= finding.SeverityHigh }))
	fail(RuleUnrated, found(func(f finding.Finding) bool { return f.Severity == finding.SeverityUnrated }))
	fail(RuleExploited, found(func(f finding.Finding) bool { return f.KEV }))
	v.Passed = len(v.FailedRules) == 0
	return v
}
