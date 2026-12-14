package engine

import (
	"encoding/json"

	"github.com/sgnd/cops/internal/finding"
)

// Report is the summary of one run. Its JSON is part of the output
// contract; fields are only added, never renamed or removed:
//
//	{
//	  "failed": true,
//	  "skipped": ["code", "tls"],
//	  "kinds": [
//	    {"kind": "secret", "status": "ok", "reason": "",
//	     "engines": [{"name": "secret", "status": "ok", "reason": ""}]},
//	    {"kind": "code", "status": "failed", "reason": "no engine covers this kind",
//	     "engines": []}
//	  ],
//	  "findings": [ ... ]
//	}
//
// "kinds" has every kind of the closed list, in its fixed order. "engines"
// lists the engines of that kind by name; it is empty for a kind not asked
// for or with no engine. "reason" is empty for ok and one of the fixed
// reasons otherwise. "findings" are the merged findings of the engines that
// ended ok, and the findings that merged of an engine failed for a merge
// conflict, the most severe first. "failed" is Failed() and "skipped" is
// Skipped().
//
// A skipped kind does not fail the gate, and it was not checked either.
// Every output of a report that is not failed and has skipped kinds says
// that it passed with kinds skipped, and names them; a policy that needs a
// kind checked reads Skipped.
type Report struct {
	Kinds    []KindReport
	Findings []finding.Finding
}

// KindReport is how one kind ended. Status is failed if any of its engines
// failed or it has none, else skipped if any was skipped, else ok.
type KindReport struct {
	Kind    finding.Kind   `json:"kind"`
	Status  Status         `json:"status"`
	Reason  Reason         `json:"reason"`
	Engines []EngineReport `json:"engines"`
}

// EngineReport is how one engine ended for a kind.
type EngineReport struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Reason Reason `json:"reason"`
}

// Failed is true when the gate must not pass: a kind failed, or no kind was
// checked at all. A report that was never filled is failed, never clean.
func (r Report) Failed() bool {
	checked := false
	for _, k := range r.Kinds {
		switch k.Status {
		case StatusOK:
			checked = true
		case StatusSkipped:
		default:
			return true
		}
	}
	return !checked
}

// Skipped returns the kinds that were skipped, for any reason, in the
// fixed order. They were not checked.
func (r Report) Skipped() []finding.Kind {
	ks := []finding.Kind{}
	for _, k := range r.Kinds {
		if k.Status == StatusSkipped {
			ks = append(ks, k.Kind)
		}
	}
	return ks
}

// MarshalJSON writes the shape documented on Report, with empty lists as
// [] and not null.
func (r Report) MarshalJSON() ([]byte, error) {
	kinds := make([]KindReport, len(r.Kinds))
	for i, k := range r.Kinds {
		if k.Engines == nil {
			k.Engines = []EngineReport{}
		}
		kinds[i] = k
	}
	findings := r.Findings
	if findings == nil {
		findings = []finding.Finding{}
	}
	return json.Marshal(struct {
		Failed   bool              `json:"failed"`
		Skipped  []finding.Kind    `json:"skipped"`
		Kinds    []KindReport      `json:"kinds"`
		Findings []finding.Finding `json:"findings"`
	}{r.Failed(), r.Skipped(), kinds, findings})
}
