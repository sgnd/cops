package engine

import (
	"encoding/json"
	"slices"

	"github.com/sgnd/cops/internal/finding"
)

// Report is the summary of one run. Its JSON is part of the output
// contract; fields are only added, never renamed or removed:
//
//	{
//	  "failed": false,
//	  "skipped": ["code", "tls"],
//	  "kinds": [
//	    {"kind": "secret", "status": "ok", "reason": "",
//	     "counts": {"binary": 1, "files": 40},
//	     "engines": [{"name": "secret", "status": "ok", "reason": "",
//	                  "counts": {"binary": 1, "files": 40}}]},
//	    {"kind": "code", "status": "skipped", "reason": "not asked for in this run",
//	     "counts": {}, "engines": []},
//	    {"kind": "tls", "status": "skipped",
//	     "reason": "it needs data that is not on this machine, and this check makes no network call",
//	     "counts": {}, "engines": [ ... ]}
//	  ],
//	  "findings": [ ... ],
//	  "not_asked": ["code"]
//	}
//
// "kinds" has every kind of the closed list, in its fixed order. "engines"
// lists the engines of that kind by name; it is empty for a kind not asked
// for or with no engine. "counts" are what an engine read, skipped or
// dropped (see Count), when it returned in time with valid findings and
// counts, and for a kind the sum over its engines;
// an engine that covers two kinds counts in each. It is {} when there is
// nothing to count. "installed_folders", present only when there are some,
// names the folders an engine passed over as installed (the count
// "installed"), sorted, at most MaxInstalled; for a kind, the first of its
// engines' together. Its paths are text from the scanned folder. "stopped",
// present only for an engine that stopped before its checks were done, names
// the limit it stopped at, or says that every page refused; its status is ok, its findings are kept and it
// counts as capped, so the kind is incomplete. "reason"
// is empty for ok and one of the fixed
// reasons otherwise. "findings" are the merged findings of the engines that
// ended ok, and the findings that merged of an engine failed for a merge
// conflict, the most severe first. "failed" is Failed(). "skipped" has every
// kind with status skipped, whatever the reason, and "not_asked" is NotAsked(),
// the part of it that the run did not ask for; the rest is AskedSkipped().
//
// A skipped kind was not checked. Failed does not count it as failed; a
// policy reads the kinds and their reasons. The default gate fails on a
// kind the run asked for and skipped (AskedSkipped), and passes over one
// with ReasonNotAsked (NotAsked), which is no part of the run.
type Report struct {
	Kinds    []KindReport
	Findings []finding.Finding
}

// KindReport is how one kind ended. Status is failed if any of its engines
// failed or it has none, else skipped if any was skipped, else ok.
type KindReport struct {
	Kind        finding.Kind   `json:"kind"`
	Status      Status         `json:"status"`
	Reason      Reason         `json:"reason"`
	Counts      map[Count]int  `json:"counts"`
	Installed   []string       `json:"installed_folders,omitempty"`
	NoEnd       []string       `json:"-"` // the first of the advisories its engines left out (CountNoEnd), sorted; a note names them
	Unsupported []string       `json:"-"` // the first of the files its engines do not read (CountUnsupported), sorted; a note names them
	Pins        Pins           `json:"-"` // the requirements files that speak for the virtual environments in Installed; a note names the first
	File        string         `json:"-"` // what the engine that gave Reason stopped at, if it said (Failure)
	Engines     []EngineReport `json:"engines"`
}

// EngineReport is how one engine ended for a kind.
type EngineReport struct {
	Name      string        `json:"name"`
	Status    Status        `json:"status"`
	Reason    Reason        `json:"reason"`
	Counts    map[Count]int `json:"counts"`
	Installed []string      `json:"installed_folders,omitempty"`
	Stopped   Stop          `json:"stopped,omitempty"` // the limit it stopped at before its checks were done
	File      string        `json:"-"`                 // what the engine stopped at, if it said (Failure)
}

// Failed is true when a kind failed, or no kind was checked at all. A gate
// also reads Incomplete. A report that was never filled is failed, never clean.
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

// leftOut are the counts that mean a file, a port or a part of the history
// that should have been checked was not, or a finding was not reported.
var leftOut = []Count{CountTooLarge, CountCapped, CountUnreadable, CountUnsupported, CountUnresolved, CountNotRegular, CountNotSeen, CountMissing, CountOutOfRoot}

// Incomplete returns the kinds that ended ok and still left something out,
// in the fixed order. Their findings are real, but no findings is not
// clean, so a gate does not pass on them. Binary files do not count, nor
// do links and devices for the secret kind: the scan of a folder sees them
// in nearly every project, and a link's file is checked where it is. A
// link out of the scan root does count, as its file is checked nowhere.
// The interpreter links of a Python virtual environment (venv_links) do
// not: they point to the Python of the machine. Nor does a go.mod file that
// names no Go release (go_unknown): most name none, and a note says that Go
// itself was not checked. Nor does an advisory that was left out because it
// has no end and may be about another module (no_end): no upgrade clears it.
func (r Report) Incomplete() []finding.Kind {
	ks := []finding.Kind{}
	for _, k := range r.Kinds {
		if k.Status == StatusOK && slices.ContainsFunc(leftOut, func(c Count) bool {
			return k.Counts[c] > 0 && !(c == CountNotRegular && k.Kind == finding.KindSecret)
		}) {
			ks = append(ks, k.Kind)
		}
	}
	return ks
}

// NotAsked returns the kinds the run did not ask for, in the fixed order.
// They are no part of the run.
func (r Report) NotAsked() []finding.Kind {
	return r.skippedWhere(func(k KindReport) bool { return k.Reason == ReasonNotAsked })
}

// AskedSkipped returns the kinds the run asked for and skipped, for any
// reason, in the fixed order. They were not checked.
func (r Report) AskedSkipped() []finding.Kind {
	return r.skippedWhere(func(k KindReport) bool { return k.Reason != ReasonNotAsked })
}

// skippedWhere returns the skipped kinds that is true of, in the fixed
// order, as [] and not nil.
func (r Report) skippedWhere(is func(KindReport) bool) []finding.Kind {
	ks := []finding.Kind{}
	for _, k := range r.Kinds {
		if k.Status == StatusSkipped && is(k) {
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
		if k.Counts == nil {
			k.Counts = map[Count]int{}
		}
		engines := make([]EngineReport, len(k.Engines))
		for j, e := range k.Engines {
			if e.Counts == nil {
				e.Counts = map[Count]int{}
			}
			engines[j] = e
		}
		k.Engines = engines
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
		NotAsked []finding.Kind    `json:"not_asked"`
	}{r.Failed(), r.skippedWhere(func(KindReport) bool { return true }), kinds, findings, r.NotAsked()})
}
