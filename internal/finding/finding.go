// Package finding is the one model of a finding that every engine maps to:
// the fields, the ID (a fingerprint of rule, place and content), the
// merging of the same finding from several engines, and the status steps.
//
// A found secret's value is never printed, logged, stored or put in a
// report. A secret finding holds the kind, the rule, the places and a
// fingerprint, with fixed text. Finding has no field for the value;
// NewSecret is the one place that reads a value, and only to hash it; and
// Validate, which runs whenever a finding is written or printed, refuses a
// secret finding whose text is not the fixed text.
package finding

import (
	"errors"
	"time"
)

// Finding is one problem a check reported, de-duplicated across engines.
// The JSON field names are the output contract. "locations" is a list: the
// same problem can be in several places (the same secret on two lines of a
// file), and each place is shown. CVE, CWE, EPSS, FirstSeen, LastSeen and OWASP
// are left out of the JSON when they are not known, and EPSS also when it is
// 0; a zero elsewhere is a real count and stays.
type Finding struct {
	ID         string     `json:"id"`
	Kind       Kind       `json:"kind"`
	Rule       string     `json:"rule"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	Engines    []string   `json:"engines"`
	CVE        string     `json:"cve,omitempty"`
	CWE        string     `json:"cwe,omitempty"`
	Locations  []Location `json:"locations"`
	Title      string     `json:"title"`
	Fix        string     `json:"fix"`
	Reachable  Reachable  `json:"reachable"`
	EPSS       float64    `json:"epss,omitempty"` // probability of exploitation, 0 to 1; 0 is not known, or 0
	KEV        bool       `json:"kev"`            // in the known exploited vulnerabilities list
	Status     Status     `json:"status"`
	FirstSeen  time.Time  `json:"first_seen,omitzero"`
	LastSeen   time.Time  `json:"last_seen,omitzero"`
	OWASP      string     `json:"owasp,omitempty"`
	// MoreLocations counts the places past MaxLocations that are not
	// listed; zero when every place is listed.
	MoreLocations int `json:"more_locations"`
}

// MaxLocations is the most places a finding lists. One problem reported in
// more places than a person reads would make every merge of the finding
// copy and sort them all; past the cap, places are counted, not listed.
const MaxLocations = 1000

// CWEMalware is the weakness of a package that is malware itself.
const CWEMalware = "CWE-506"

// Location is where a finding is. A field that does not apply stays empty.
type Location struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Commit  string `json:"commit,omitempty"` // the git commit that has the file so, or the object when only a tag names it; empty for the folder as it is
	Package string `json:"package,omitempty"`
	Version string `json:"version,omitempty"`
	URL     string `json:"url,omitempty"`
}

// Reachable says whether the vulnerable code can be reached from the
// project's own code. Empty means unknown.
type Reachable string

// The three answers.
const (
	ReachableYes     Reachable = "yes"
	ReachableNo      Reachable = "no"
	ReachableUnknown Reachable = "unknown"
)

// MarshalText writes yes, no or unknown; empty is written as unknown.
func (r Reachable) MarshalText() ([]byte, error) {
	switch r {
	case "":
		return []byte(ReachableUnknown), nil
	case ReachableYes, ReachableNo, ReachableUnknown:
		return []byte(r), nil
	}
	return nil, errors.New("reachable is not yes, no or unknown")
}

// UnmarshalText takes only yes, no or unknown.
func (r *Reachable) UnmarshalText(b []byte) error {
	switch v := Reachable(b); v {
	case ReachableYes, ReachableNo, ReachableUnknown:
		*r = v
		return nil
	}
	return errors.New("reachable is not yes, no or unknown")
}

// Status is where a finding stands between runs.
type Status string

// The four statuses.
const (
	StatusNew    Status = "new"    // seen in this run, not in the one before
	StatusKnown  Status = "known"  // seen again
	StatusWaived Status = "waived" // a person accepted it with a waiver
	StatusFixed  Status = "fixed"  // no longer seen
)

var errStatus = errors.New("status is not new, known, waived or fixed")

func (s Status) valid() bool {
	switch s {
	case StatusNew, StatusKnown, StatusWaived, StatusFixed:
		return true
	}
	return false
}

// MarshalText refuses a status outside the four, empty included.
func (s Status) MarshalText() ([]byte, error) {
	if !s.valid() {
		return nil, errStatus
	}
	return []byte(s), nil
}

// UnmarshalText takes only the four statuses.
func (s *Status) UnmarshalText(b []byte) error {
	if v := Status(b); v.valid() {
		*s = v
		return nil
	}
	return errStatus
}

// Transition is the status after a run, from the status before it and
// whether the run saw the finding. It stores nothing.
//
//	new, known   seen -> known     not seen -> fixed
//	waived       seen -> waived    not seen -> fixed
//	fixed        seen -> new       not seen -> fixed
//
// A fixed finding that comes back is new again, so a person sees it.
func Transition(old Status, seen bool) (Status, error) {
	if !old.valid() {
		return "", errStatus
	}
	if !seen {
		return StatusFixed, nil
	}
	switch old {
	case StatusFixed:
		return StatusNew, nil
	case StatusWaived:
		return StatusWaived, nil
	}
	return StatusKnown, nil
}
