package finding

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
)

// nameRe is the shape of an engine name and of a secret rule name.
var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Validate says whether f may be written or printed. Its errors name the
// field, never its content, so an error cannot carry a secret either.
//
// Every finding: an ID of 64 hex characters, a kind from the list, a set
// severity and confidence, a known status and reachable answer, an EPSS
// between 0 and 1, at most MaxLocations places and more_locations only
// beside that many, every file a clean path relative to the scan root, every
// commit 40 hex characters, and
// engine names of lowercase letters, digits, dots,
// dashes and underscores.
//
// A secret finding also: a rule name of that shape, the fixed title, fix
// and CWE, no CVE or OWASP, and places that are only a file, a line and
// a commit.
// The value cannot be checked for by itself, as Validate never sees it; so
// every field that could carry it either has fixed text or is refused. The
// rule and the file are what remains: they must come from the engine's rule
// list and the file walk, never from the matched text.
func (f Finding) Validate() error {
	if !hex64Re.MatchString(f.ID) {
		return errors.New("finding: id is not a fingerprint")
	}
	if _, err := ParseKind(string(f.Kind)); err != nil {
		return errors.New("finding: kind is not in the list")
	}
	if f.Severity < SeverityUnrated || f.Severity > SeverityCritical {
		return errors.New("finding: severity is not set")
	}
	if f.Confidence < ConfidenceLow || f.Confidence > ConfidenceHigh {
		return errors.New("finding: confidence is not set")
	}
	if !f.Status.valid() {
		return errors.New("finding: status is not in the list")
	}
	if _, err := f.Reachable.MarshalText(); err != nil {
		return errors.New("finding: reachable is not yes, no or unknown")
	}
	if math.IsNaN(f.EPSS) || f.EPSS < 0 || f.EPSS > 1 {
		return errors.New("finding: epss is not between 0 and 1")
	}
	if len(f.Locations) > MaxLocations || f.MoreLocations < 0 || f.MoreLocations > 0 && len(f.Locations) < MaxLocations {
		return errors.New("finding: the places are more than the cap, or more_locations does not fit them")
	}
	for _, l := range f.Locations {
		if l.Commit != "" && !commitRe.MatchString(l.Commit) {
			return errors.New("finding: a commit is not the full name of one")
		}
		if l.File == "" {
			continue
		}
		if p, err := scanPath(l.File); err != nil || p != l.File {
			return errors.New("finding: a file is not a clean path relative to the scan root")
		}
	}
	for _, e := range f.Engines {
		if !nameRe.MatchString(e) {
			return errors.New("finding: an engine name has the wrong shape")
		}
	}
	if f.Kind == KindSecret {
		return f.validateSecret()
	}
	return nil
}

func (f Finding) validateSecret() error {
	switch {
	case !nameRe.MatchString(f.Rule):
		return errors.New("secret finding: rule is not a rule name")
	case f.Title != secretTitle(f.Rule):
		return errors.New("secret finding: title is not the fixed title")
	case f.Fix != secretFix:
		return errors.New("secret finding: fix is not the fixed text")
	case f.CWE != secretCWE:
		return errors.New("secret finding: cwe is not the fixed one")
	case f.CVE != "" || f.OWASP != "":
		return errors.New("secret finding: cve and owasp must be empty")
	}
	for _, l := range f.Locations {
		if l.URL != "" || l.Package != "" || l.Version != "" {
			return errors.New("secret finding: a place holds more than a file, a line and a commit")
		}
	}
	return nil
}

var (
	hex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// findingFields is Finding without its methods, for encoding/json.
type findingFields Finding

// MarshalJSON writes a valid finding only. Empty engines and locations are
// written as empty lists.
func (f Finding) MarshalJSON() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	p := findingFields(f)
	if p.Engines == nil {
		p.Engines = []string{}
	}
	if p.Locations == nil {
		p.Locations = []Location{}
	}
	return json.Marshal(p)
}

// UnmarshalJSON reads a finding and refuses one that is not valid.
func (f *Finding) UnmarshalJSON(b []byte) error {
	var p findingFields
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if err := Finding(p).Validate(); err != nil {
		return err
	}
	*f = Finding(p)
	return nil
}

// String is the finding's JSON, or the reason it is not valid. A finding
// that fails Validate is never printed field by field.
func (f Finding) String() string {
	b, err := f.MarshalJSON()
	if err != nil {
		return "finding(not valid: " + err.Error() + ")"
	}
	return string(b)
}

// Format prints String for every verb, %#v and %+v included, so fmt and
// loggers never walk the fields of a finding.
func (f Finding) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, f.String()) }
