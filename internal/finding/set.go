package finding

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
)

// Set holds findings by ID; a finding added twice is merged (see Merge).
// The zero value is an empty set ready to use. A Set is not safe for use
// by several goroutines at once.
type Set struct {
	byID map[string]Finding
}

// Add puts f in the set, or merges it into the finding with the same ID.
func (s *Set) Add(f Finding) error {
	if f.ID == "" {
		return errors.New("a finding has no ID")
	}
	if s.byID == nil {
		s.byID = map[string]Finding{}
	}
	if old, ok := s.byID[f.ID]; ok {
		m, err := Merge(old, f)
		if err != nil {
			return err
		}
		f = m
	} else {
		f = clone(f)
	}
	s.byID[f.ID] = f
	return nil
}

// Get returns the finding with this ID, and whether there is one.
func (s *Set) Get(id string) (Finding, bool) {
	f, ok := s.byID[id]
	return clone(f), ok
}

// Len is the number of findings.
func (s *Set) Len() int { return len(s.byID) }

// List returns every finding, what to look at first at the top: malware,
// then what is known to be exploited, then the more severe, then the more likely to be
// exploited, then by ID. The likelihood comes after the severity since only
// a vulnerability with a CVE has one: malware and a leaked secret do not.
func (s *Set) List() []Finding {
	l := make([]Finding, 0, len(s.byID))
	for _, f := range s.byID {
		l = append(l, clone(f))
	}
	slices.SortFunc(l, func(a, b Finding) int {
		return cmp.Or(first(a.CWE == CWEMalware, b.CWE == CWEMalware), first(a.KEV, b.KEV), cmp.Compare(b.Severity, a.Severity), cmp.Compare(b.EPSS, a.EPSS), cmp.Compare(a.ID, b.ID))
	})
	return l
}

// first puts the one that is true before the one that is not.
func first(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// clone copies the slices of f, so the set and its callers never share them.
func clone(f Finding) Finding {
	f.Engines = slices.Clone(f.Engines)
	f.Locations = slices.Clone(f.Locations)
	return f
}

// Format prints only the number of findings, for every verb, so fmt and
// loggers never walk the findings in the set past Validate.
func (s Set) Format(st fmt.State, _ rune) {
	word := "findings"
	if len(s.byID) == 1 {
		word = "finding"
	}
	fmt.Fprintf(st, "finding.Set(%d %s)", len(s.byID), word)
}
