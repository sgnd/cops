package finding

import (
	"cmp"
	"errors"
	"slices"
	"time"
)

// ErrDifferentID is returned by Merge for two findings that are not the
// same problem.
var ErrDifferentID = errors.New("findings have different IDs")

// Merge joins two reports of the same finding, as two engines or two runs
// give them; a is the first. Only findings with the same, non-empty ID,
// kind and rule merge. The result does not depend on the order of a and b,
// but for the text:
//
//   - engines: the union, sorted, each once;
//   - locations: the union, sorted, each once, cut at MaxLocations; the
//     places cut, and those either report did not list (MoreLocations),
//     are counted in MoreLocations, so a place given twice past the cap
//     may count twice;
//   - severity, confidence, EPSS: the higher;
//   - KEV: true if either says so;
//   - reachable: yes if either says yes, else no only if both say no, else
//     unknown: no never beats unknown;
//   - status: waived, then known, then new, then fixed: a report that saw
//     the finding beats one that calls it fixed, and a waiver beats both;
//   - first seen: the earlier, last seen: the later, compared as instants
//     and written in UTC (a zero time is not a time and never wins);
//   - CVE, CWE, fix, OWASP, title: a's when it is filled, else b's. A later
//     report never replaces the text of the first.
//
// Neither input is changed.
func Merge(a, b Finding) (Finding, error) {
	if a.ID == "" || b.ID == "" {
		return Finding{}, errors.New("a finding has no ID")
	}
	if a.ID != b.ID {
		return Finding{}, ErrDifferentID
	}
	if a.Kind != b.Kind || a.Rule != b.Rule {
		return Finding{}, errors.New("findings have the same ID but another kind or rule")
	}
	m := a
	m.Engines = union(a.Engines, b.Engines, cmp.Compare[string])
	m.Locations, m.MoreLocations = capPlaces(union(a.Locations, b.Locations, compareLocation), a.MoreLocations+b.MoreLocations)
	m.Severity = max(a.Severity, b.Severity)
	m.Confidence = max(a.Confidence, b.Confidence)
	m.EPSS = max(a.EPSS, b.EPSS)
	m.KEV = a.KEV || b.KEV
	m.Reachable = mergeReachable(a.Reachable, b.Reachable)
	m.Status = mergeStatus(a.Status, b.Status)
	m.FirstSeen = earlier(a.FirstSeen, b.FirstSeen)
	m.LastSeen = later(a.LastSeen, b.LastSeen)
	m.CVE = pick(a.CVE, b.CVE)
	m.CWE = pick(a.CWE, b.CWE)
	m.Fix = pick(a.Fix, b.Fix)
	m.OWASP = pick(a.OWASP, b.OWASP)
	m.Title = pick(a.Title, b.Title)
	return m, nil
}

func union[T comparable](a, b []T, compare func(T, T) int) []T {
	u := make([]T, 0, len(a)+len(b))
	u = append(append(u, a...), b...)
	slices.SortFunc(u, compare)
	return slices.Compact(u)
}

// capPlaces keeps the first MaxLocations of places, which are sorted, and
// counts the rest on more.
func capPlaces(places []Location, more int) ([]Location, int) {
	if len(places) > MaxLocations {
		more += len(places) - MaxLocations
		places = slices.Clone(places[:MaxLocations])
	}
	return places, more
}

// addPlaces adds places to have and keeps the first MaxLocations, as Merge
// does, and counts the rest on more. have is sorted, holds each place once
// and belongs to the caller: it is changed in place, so adding to a
// finding at the cap costs the same however many places came before.
func addPlaces(have []Location, more int, places []Location) ([]Location, int) {
	places = slices.Clone(places)
	slices.SortFunc(places, compareLocation)
	for _, l := range slices.Compact(places) {
		i, found := slices.BinarySearchFunc(have, l, compareLocation)
		switch {
		case found:
		case i == MaxLocations:
			more++
		default:
			have = slices.Insert(have, i, l)
			if len(have) > MaxLocations {
				have = have[:MaxLocations]
				more++
			}
		}
	}
	return have, more
}

func compareLocation(a, b Location) int {
	return cmp.Or(
		cmp.Compare(a.File, b.File),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.Commit, b.Commit),
		cmp.Compare(a.Package, b.Package),
		cmp.Compare(a.Version, b.Version),
		cmp.Compare(a.URL, b.URL),
	)
}

func mergeReachable(a, b Reachable) Reachable {
	switch {
	case a == ReachableYes || b == ReachableYes:
		return ReachableYes
	case a == ReachableNo && b == ReachableNo:
		return ReachableNo
	}
	return ReachableUnknown
}

var statusRank = map[Status]int{StatusFixed: 1, StatusNew: 2, StatusKnown: 3, StatusWaived: 4}

func mergeStatus(a, b Status) Status {
	if statusRank[b] > statusRank[a] {
		return b
	}
	return a
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b.UTC()
	}
	return a.UTC()
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b.UTC()
	}
	return a.UTC()
}

// pick is a, the first report's text, or b when a is empty.
func pick(a, b string) string {
	if a == "" {
		return b
	}
	return a
}
