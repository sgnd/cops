package dependency

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// RuleGoRelease is the rule of the one finding about Go itself: the Go release
// that go.mod names has known vulnerabilities.
const RuleGoRelease = "go-release"

// matchGo adds one finding for the Go release pkg is at, when an advisory
// covers the standard library or the toolchain of it. All of them have one
// cause and one fix. The finding names the lowest release that clears them
// all, which is part of its ID: when a newer one is needed, it is another
// finding.
func (p *pack) matchGo(pkg Package, set *finding.Set) error {
	var hits []hit
	for _, name := range []string{goStdlib, goToolchain} {
		pkg.Name = name
		of, err := p.hits(pkg)
		if err != nil {
			return err
		}
		for _, h := range of {
			if !slices.ContainsFunc(hits, func(o hit) bool { return o.a.id == h.a.id }) {
				hits = append(hits, h)
			}
		}
	}
	if len(hits) == 0 {
		return nil
	}
	clears := p.goClears(pkg.Version)
	id, err := finding.ID(finding.KindDependency, RuleGoRelease, pkg.File, strings.Join([]string{pkg.Version, clears}, "\x00"))
	if err != nil {
		return errPath
	}
	f := finding.Finding{
		ID:         id,
		Kind:       finding.KindDependency,
		Rule:       RuleGoRelease,
		Severity:   goSeverity(hits),
		Confidence: finding.ConfidenceLow, // a build may use a newer Go
		Engines:    []string{Name},
		Locations:  []finding.Location{{File: pkg.File, Package: "go", Version: pkg.Version}},
		Title:      goTitle(pkg.Version, len(hits)),
		Fix:        goFixText(pkg.Version, clears),
		Reachable:  finding.ReachableUnknown,
		Status:     finding.StatusNew,
	}
	// The finding has room for one CVE: an exploited one, or the only one.
	for _, h := range hits {
		cve, kev, epss := p.threat(h.a)
		if kev && !f.KEV || len(hits) == 1 {
			f.CVE = cve
		}
		f.KEV = f.KEV || kev
		f.EPSS = max(f.EPSS, epss)
	}
	if err := set.Add(f); err != nil {
		return errMerge
	}
	return nil
}

// goSeverity is the severity of the worst of hits. One that no one rated may
// be worse than a rated one that is not high, so it counts before that.
func goSeverity(hits []hit) finding.Severity {
	worst, unrated := finding.SeverityUnrated, false
	for _, h := range hits {
		worst = max(worst, h.a.severity)
		unrated = unrated || h.a.severity == finding.SeverityUnrated
	}
	if unrated && worst < finding.SeverityHigh {
		return finding.SeverityUnrated
	}
	return worst
}

// goClears is the lowest Go release after ver that no entry about the standard
// library or the toolchain covers, or "". Only the releases that fix something
// are tried: the first release that is clear is one of them. It is not always
// the highest of them, nor the highest fix of what covers ver, as a later
// release can have flaws of its own.
func (p *pack) goClears(ver string) string {
	now := mustParse(ver)
	var entries []affected
	for _, name := range []string{goStdlib, goToolchain} {
		for _, a := range p.index[key(ecosystemGo, name)] {
			for _, af := range a.affected {
				if af.ecosystem == ecosystemGo && af.name == name {
					entries = append(entries, af)
				}
			}
		}
	}
	var fixes []event
	for _, af := range entries {
		for _, evs := range af.ranges {
			for _, e := range evs {
				if e.kind != fixed {
					continue
				}
				// A fix in a release candidate is in the release.
				text, _, _ := strings.Cut(strings.TrimPrefix(e.text, "v"), "-")
				if v, err := parseVersion(text); err == nil && compareVersion(v, now) > 0 {
					fixes = append(fixes, event{fixed, v, text})
				}
			}
		}
	}
	sortEvents(fixes)
	for _, e := range fixes {
		if !slices.ContainsFunc(entries, func(af affected) bool { in, _ := af.affects(e.v); return in }) {
			return e.text
		}
	}
	return ""
}

func goTitle(version string, n int) string {
	known := "1 known vulnerability"
	if n != 1 {
		known = fmt.Sprintf("%d known vulnerabilities", n)
	}
	return "go.mod lets a build use Go " + version + ", whose standard library and tools have " + known
}

// goFixText is the fix of the finding about Go itself. It says what is known:
// the release go.mod names, not the one a build does use.
func goFixText(version, clears string) string {
	if clears == "" {
		return "the advisory data names no later Go release that is clear of all of them; a build with a newer Go may be clear of some"
	}
	return "set the toolchain line of go.mod to go" + clears + " or later, or its go line to " + clears +
		"; the go line of a library asks the same of every project that uses it, and a build with GOTOOLCHAIN=local ignores the toolchain line. A build that already uses a newer Go than " + version + " may be clear"
}
