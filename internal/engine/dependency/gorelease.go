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
// all, or all that a release fixes. That release is part of its ID, and so are
// the advisories that stay: when a newer release is needed, or one more
// advisory without a fix arrives, it is another finding.
func (p *pack) matchGo(pkg Package, set *finding.Set) error {
	hits, err := p.goHits(pkg.Version)
	if err != nil {
		return err
	}
	if len(hits) == 0 {
		return nil
	}
	clears, stay, err := p.goClears(pkg.Version)
	if err != nil {
		return err
	}
	content := []string{pkg.Version, clears}
	if clears == "" {
		stay = hits
	}
	for _, h := range stay {
		content = append(content, h.a.id)
	}
	slices.Sort(content[2:])
	id, err := finding.ID(finding.KindDependency, RuleGoRelease, pkg.File, strings.Join(content, "\x00"))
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
		Title:      goTitle(pkg.Version, hits),
		Fix:        goFixText(pkg.Version, clears, len(stay)),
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

// goHits are the advisories that cover the standard library or the toolchain
// of the Go release ver, each once.
func (p *pack) goHits(ver string) ([]hit, error) {
	var hits []hit
	for _, name := range []string{goStdlib, goToolchain} {
		of, err := p.hits(Package{Ecosystem: ecosystemGo, Name: name, Version: ver})
		if err != nil {
			return nil, err
		}
		for _, h := range of {
			if !slices.ContainsFunc(hits, func(o hit) bool { return o.a.id == h.a.id }) {
				hits = append(hits, h)
			}
		}
	}
	return hits, nil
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

// goClears is the lowest Go release after ver that no advisory about the
// standard library or the toolchain covers. Only the releases that fix
// something are tried: the first release that is clear is one of them. It is
// not always the highest of them, nor the highest fix of what covers ver, as a
// later release can have flaws of its own.
//
// When an advisory that no release fixes covers each of them, it is the lowest
// one that only such advisories cover, and stay are those. It is "" when there
// is none.
func (p *pack) goClears(ver string) (release string, stay []hit, err error) {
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
	// lowest is the first fix that no entry of in covers.
	lowest := func(in []affected) string {
		for _, e := range fixes {
			if !slices.ContainsFunc(in, func(af affected) bool { hit, _ := af.affects(e.v); return hit }) {
				return e.text
			}
		}
		return ""
	}
	if release = lowest(entries); release != "" {
		return release, nil, nil
	}
	ended := slices.Clone(entries)
	for i, af := range ended {
		ended[i].ranges = nil
		for _, evs := range af.ranges {
			if n := endOf(evs); n > 0 {
				ended[i].ranges = append(ended[i].ranges, evs[:n])
			}
		}
	}
	if release = lowest(ended); release == "" {
		return "", nil, nil
	}
	stay, err = p.goHits(release)
	return release, stay, err
}

// goTitle says what is known of the Go release, and names the advisory when
// there is only one.
func goTitle(version string, hits []hit) string {
	known := fmt.Sprintf("%d known vulnerabilities", len(hits))
	if len(hits) == 1 {
		known = "1 known vulnerability, " + hits[0].a.id
	}
	return "go.mod lets a build use Go " + version + ", whose standard library and tools have " + known
}

// goReadAt says where the advisories behind the finding can be read, as the
// finding gives their number.
const goReadAt = ". Read the advisories at https://pkg.go.dev/vuln/, or run govulncheck, which also says which of them the code reaches"

// goFixText is the fix of the finding about Go itself. It says what is known:
// the release go.mod names, not the one a build does use. stay is how many
// advisories cover the release clears as well, as no release fixes them.
func goFixText(version, clears string, stay int) string {
	if clears == "" {
		return "the advisory data names no later Go release that is clear of all of them; a build with a newer Go may be clear of some" + goReadAt
	}
	left := ""
	switch {
	case stay == 1:
		left = ". 1 advisory has no fix yet and covers that release too"
	case stay > 1:
		left = fmt.Sprintf(". %d advisories have no fix yet and cover that release too", stay)
	}
	return "set the toolchain line of go.mod to go" + clears + " or later, or its go line to " + clears +
		"; the go line of a library asks the same of every project that uses it, and a build with GOTOOLCHAIN=local ignores the toolchain line" + left +
		". A build that already uses a newer Go than " + version + " may be clear" + goReadAt
}
