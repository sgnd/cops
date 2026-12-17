package dependency

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/finding"
)

// The OSV ecosystems the engine reads, as OSV names them.
const (
	ecosystemGo  = "Go"
	ecosystemNPM = "npm"
)

var errAdvisory = errors.New("dependency engine: an advisory does not parse")

// The OSV schema, the fields the engine reads.
type osvFile struct {
	ID               string          `json:"id"`
	Withdrawn        string          `json:"withdrawn"`
	Aliases          []string        `json:"aliases"`
	Summary          string          `json:"summary"`
	Severity         []osvSeverity   `json:"severity"`
	Affected         []osvAffected   `json:"affected"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges   []osvRange    `json:"ranges"`
	Versions []string      `json:"versions"`
	Severity []osvSeverity `json:"severity"`
}

type osvRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

// advisory is an OSV advisory as the matcher uses it: every text in it
// has been checked or cleaned.
type advisory struct {
	id       string   // the shape of advisoryIDRe
	cves     []string // the shape of cveRe, sorted
	aliases  []string // as the data gives them; only compared
	title    string   // cleaned by cleanTitle
	severity finding.Severity
	affected []affected // Go and npm entries only
}

type affected struct {
	ecosystem, name string
	ranges          [][]event
	versions        []version
	broken          bool // a range or a version of it does not parse, and is not in the two above
}

type eventKind int

// The events of a range, in the order they take at one version.
const (
	introduced eventKind = iota
	fixed
	lastAffected
)

type event struct {
	kind eventKind
	v    version
	text string // the version as the data gives it, checked by parseVersion
}

// parseAdvisory reads one OSV file. Entries of other ecosystems are
// passed over unchecked; ranges of a type other than SEMVER and
// ECOSYSTEM (GIT) are passed over. In a Go or npm entry, an event that is
// not exactly one of introduced, fixed, last_affected or limit, or a
// version that does not parse, makes that entry broken. A withdrawn
// advisory parses with no entries.
func parseAdvisory(src []byte) (*advisory, error) {
	var f osvFile
	if err := json.Unmarshal(src, &f); err != nil || !advisoryIDRe.MatchString(f.ID) {
		return nil, errAdvisory
	}
	a := &advisory{id: f.ID, title: cleanTitle(f.Summary), severity: severityOf(f), aliases: f.Aliases}
	if a.malicious() {
		a.severity = finding.SeverityCritical // the data gives none
	}
	if a.title == "" {
		a.title = "known vulnerability " + f.ID
	}
	for _, al := range append([]string{f.ID}, f.Aliases...) {
		if cveRe.MatchString(al) {
			a.cves = append(a.cves, al)
		}
	}
	slices.Sort(a.cves)
	if f.Withdrawn != "" {
		return a, nil
	}
	for _, fa := range f.Affected {
		eco := fa.Package.Ecosystem
		if eco != ecosystemGo && eco != ecosystemNPM {
			continue
		}
		if fa.Package.Name == "" {
			return nil, errAdvisory
		}
		af := affected{ecosystem: eco, name: fa.Package.Name}
		for _, r := range fa.Ranges {
			if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
				continue
			}
			evs, err := parseEvents(r.Events)
			if err != nil {
				af.broken = true
				continue
			}
			if len(evs) > 0 {
				af.ranges = append(af.ranges, evs)
			}
		}
		for _, s := range fa.Versions {
			v, _, err := parseLoose(s, false)
			if err != nil {
				af.broken = true
				continue
			}
			af.versions = append(af.versions, v)
		}
		a.affected = append(a.affected, af)
	}
	return a, nil
}

// malicious says whether the advisory is about a package that is malware
// itself, and not one with a flaw: its ID is then one of the malicious
// packages database.
func (a *advisory) malicious() bool { return strings.HasPrefix(a.id, "MAL-") }

// parseEvents reads the events of one range and sorts them by version,
// and at one version introduced first. A limit event is for git ranges;
// it is checked and not used.
func parseEvents(in []map[string]string) ([]event, error) {
	var evs []event
	for _, m := range in {
		if len(m) != 1 {
			return nil, errAdvisory
		}
		for k, text := range m {
			var kind eventKind
			switch k {
			case "introduced":
				kind = introduced
			case "fixed":
				kind = fixed
			case "last_affected":
				kind = lastAffected
			case "limit":
				if _, _, err := parseLoose(text, false); err != nil && text != "*" {
					return nil, errAdvisory
				}
				continue
			default:
				return nil, errAdvisory
			}
			v, text, err := parseLoose(text, kind == lastAffected)
			if err != nil || (v.zero && kind != introduced) {
				return nil, errAdvisory
			}
			evs = append(evs, event{kind, v, text})
		}
	}
	slices.SortStableFunc(evs, func(a, b event) int {
		return cmp.Or(compareVersion(a.v, b.v), cmp.Compare(a.kind, b.kind))
	})
	return evs, nil
}

// severityOf is the highest base score of the CVSS 3 vectors of the
// advisory and its entries, or else the severity word in the advisory's
// database_specific, or else unknown, which finding maps to medium.
func severityOf(f osvFile) finding.Severity {
	best, found := 0.0, false
	all := slices.Clone(f.Severity)
	for _, fa := range f.Affected {
		all = append(all, fa.Severity...)
	}
	for _, s := range all {
		if s.Type != "CVSS_V3" {
			continue
		}
		if score, err := cvss3Base(s.Score); err == nil && (!found || score > best) {
			best, found = score, true
		}
	}
	if found {
		if sev, err := finding.SeverityFromCVSS(best); err == nil {
			return sev
		}
	}
	var db struct {
		Severity json.RawMessage `json:"severity"`
	}
	var word string
	if json.Unmarshal(f.DatabaseSpecific, &db) == nil && json.Unmarshal(db.Severity, &word) == nil && len(word) <= 20 {
		if sev, err := finding.ParseSeverity(word); err == nil {
			return sev
		}
	}
	sev, _ := finding.ParseSeverity("unknown")
	return sev
}

// affects says whether the entry covers version v, and gives the lowest
// fixed version above v of the ranges that cover it, or "".
//
// A range is walked in version order: an introduced at or below v makes v
// affected, a fixed at or below v makes it not, a last_affected below v
// makes it not. So fixed is exclusive and last_affected inclusive. An
// explicit version list matches a version equal to v.
func (af affected) affects(v version) (bool, string) {
	hit := false
	var fix *event
	for _, evs := range af.ranges {
		in := false
		for _, e := range evs {
			c := compareVersion(v, e.v)
			switch e.kind {
			case introduced:
				if c >= 0 {
					in = true
				}
			case fixed:
				if c >= 0 {
					in = false
				}
			case lastAffected:
				if c > 0 {
					in = false
				}
			}
		}
		if !in {
			continue
		}
		hit = true
		for i := range evs {
			e := &evs[i]
			if e.kind == fixed && compareVersion(e.v, v) > 0 && (fix == nil || compareVersion(e.v, fix.v) < 0) {
				fix = e
			}
		}
	}
	if !hit {
		hit = slices.ContainsFunc(af.versions, func(x version) bool { return compareVersion(x, v) == 0 })
	}
	if fix == nil {
		return hit, ""
	}
	return hit, fix.text
}
