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
	ecosystemGo        = "Go"
	ecosystemNPM       = "npm"
	ecosystemMaven     = "Maven"
	ecosystemPyPI      = "PyPI"
	ecosystemPackagist = "Packagist"
	ecosystemCratesIO  = "crates.io"
)

var errAdvisory = errors.New("dependency engine: an advisory does not parse")

// knownEcosystem says whether the engine reads the lockfiles of eco and so
// the advisories about it.
func knownEcosystem(eco string) bool {
	return eco == ecosystemGo || eco == ecosystemNPM || eco == ecosystemCratesIO || extEcosystem(eco)
}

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
	Ranges   []osvRange      `json:"ranges"`
	Versions []string        `json:"versions"`
	Severity []osvSeverity   `json:"severity"`
	Specific json.RawMessage `json:"database_specific"`
}

type osvRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

// advisory is an OSV advisory as the matcher uses it: every text in it
// has been checked or cleaned.
type advisory struct {
	id        string   // the shape of advisoryIDRe
	cves      []string // the shape of cveRe, sorted
	aliases   []string // as the data gives them; only compared
	title     string   // cleaned by cleanTitle
	severity  finding.Severity
	malware   bool       // the package is malware itself, or was for a time
	affected  []affected // entries of the ecosystems the engine reads only
	counted   bool       // it is in Summary.Unreadable
	withdrawn bool       // it has no entries for that reason
}

type affected struct {
	ecosystem, name string
	ranges          [][]event
	versions        []version
	broken          bool   // a range or a version of it does not parse, and is not in the two above
	below           bool   // made by loader.place: the data names a package of this module
	unclear         bool   // the same, and the path may as well be a module of its own
	endless         bool   // the same, of ranges that have no end (split)
	last            *event // where GitHub says the known affected versions end, when it says so
}

type eventKind int

// The events of a range, in the order they take at one version.
const (
	introduced eventKind = iota
	fixed
	notKnown // the first version not known to be affected; it is no fix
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
// version that does not parse, makes that entry broken. So does a range
// without a start, and having neither ranges nor versions.
//
// The versions list of a Maven, PyPI or Packagist entry often holds tags of the project's repository that are no version of the ecosystem
// (2.6.0-cu124, release-1.7.4). The list is matched by equality, and a
// version cops reads is one the ecosystem reads, so it never equals one of
// them; they are passed over, with white space at the ends trimmed first, as
// packaging and Composer trim it. One longer than a version cops reads may
// still equal one (Maven's 1.0.0.0 equals 1), so it makes the entry broken.
// A range that does not parse makes it broken too: what it covers is not
// known. A withdrawn advisory parses with no entries.
func parseAdvisory(src []byte) (*advisory, error) {
	var f osvFile
	if err := json.Unmarshal(src, &f); err != nil || !advisoryIDRe.MatchString(f.ID) {
		return nil, errAdvisory
	}
	a := &advisory{id: f.ID, title: cleanTitle(f.Summary), severity: severityOf(f), aliases: f.Aliases}
	if a.malware = malicious(f); a.malware {
		a.severity = finding.SeverityCritical // the data gives none, or that of a flaw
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
		a.withdrawn = true
		return a, nil
	}
	for _, fa := range f.Affected {
		eco := fa.Package.Ecosystem
		if !knownEcosystem(eco) {
			continue
		}
		if fa.Package.Name == "" {
			return nil, errAdvisory
		}
		af := affected{ecosystem: eco, name: normalizeName(eco, fa.Package.Name)}
		if eco == ecosystemGo {
			af.last = lastKnown(eco, fa.Specific)
		}
		for _, r := range fa.Ranges {
			if r.Type == "GIT" {
				continue // the same in commits
			}
			if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
				af.broken = true
				continue
			}
			evs, err := parseEvents(eco, r.Events)
			if err != nil {
				af.broken = true
				continue
			}
			if !slices.ContainsFunc(evs, func(e event) bool { return e.kind == introduced }) {
				af.broken = true // it can cover nothing
				continue
			}
			af.ranges = append(af.ranges, evs)
		}
		for _, s := range fa.Versions {
			v, _, err := parseLooseIn(eco, s, false)
			if err != nil && extEcosystem(eco) {
				v, err = parseVersionIn(eco, strings.TrimSpace(s))
				if err != nil && len(s) <= maxVersionLen {
					continue // a tag that is no version
				}
			}
			if err != nil {
				af.broken = true
				continue
			}
			af.versions = append(af.versions, v)
		}
		af.broken = af.broken || len(af.ranges)+len(af.versions) == 0
		a.affected = append(a.affected, af)
	}
	return a, nil
}

// malicious says whether an advisory is about a package that is malware, and
// not one with a flaw: it is of the malicious packages database, or GitHub
// gives it the weakness of embedded malicious code.
func malicious(f osvFile) bool {
	var db struct {
		CWEs []string `json:"cwe_ids"`
	}
	_ = json.Unmarshal(f.DatabaseSpecific, &db) // another shape names no weakness
	return strings.HasPrefix(f.ID, "MAL-") || slices.Contains(db.CWEs, finding.CWEMalware)
}

// parseEvents reads the events of one range and sorts them by version,
// and at one version introduced first. A limit event is for git ranges;
// it is checked and not used.
func parseEvents(eco string, in []map[string]string) ([]event, error) {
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
				if _, _, err := parseLooseIn(eco, text, false); err != nil && text != "*" {
					return nil, errAdvisory
				}
				continue
			default:
				return nil, errAdvisory
			}
			v, text, err := parseLooseIn(eco, text, kind == lastAffected)
			if err != nil || (v.zero && kind != introduced) {
				return nil, errAdvisory
			}
			evs = append(evs, event{kind, v, text})
		}
	}
	sortEvents(evs)
	return evs, nil
}

func sortEvents(evs []event) {
	slices.SortStableFunc(evs, func(a, b event) int {
		return cmp.Or(compareVersion(a.v, b.v), cmp.Compare(a.kind, b.kind))
	})
}

// lastKnown reads where GitHub says the known affected versions of an entry
// end, "< 1.2.3" or "<= 1.2.3", which it gives beside a range without an end. It
// is nil when there is none, or in another form.
func lastKnown(eco string, specific json.RawMessage) *event {
	var db struct {
		Range string `json:"last_known_affected_version_range"`
	}
	if json.Unmarshal(specific, &db) != nil {
		return nil
	}
	kind := lastAffected
	text, ok := strings.CutPrefix(db.Range, "<=")
	if !ok {
		kind = notKnown
		if text, ok = strings.CutPrefix(db.Range, "<"); !ok {
			return nil
		}
	}
	v, text, err := parseLooseIn(eco, strings.TrimSpace(text), kind == lastAffected)
	if err != nil || v.zero {
		return nil
	}
	return &event{kind, v, text}
}

// endOf is the number of events of a sorted range up to its last end: what
// follows begins and does not end.
func endOf(evs []event) int {
	n := len(evs)
	for n > 0 && evs[n-1].kind == introduced {
		n--
	}
	return n
}

// split gives the ranges of an entry without the part that has no end, and
// that part by itself. Where GitHub says at which version the known affected
// ones end, the range ends there. "< X" says that X itself is not known to be
// affected, so X and what follows may read as clear, and nothing is left of the
// part without an end. With "<= X" it stays: the last version known to be
// affected when the advisory was written is not a fix, so a later one is not
// known to be clear.
func (af affected) split() (closed, open [][]event) {
	for _, evs := range af.ranges {
		n := endOf(evs)
		ends, rest := evs[:n], evs[n:]
		if af.last != nil && len(rest) > 0 {
			with := append(slices.Clone(evs), *af.last)
			sortEvents(with)
			n = endOf(with)
			ends = with[:n]
			if af.last.kind == notKnown {
				rest = with[n:]
			}
		}
		if len(ends) > 0 {
			closed = append(closed, ends)
		}
		if len(rest) > 0 {
			open = append(open, rest)
		}
	}
	return closed, open
}

// severityOf is the highest base score of the CVSS 3 vectors of the
// advisory and its entries, or else the severity word in the advisory's
// database_specific, or else unrated.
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
			case fixed, notKnown:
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
