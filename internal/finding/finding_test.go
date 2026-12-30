package finding

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestKindsAreTheClosedList(t *testing.T) {
	// The closed list of kinds, in their fixed order.
	want := []Kind{"secret", "code", "dependency", "package", "license", "iac", "image", "workflow", "posture", "web", "tls", "service", "crypto", "domain"}
	if got := Kinds(); !reflect.DeepEqual(got, want) {
		t.Errorf("Kinds() = %v, want %v", got, want)
	}
	Kinds()[0] = "changed"
	if Kinds()[0] != KindSecret {
		t.Error("Kinds() handed out its own slice")
	}
	for _, k := range want {
		if got, err := ParseKind(string(k)); err != nil || got != k {
			t.Errorf("ParseKind(%q) = %q, %v", k, got, err)
		}
	}
	if _, err := ParseKind("sast"); err == nil {
		t.Error("ParseKind took a word outside the list")
	}
}

func TestFindingJSONFields(t *testing.T) {
	f := sample(t, "a")
	f.CVE, f.CWE, f.EPSS, f.OWASP = "CVE-2099-0001", "CWE-79", 0.5, "A03:2021"
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	want := []string{"id", "kind", "rule", "severity", "confidence", "engines", "cve", "cwe", "locations", "title", "fix", "reachable", "epss", "kev", "status", "first_seen", "last_seen", "owasp", "more_locations"}
	var got []string
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("fields = %v, want %v", got, want)
	}
	if m["reachable"] != "unknown" || m["status"] != "new" || m["severity"] != "high" {
		t.Errorf("finding = %s", b)
	}
	if loc, ok := m["locations"].([]any); !ok || len(loc) != 1 {
		t.Errorf("locations = %v, want a list of one place", m["locations"])
	}
	var back Finding
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	f.Reachable = ReachableUnknown // empty is written as unknown
	if !reflect.DeepEqual(back, f) {
		t.Errorf("round trip = %+v, want %+v", back, f)
	}
}

// What is not known is left out, never written as an empty text or a date in
// the year 1. A real zero and a plain false stay.
func TestFindingJSONLeavesOutWhatIsNotKnown(t *testing.T) {
	f := sample(t, "a")
	f.FirstSeen, f.LastSeen = time.Time{}, time.Time{}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"cve", "cwe", "epss", "first_seen", "last_seen", "owasp"} {
		if v, ok := m[k]; ok {
			t.Errorf("%s is written as %v, want it left out", k, v)
		}
	}
	if m["more_locations"] != 0.0 || m["kev"] != false {
		t.Errorf("more_locations = %v, kev = %v; want 0 and false", m["more_locations"], m["kev"])
	}
}

// The six fields of a place are the output contract too. A red finding has
// only url, a finding in the git history a commit, so no one run of a check
// shows them all: each is set here, and a field left empty is left out.
func TestLocationJSONFields(t *testing.T) {
	b, err := json.Marshal(Location{File: "go.sum", Line: 3, Commit: "abc123", Package: "golang.org/x/net", Version: "0.1.0", URL: "https://example.com/"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(m))
	want := []string{"commit", "file", "line", "package", "url", "version"}
	if !slices.Equal(got, want) {
		t.Errorf("fields = %v, want %v", got, want)
	}
	if b, _ := json.Marshal(Location{URL: "https://example.com/"}); string(b) != `{"url":"https://example.com/"}` {
		t.Errorf("a place with only url = %s", b)
	}
}

func TestFindingJSONRejectsBadWords(t *testing.T) {
	for _, field := range []string{`"kind":"sast"`, `"status":"open"`, `"reachable":"maybe"`, `"confidence":"sure"`} {
		var f Finding
		if err := json.Unmarshal([]byte("{"+field+"}"), &f); err == nil {
			t.Errorf("Unmarshal took %s", field)
		}
	}
}

// EPSS is a probability. A value outside 0 to 1, or not a number, is
// refused, so one bad score cannot break the JSON of a whole report.
func TestEPSSIsAProbability(t *testing.T) {
	for _, v := range []float64{math.NaN(), math.Inf(1), -0.1, 1.1} {
		f := sample(t, "x")
		f.EPSS = v
		if _, err := json.Marshal(f); err == nil {
			t.Errorf("EPSS %v marshalled", v)
		}
		if f.Validate() == nil {
			t.Errorf("Validate took EPSS %v", v)
		}
	}
	for _, v := range []float64{0, 0.5, 1} {
		f := sample(t, "x")
		f.EPSS = v
		if _, err := json.Marshal(f); err != nil {
			t.Errorf("EPSS %v refused: %v", v, err)
		}
	}
	var f Finding
	if err := json.Unmarshal([]byte(`{"epss":2}`), &f); err == nil {
		t.Error("Unmarshal took EPSS 2")
	}
}

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func sample(t *testing.T, engine string) Finding {
	t.Helper()
	return Finding{
		ID:         mustID(t, KindDependency, "GHSA-xxxx", "go.sum golang.org/x/net", ""),
		Kind:       KindDependency,
		Rule:       "GHSA-xxxx",
		Severity:   SeverityHigh,
		Confidence: ConfidenceMedium,
		Engines:    []string{engine},
		Locations:  []Location{{File: "go.sum", Package: "golang.org/x/net", Version: "0.1.0"}},
		Title:      "test advisory",
		Status:     StatusNew,
		FirstSeen:  t0,
		LastSeen:   t0,
	}
}

func TestMerge(t *testing.T) {
	a := sample(t, "osv")
	a.Engines = []string{"osv", "cops"}
	b := sample(t, "cops")
	b.Engines = []string{"trivy", "cops"}
	b.Severity = SeverityCritical
	b.Confidence = ConfidenceHigh
	b.CVE, b.CWE, b.Fix, b.OWASP = "CVE-2099-0001", "CWE-79", "upgrade to 0.2.0", "A03:2021"
	b.FirstSeen = t0.Add(-time.Hour)
	b.LastSeen = t0.Add(time.Hour)
	b.Reachable = ReachableYes
	b.KEV = true
	b.EPSS = 0.5
	b.Locations = []Location{{File: "a/go.sum", Package: "golang.org/x/net", Version: "0.1.0"}, a.Locations[0]}

	got, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"cops", "osv", "trivy"}; !reflect.DeepEqual(got.Engines, want) {
		t.Errorf("engines = %v, want %v", got.Engines, want)
	}
	if got.Severity != SeverityCritical || got.Confidence != ConfidenceHigh {
		t.Errorf("severity, confidence = %v, %v", got.Severity, got.Confidence)
	}
	if !got.FirstSeen.Equal(t0.Add(-time.Hour)) || !got.LastSeen.Equal(t0.Add(time.Hour)) {
		t.Errorf("seen = %v .. %v", got.FirstSeen, got.LastSeen)
	}
	if got.CVE != "CVE-2099-0001" || got.CWE != "CWE-79" || got.Fix != "upgrade to 0.2.0" || got.OWASP != "A03:2021" {
		t.Errorf("filled fields = %q %q %q %q", got.CVE, got.CWE, got.Fix, got.OWASP)
	}
	if got.Reachable != ReachableYes || !got.KEV || got.EPSS != 0.5 {
		t.Errorf("reachable, kev, epss = %v %v %v", got.Reachable, got.KEV, got.EPSS)
	}
	wantLoc := []Location{{File: "a/go.sum", Package: "golang.org/x/net", Version: "0.1.0"}, {File: "go.sum", Package: "golang.org/x/net", Version: "0.1.0"}}
	if !reflect.DeepEqual(got.Locations, wantLoc) {
		t.Errorf("locations = %v, want %v", got.Locations, wantLoc)
	}
	// The inputs are not changed.
	if !reflect.DeepEqual(a.Engines, []string{"osv", "cops"}) || len(a.Locations) != 1 {
		t.Errorf("Merge changed its input: %v %v", a.Engines, a.Locations)
	}
}

// Merge gives the same finding whichever report comes first, but for the
// text two reports give apart (TestMergeKeepsTheFirstText).
func TestMergeIsSymmetric(t *testing.T) {
	a, b := sample(t, "x"), sample(t, "y")
	a.Title, b.Title, b.CWE = "title one", "", "CWE-79" // each fills what the other leaves empty
	a.Status, b.Status = StatusKnown, StatusFixed
	a.Locations = []Location{{File: "b.lock"}}
	ab, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := Merge(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ab, ba) {
		t.Errorf("Merge(a, b) = %+v\nMerge(b, a) = %+v", ab, ba)
	}
}

// A report that saw the finding beats one that calls it fixed; a person's
// waiver beats both; known beats new.
func TestMergeStatus(t *testing.T) {
	tests := []struct{ a, b, want Status }{
		{StatusFixed, StatusNew, StatusNew},
		{StatusFixed, StatusKnown, StatusKnown},
		{StatusNew, StatusKnown, StatusKnown},
		{StatusKnown, StatusWaived, StatusWaived},
		{StatusFixed, StatusWaived, StatusWaived},
		{StatusFixed, StatusFixed, StatusFixed},
	}
	for _, tt := range tests {
		for _, order := range [][2]Status{{tt.a, tt.b}, {tt.b, tt.a}} {
			a, b := sample(t, "x"), sample(t, "y")
			a.Status, b.Status = order[0], order[1]
			got, _ := Merge(a, b)
			if got.Status != tt.want {
				t.Errorf("Merge(%s, %s).Status = %s, want %s", order[0], order[1], got.Status, tt.want)
			}
		}
	}
}

func TestMergeKeepsTheLowerSeverityOut(t *testing.T) {
	a, b := sample(t, "x"), sample(t, "y")
	a.Severity, b.Severity = SeverityCritical, SeverityLow
	a.Confidence, b.Confidence = ConfidenceHigh, ConfidenceLow
	got, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Severity != SeverityCritical || got.Confidence != ConfidenceHigh {
		t.Errorf("severity, confidence = %v, %v", got.Severity, got.Confidence)
	}
}

// A severity someone gave beats unrated, whichever report comes first.
func TestMergeRatedBeatsUnrated(t *testing.T) {
	for _, order := range [][2]Severity{{SeverityUnrated, SeverityLow}, {SeverityLow, SeverityUnrated}} {
		a, b := sample(t, "x"), sample(t, "y")
		a.Severity, b.Severity = order[0], order[1]
		got, err := Merge(a, b)
		if err != nil {
			t.Fatal(err)
		}
		if got.Severity != SeverityLow {
			t.Errorf("Merge(%v, %v).Severity = %v, want low", order[0], order[1], got.Severity)
		}
	}
}

func TestMergeZeroTimesDoNotWin(t *testing.T) {
	a, b := sample(t, "x"), sample(t, "y")
	b.FirstSeen, b.LastSeen = time.Time{}, time.Time{}
	got, _ := Merge(a, b)
	if !got.FirstSeen.Equal(t0) || !got.LastSeen.Equal(t0) {
		t.Errorf("seen = %v .. %v", got.FirstSeen, got.LastSeen)
	}
	got, _ = Merge(b, a)
	if !got.FirstSeen.Equal(t0) || !got.LastSeen.Equal(t0) {
		t.Errorf("seen = %v .. %v", got.FirstSeen, got.LastSeen)
	}
}

// Reachable takes the answer that keeps the finding in view: yes beats
// both, and no never beats unknown, whichever report comes first.
func TestMergeReachable(t *testing.T) {
	tests := []struct{ a, b, want Reachable }{
		{ReachableUnknown, ReachableNo, ReachableUnknown},
		{"", ReachableNo, ReachableUnknown},
		{ReachableNo, ReachableYes, ReachableYes},
		{ReachableYes, ReachableUnknown, ReachableYes},
		{ReachableUnknown, ReachableUnknown, ReachableUnknown},
		{ReachableNo, ReachableNo, ReachableNo},
	}
	for _, tt := range tests {
		for _, order := range [][2]Reachable{{tt.a, tt.b}, {tt.b, tt.a}} {
			a, b := sample(t, "x"), sample(t, "y")
			a.Reachable, b.Reachable = order[0], order[1]
			got, _ := Merge(a, b)
			if got.Reachable != tt.want {
				t.Errorf("Merge(%q, %q).Reachable = %s, want %s", order[0], order[1], got.Reachable, tt.want)
			}
		}
	}
}

// Text two reports give apart is the first report's: a later report never
// replaces it, whatever its byte order. A text the first leaves empty is
// taken from the later one.
func TestMergeKeepsTheFirstText(t *testing.T) {
	first, later := sample(t, "x"), sample(t, "y")
	first.Title, first.Fix, first.CVE, first.CWE, first.OWASP = "zz title", "zz fix", "CVE-2099-9999", "CWE-99", "A99:2021"
	later.Title, later.Fix, later.CVE, later.CWE, later.OWASP = "aa title", "aa fix", "CVE-2099-0001", "CWE-11", "A01:2021"
	got, err := Merge(first, later)
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != first.Title || got.Fix != first.Fix || got.CVE != first.CVE || got.CWE != first.CWE || got.OWASP != first.OWASP {
		t.Errorf("text = %q %q %q %q %q, want the first report's", got.Title, got.Fix, got.CVE, got.CWE, got.OWASP)
	}
	first.Fix, first.CVE = "", ""
	if got, _ := Merge(first, later); got.Fix != later.Fix || got.CVE != later.CVE || got.Title != first.Title {
		t.Errorf("fix, cve, title = %q %q %q, want the later fix and CVE beside the first title", got.Fix, got.CVE, got.Title)
	}
}

func TestMergeRefusesDifferentIDs(t *testing.T) {
	a, b := sample(t, "x"), sample(t, "y")
	b.ID = mustID(t, KindDependency, "GHSA-yyyy", "go.sum golang.org/x/net", "")
	if _, err := Merge(a, b); !errors.Is(err, ErrDifferentID) {
		t.Errorf("err = %v, want ErrDifferentID", err)
	}
	a.ID, b.ID = "", ""
	if _, err := Merge(a, b); err == nil {
		t.Error("two findings without an ID merged")
	}
}

func TestSet(t *testing.T) {
	var s Set
	low := sample(t, "x")
	low.ID, low.Severity = mustID(t, KindCode, "r1", "a.go", "x"), SeverityLow
	crit := sample(t, "x")
	crit.ID, crit.Severity = mustID(t, KindCode, "r2", "a.go", "x"), SeverityCritical
	same := sample(t, "y")
	same.ID = crit.ID
	for _, f := range []Finding{low, crit, same} {
		if err := s.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	if s.Len() != 2 {
		t.Fatalf("Len = %d, want 2", s.Len())
	}
	list := s.List()
	if list[0].ID != crit.ID || list[1].ID != low.ID {
		t.Errorf("List is not sorted by severity: %v, %v", list[0].Severity, list[1].Severity)
	}
	got, ok := s.Get(crit.ID)
	if !ok || !reflect.DeepEqual(got.Engines, []string{"x", "y"}) {
		t.Errorf("Get = %+v, %v", got, ok)
	}
	got.Engines[0] = "changed"
	got.Locations[0].File = "changed"
	if again, _ := s.Get(crit.ID); again.Engines[0] != "x" || again.Locations[0].File != "go.sum" {
		t.Error("Get handed out the set's own slices")
	}
	if _, ok := s.Get("nope"); ok {
		t.Error("Get found an ID that was never added")
	}
	if err := s.Add(Finding{}); err == nil {
		t.Error("Add took a finding without an ID")
	}
}

// placed is sample with n places, by line from first on.
func placed(t *testing.T, engine string, first, n int) Finding {
	t.Helper()
	f := sample(t, engine)
	f.Locations = nil
	for i := range n {
		f.Locations = append(f.Locations, Location{File: "go.sum", Line: first + i})
	}
	return f
}

// Merge lists at most MaxLocations places, the first in order, and counts
// the rest, whichever report comes first.
func TestMergeCapsThePlaces(t *testing.T) {
	a, b := placed(t, "x", 1, 600), placed(t, "y", 601, 600)
	got, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Locations) != MaxLocations || got.Locations[MaxLocations-1].Line != MaxLocations || got.MoreLocations != 1200-MaxLocations {
		t.Errorf("%d places to line %d, %d more; want %d, %d more", len(got.Locations), got.Locations[len(got.Locations)-1].Line, got.MoreLocations, MaxLocations, 1200-MaxLocations)
	}
	if back, _ := Merge(b, a); !reflect.DeepEqual(back, got) {
		t.Error("Merge(b, a) differs from Merge(a, b)")
	}
	if err := got.Validate(); err != nil {
		t.Errorf("a capped finding is not valid: %v", err)
	}
	// The places each report did not list are counted on.
	c := placed(t, "z", 5000, 1)
	c.Locations = append(c.Locations, got.Locations[:MaxLocations-1]...)
	c.MoreLocations = 7
	more, err := Merge(got, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(more.Locations) != MaxLocations || more.MoreLocations != got.MoreLocations+7+1 {
		t.Errorf("%d places, %d more; want %d, %d more", len(more.Locations), more.MoreLocations, MaxLocations, got.MoreLocations+8)
	}
}

// A set keeps at most MaxLocations places of a finding, the first in order,
// however the places come, and counts the rest.
func TestSetCapsThePlaces(t *testing.T) {
	var s Set
	for line := MaxLocations + 5; line >= 1; line-- {
		if err := s.Add(placed(t, "x", line, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Add(placed(t, "x", 3, 1)); err != nil { // a place it has
		t.Fatal(err)
	}
	got, _ := s.Get(sample(t, "x").ID)
	if len(got.Locations) != MaxLocations || got.Locations[0].Line != 1 || got.Locations[MaxLocations-1].Line != MaxLocations || got.MoreLocations != 5 {
		t.Errorf("%d places, %d more; want lines 1 to %d, 5 more", len(got.Locations), got.MoreLocations, MaxLocations)
	}
	// One report with more places than the cap is cut on its own.
	var one Set
	if err := one.Add(placed(t, "x", 1, MaxLocations+3)); err != nil {
		t.Fatal(err)
	}
	if got, _ := one.Get(sample(t, "x").ID); len(got.Locations) != MaxLocations || got.MoreLocations != 3 {
		t.Errorf("one report: %d places, %d more", len(got.Locations), got.MoreLocations)
	}
}

// Adding a place to a finding at the cap costs the same however many
// places came before: the bytes it allocates do not grow with them.
func TestSetAddPastTheCapDoesNotGrow(t *testing.T) {
	var s Set
	if err := s.Add(placed(t, "x", 1_000_000, MaxLocations)); err != nil {
		t.Fatal(err)
	}
	const adds = 2000
	adding := make([]Finding, adds)
	for i := range adding {
		adding[i] = placed(t, "x", 1_000_000-1-i, 1) // each sorts first
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, f := range adding {
		if err := s.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / adds; per > 16<<10 {
		t.Errorf("one Add past the cap allocates %d bytes, want at most 16 KiB", per)
	}
}

func TestSetListBreaksTiesByID(t *testing.T) {
	var s Set
	a, b := sample(t, "x"), sample(t, "x")
	a.ID, b.ID = "b"+a.ID[1:], "a"+b.ID[1:]
	_ = s.Add(a)
	_ = s.Add(b)
	if l := s.List(); l[0].ID != b.ID {
		t.Errorf("List()[0] = %s, want %s", l[0].ID, b.ID)
	}
}

func TestTransition(t *testing.T) {
	tests := []struct {
		old  Status
		seen bool
		want Status
	}{
		{StatusNew, true, StatusKnown},
		{StatusNew, false, StatusFixed},
		{StatusKnown, true, StatusKnown},
		{StatusKnown, false, StatusFixed},
		{StatusWaived, true, StatusWaived},
		{StatusWaived, false, StatusFixed},
		{StatusFixed, true, StatusNew}, // came back: a person must see it again
		{StatusFixed, false, StatusFixed},
	}
	for _, tt := range tests {
		got, err := Transition(tt.old, tt.seen)
		if err != nil || got != tt.want {
			t.Errorf("Transition(%s, %v) = %s, %v; want %s", tt.old, tt.seen, got, err, tt.want)
		}
	}
	if _, err := Transition("open", true); err == nil {
		t.Error("Transition took a status outside the list")
	}
}

// The same ID with another kind or rule is a crafted or broken finding;
// merging it could turn a secret finding into one without the secret checks.
func TestMergeRefusesAnotherKindOrRule(t *testing.T) {
	a := newTestSecret(t, 3, fakeSecrets[0])
	b := a
	b.Kind = KindCode
	if _, err := Merge(a, b); err == nil {
		t.Error("merged two findings of different kinds")
	}
	if _, err := Merge(b, a); err == nil {
		t.Error("merged two findings of different kinds")
	}
	c := a
	c.Rule = "other-rule"
	if _, err := Merge(a, c); err == nil {
		t.Error("merged two findings of different rules")
	}
}

// A Set is printed as a count only, so fmt never walks the findings in it.
func TestSetPrintsNoFields(t *testing.T) {
	value := fakeSecrets[0]
	f := newTestSecret(t, 3, value)
	f.Title = "found " + value // not valid; Add does not check
	var s Set
	if err := s.Add(f); err != nil {
		t.Fatal(err)
	}
	outs := map[string]string{}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		outs[verb] = fmt.Sprintf(verb, s)
		outs["*"+verb] = fmt.Sprintf(verb, &s)
	}
	assertNoPart(t, value, outs)
	if got := fmt.Sprint(s); got != "finding.Set(1 finding)" {
		t.Errorf("Set prints %q", got)
	}
}

// Times are compared as instants and written in UTC, so the merge result
// does not depend on the order or on the time zone of a report.
func TestMergeTimesAreUTC(t *testing.T) {
	jakarta := time.FixedZone("UTC+7", 7*3600)
	a, b := sample(t, "x"), sample(t, "y")
	b.FirstSeen, b.LastSeen = t0.In(jakarta), t0.In(jakarta)
	ab, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := Merge(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ab, ba) {
		t.Errorf("Merge(a, b) and Merge(b, a) differ in time zone: %v %v", ab.FirstSeen, ba.FirstSeen)
	}
	if ba.FirstSeen.Location() != time.UTC || ba.LastSeen.Location() != time.UTC {
		t.Errorf("seen times are not UTC: %v .. %v", ba.FirstSeen, ba.LastSeen)
	}
	// The other report is the earlier and the later one, in another zone.
	b.FirstSeen, b.LastSeen = t0.Add(-time.Hour).In(jakarta), t0.Add(time.Hour).In(jakarta)
	for _, m := range [][2]Finding{{a, b}, {b, a}} {
		got, err := Merge(m[0], m[1])
		if err != nil {
			t.Fatal(err)
		}
		if got.FirstSeen.Location() != time.UTC || got.LastSeen.Location() != time.UTC {
			t.Errorf("seen times are not UTC: %v .. %v", got.FirstSeen, got.LastSeen)
		}
	}
}

// Places that differ in the commit only keep one order.
func TestMergeOrdersByCommit(t *testing.T) {
	mk := func(c string) Finding {
		return Finding{ID: "x", Locations: []Location{{File: "f", Line: 1, Commit: c}}}
	}
	ab, err1 := Merge(mk("a"), mk("b"))
	ba, err2 := Merge(mk("b"), mk("a"))
	if err1 != nil || err2 != nil || len(ab.Locations) != 2 || !slices.Equal(ab.Locations, ba.Locations) {
		t.Errorf("%d and %d places, %v %v", len(ab.Locations), len(ba.Locations), err1, err2)
	}
}

// What to look at first is at the top.
func TestSetListOrder(t *testing.T) {
	var s Set
	for i, f := range []Finding{
		{Severity: SeverityHigh, EPSS: 0.9}, {Severity: SeverityHigh, EPSS: 0.1}, {Severity: SeverityCritical},
		{Severity: SeverityMedium, KEV: true}, {Severity: SeverityLow, CWE: CWEMalware},
	} {
		f.ID, f.Kind, f.Rule = strings.Repeat(string(rune('5'-i)), 64), KindDependency, "r"
		if err := s.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	var got string
	for _, f := range s.List() {
		got += f.ID[:1]
	}
	if got != "12354" { // malware, exploited, critical, then the likelier of two high ones
		t.Errorf("order = %s", got)
	}
}
