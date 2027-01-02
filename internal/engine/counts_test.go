package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

// What an engine skipped or dropped reaches the report, per engine and
// summed per kind, so a gate can see it.
func TestCountsReachTheReport(t *testing.T) {
	a := newFake("a", finding.KindSecret)
	a.counts = map[Count]int{CountBinary: 2, CountIgnored: 1}
	b := newFake("b", finding.KindSecret)
	b.counts = map[Count]int{CountBinary: 3, CountTooLarge: 4}
	rep := run(t, mustNew(t, 2, a, b), only(finding.KindSecret))
	kr := kindOf(t, rep, finding.KindSecret)
	if kr.Status != StatusOK {
		t.Fatalf("secret = %s %q, want ok", kr.Status, kr.Reason)
	}
	want := map[Count]int{CountBinary: 5, CountIgnored: 1, CountTooLarge: 4}
	if !maps.Equal(kr.Counts, want) {
		t.Errorf("kind counts = %v, want %v", kr.Counts, want)
	}
	if !maps.Equal(kr.Engines[0].Counts, a.counts) || !maps.Equal(kr.Engines[1].Counts, b.counts) {
		t.Errorf("engine counts = %v and %v", kr.Engines[0].Counts, kr.Engines[1].Counts)
	}
	js, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"counts":{"binary":5,"ignored":1,"too_large":4}`) {
		t.Errorf("the report JSON lacks the kind counts: %s", js)
	}
	// An engine that counts nothing, and a kind not asked for, write {}.
	rep = run(t, mustNew(t, 1, newFake("c", finding.KindSecret)), only(finding.KindSecret))
	js, err = json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(js), `"counts":null`) || !strings.Contains(string(js), `"counts":{}`) {
		t.Errorf("empty counts are not written as {}: %s", js)
	}
}

// A count outside the closed list, or below zero, fails the engine: a
// count name could otherwise carry text from a scan.
func TestBadCountsFailTheEngine(t *testing.T) {
	for name, c := range map[string]map[Count]int{
		"unknown name": {Count("value-hunter2"): 1},
		"negative":     {CountBinary: -1},
	} {
		t.Run(name, func(t *testing.T) {
			e := newFake("x", finding.KindSecret)
			e.counts = c
			rep := run(t, mustNew(t, 1, e), only(finding.KindSecret))
			kr := kindOf(t, rep, finding.KindSecret)
			if kr.Status != StatusFailed || kr.Reason != ReasonBadCount {
				t.Errorf("secret = %s %q, want failed %q", kr.Status, kr.Reason, ReasonBadCount)
			}
			js, _ := json.Marshal(rep)
			if strings.Contains(string(js), "hunter2") {
				t.Errorf("the report holds the bad count name: %s", js)
			}
		})
	}
}

// The folders an engine passed over as installed reach the report, per
// engine and for the kind, sorted and at most MaxInstalled of them, so a
// person can tell which folders were not read.
func TestInstalledFoldersReachTheReport(t *testing.T) {
	a := newFake("a", finding.KindSecret)
	a.counts = map[Count]int{CountInstalled: 2}
	a.folders = []string{"web/node_modules", "node_modules"}
	b := newFake("b", finding.KindSecret)
	b.counts = map[Count]int{CountInstalled: 1}
	b.folders = []string{"api/node_modules"}
	rep := run(t, mustNew(t, 2, a, b), only(finding.KindSecret))
	kr := kindOf(t, rep, finding.KindSecret)
	if want := []string{"api/node_modules", "node_modules", "web/node_modules"}; !slices.Equal(kr.Installed, want) {
		t.Errorf("kind folders = %v, want %v", kr.Installed, want)
	}
	if !slices.Equal(kr.Engines[0].Installed, []string{"node_modules", "web/node_modules"}) || !slices.Equal(kr.Engines[1].Installed, b.folders) {
		t.Errorf("engine folders = %v and %v", kr.Engines[0].Installed, kr.Engines[1].Installed)
	}
	js, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"installed_folders":["api/node_modules","node_modules","web/node_modules"]`) {
		t.Errorf("the report JSON lacks the kind folders: %s", js)
	}
	// Ten of each engine: the kind keeps the first ten.
	for i := range MaxInstalled {
		a.folders = append(a.folders, fmt.Sprintf("x%02d/node_modules", i))
	}
	a.folders = a.folders[2:]
	rep = run(t, mustNew(t, 2, a, b), only(finding.KindSecret))
	if kr := kindOf(t, rep, finding.KindSecret); len(kr.Installed) != MaxInstalled || kr.Installed[0] != "api/node_modules" {
		t.Errorf("kind folders = %v, want the first %d", kr.Installed, MaxInstalled)
	}
	// None: the field is left out.
	rep = run(t, mustNew(t, 1, newFake("c", finding.KindSecret)), only(finding.KindSecret))
	if js, _ := json.Marshal(rep); strings.Contains(string(js), "installed_folders") {
		t.Errorf("an engine with no folders wrote the field: %s", js)
	}
}

// A list of folders that is too long, or holds a path that is not a clean
// slash path below the scan root, fails the engine as a bad count.
func TestBadInstalledFoldersFailTheEngine(t *testing.T) {
	long := make([]string, MaxInstalled+1)
	for i := range long {
		long[i] = fmt.Sprintf("p%02d/node_modules", i)
	}
	for name, folders := range map[string][]string{
		"too many":    long,
		"empty":       {""},
		"root":        {"."},
		"absolute":    {"/srv/node_modules"},
		"out of root": {"../node_modules"},
		"not clean":   {"a/../node_modules"},
		"not UTF-8":   {"a/\xffnode_modules"},
		"twice":       {"node_modules", "node_modules"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newFake("x", finding.KindSecret)
			e.folders = folders
			rep := run(t, mustNew(t, 1, e), only(finding.KindSecret))
			if kr := kindOf(t, rep, finding.KindSecret); kr.Status != StatusFailed || kr.Reason != ReasonBadCount || kr.Installed != nil {
				t.Errorf("secret = %s %q %v, want failed %q and no folders", kr.Status, kr.Reason, kr.Installed, ReasonBadCount)
			}
		})
	}
}

// A failed engine's counts are dropped with its findings.
func TestFailedEngineCountsAreDropped(t *testing.T) {
	e := newFake("x", finding.KindSecret)
	e.counts = map[Count]int{CountBinary: 1}
	e.err = errors.New("broke")
	rep := run(t, mustNew(t, 1, e), only(finding.KindSecret))
	if kr := kindOf(t, rep, finding.KindSecret); len(kr.Counts) != 0 || len(kr.Engines[0].Counts) != 0 {
		t.Errorf("counts of a failed engine were kept: %v", kr.Counts)
	}
}

// The counts of the dependency engine are in the closed list, so an
// engine may report them.
func TestDependencyCountsAreInTheList(t *testing.T) {
	e := newFake("x", finding.KindDependency)
	e.counts = map[Count]int{
		CountPackages: 3, CountNotRegistry: 1, CountAdvisories: 2, CountUnreadable: 1,
		CountUnsupported: 2, CountUnresolved: 4, CountGoUnknown: 1, CountNoEnd: 1,
	}
	rep := run(t, mustNew(t, 1, e), only(finding.KindDependency))
	kr := kindOf(t, rep, finding.KindDependency)
	if kr.Status != StatusOK || !maps.Equal(kr.Counts, e.counts) {
		t.Errorf("dependency = %s %q %v, want ok with %v", kr.Status, kr.Reason, kr.Counts, e.counts)
	}
}

// The counts of the iac and workflow engines are in the closed list.
func TestConfigCountsAreInTheList(t *testing.T) {
	e := newFake("x", finding.KindIaC)
	e.counts = map[Count]int{CountFiles: 1, CountUnsupported: 2, CountCapped: 3, CountNotFound: 1}
	rep := run(t, mustNew(t, 1, e), only(finding.KindIaC))
	kr := kindOf(t, rep, finding.KindIaC)
	if kr.Status != StatusOK || !maps.Equal(kr.Counts, e.counts) {
		t.Errorf("iac = %s %q %v, want ok with %v", kr.Status, kr.Reason, kr.Counts, e.counts)
	}
}

// manyPlaces is a valid finding of the engine called name, with n places
// from line first on; every call gives the same ID.
func manyPlaces(t *testing.T, name string, first, n int) finding.Finding {
	t.Helper()
	id, err := finding.ID(finding.KindDependency, "GHSA-fake-fake-fake", "go.sum", "fake")
	if err != nil {
		t.Fatal(err)
	}
	f := finding.Finding{ID: id, Kind: finding.KindDependency, Rule: "GHSA-fake-fake-fake", Severity: finding.SeverityLow,
		Confidence: finding.ConfidenceHigh, Engines: []string{name}, Status: finding.StatusNew}
	for i := range n {
		f.Locations = append(f.Locations, finding.Location{File: "go.sum", Line: first + i})
	}
	return f
}

// A finding whose places were cut at the cap is counted capped for every
// engine that reported it, so the kind is incomplete: the places it does
// not list were not shown to anyone.
func TestCappedPlacesAreCounted(t *testing.T) {
	a := newFake("a", finding.KindDependency)
	a.findings = []finding.Finding{manyPlaces(t, "a", 1, 600)}
	b := newFake("b", finding.KindDependency)
	b.findings = []finding.Finding{manyPlaces(t, "b", 601, 600)}
	rep := run(t, mustNew(t, 2, a, b), only(finding.KindDependency))
	kr := kindOf(t, rep, finding.KindDependency)
	if kr.Status != StatusOK || kr.Counts[CountCapped] != 2 || kr.Engines[0].Counts[CountCapped] != 1 || kr.Engines[1].Counts[CountCapped] != 1 {
		t.Errorf("dependency = %s %q %v, want ok with each engine capped once", kr.Status, kr.Reason, kr.Counts)
	}
	if len(rep.Findings) != 1 || len(rep.Findings[0].Locations) != finding.MaxLocations || rep.Findings[0].MoreLocations != 1200-finding.MaxLocations {
		t.Errorf("findings = %d", len(rep.Findings))
	}
	if !slices.Contains(rep.Incomplete(), finding.KindDependency) {
		t.Error("a kind with capped places is not incomplete")
	}
	// One engine that cut the places itself is counted too.
	c := newFake("c", finding.KindDependency)
	c.findings = []finding.Finding{manyPlaces(t, "c", 1, finding.MaxLocations)}
	c.findings[0].MoreLocations = 4
	rep = run(t, mustNew(t, 1, c), only(finding.KindDependency))
	if kr := kindOf(t, rep, finding.KindDependency); kr.Counts[CountCapped] != 1 {
		t.Errorf("counts = %v, want capped 1", kr.Counts)
	}
}

// Only the engines that reported a capped finding count it capped, also
// when findings without a cap come first in the list and when another
// engine of the kind reported other findings.
func TestCappedCountsOnlyTheEnginesThatReportedIt(t *testing.T) {
	id, err := finding.ID(finding.KindDependency, "GHSA-high-fake-fake", "go.sum", "fake")
	if err != nil {
		t.Fatal(err)
	}
	high := func(name string) finding.Finding {
		return finding.Finding{ID: id, Kind: finding.KindDependency, Rule: "GHSA-high-fake-fake", Severity: finding.SeverityHigh,
			Confidence: finding.ConfidenceHigh, Engines: []string{name}, Status: finding.StatusNew,
			Locations: []finding.Location{{File: "go.sum", Line: 1}}}
	}
	a := newFake("a", finding.KindDependency)
	capped := manyPlaces(t, "a", 1, finding.MaxLocations)
	capped.MoreLocations = 1
	a.findings = []finding.Finding{high("a"), capped}
	b := newFake("b", finding.KindDependency)
	b.findings = []finding.Finding{high("b")}
	rep := run(t, mustNew(t, 2, a, b), only(finding.KindDependency))
	kr := kindOf(t, rep, finding.KindDependency)
	if len(rep.Findings) != 2 || rep.Findings[0].ID != id || rep.Findings[1].MoreLocations != 1 {
		t.Fatalf("findings = %v, want the high one first, then the capped one", rep.Findings)
	}
	if kr.Counts[CountCapped] != 1 || kr.Engines[0].Counts[CountCapped] != 1 || kr.Engines[1].Counts[CountCapped] != 0 {
		t.Errorf("capped: kind %d, a %d, b %d; want 1, 1, 0", kr.Counts[CountCapped], kr.Engines[0].Counts[CountCapped], kr.Engines[1].Counts[CountCapped])
	}
}

// The count names and the statuses of a kind are part of the output
// contract: a script reads them in data.kinds. A count is only added; a
// rename or a removal waits for a new major version.
func TestCountNamesAndStatusesAreTheContract(t *testing.T) {
	for _, c := range []Count{
		"files", "too_large", "binary", "not_regular", "capped", "allowed", "ignored", "ignore_other",
		"unknown_keys", "packages", "not_registry", "advisories", "unreadable", "unsupported", "unresolved",
		"requests", "no_answer", "not_seen", "commits", "versions", "missing", "not_found", "out_of_root", "venv_links", "installed", "cut", "go_unknown", "no_end",
		"old_tls_unjudged", "weak_cipher_unjudged", "refused", "compressed",
	} {
		if !slices.Contains(Counts(), c) {
			t.Errorf("the count %q is not in the list", c)
		}
	}
	if got := []Status{StatusOK, StatusFailed, StatusSkipped}; !slices.Equal(got, []Status{"ok", "failed", "skipped"}) {
		t.Errorf("statuses = %q", got)
	}
}

// The files an engine does not read reach the kind, sorted. A list that is too
// long, or holds what is no clean path below the root, fails the engine.
func TestUnsupportedFilesReachTheKind(t *testing.T) {
	e := newFake("x", finding.KindDependency)
	e.unsupported = []string{"web/package.json", "a/Cargo.toml"}
	kr := kindOf(t, run(t, mustNew(t, 1, e), only(finding.KindDependency)), finding.KindDependency)
	if kr.Status != StatusOK || !slices.Equal(kr.Unsupported, []string{"a/Cargo.toml", "web/package.json"}) {
		t.Errorf("%s %q %v", kr.Status, kr.Reason, kr.Unsupported)
	}
	long := make([]string, MaxUnsupported+1)
	for i := range long {
		long[i] = fmt.Sprintf("p%02d/Cargo.toml", i)
	}
	for name, in := range map[string][]string{"too many": long, "out of root": {"../Cargo.toml"}, "twice": {"a", "a"}} {
		e := newFake("x", finding.KindDependency)
		e.unsupported = in
		kr := kindOf(t, run(t, mustNew(t, 1, e), only(finding.KindDependency)), finding.KindDependency)
		if kr.Status != StatusFailed || kr.Reason != ReasonBadCount || len(kr.Unsupported) != 0 {
			t.Errorf("%s: %s %q %v, want failed %q and no file", name, kr.Status, kr.Reason, kr.Unsupported, ReasonBadCount)
		}
	}
}

// The advisories an engine left out reach the kind, sorted and bounded. A list
// that is too long, or holds what is no ID, fails the engine.
func TestNoEndReachesTheKind(t *testing.T) {
	long := make([]string, MaxNoEnd+1)
	for i := range long {
		long[i] = fmt.Sprintf("GHSA-%02d", i)
	}
	for _, c := range []struct {
		name     string
		in, want []string
	}{
		{"two", []string{"GHSA-b", "GHSA-a"}, []string{"GHSA-a", "GHSA-b"}},
		{"none", nil, nil},
		{"as many as there may be", long[:MaxNoEnd], long[:MaxNoEnd]},
	} {
		e := newFake("x", finding.KindDependency)
		e.noEnd = c.in
		kr := kindOf(t, run(t, mustNew(t, 1, e), only(finding.KindDependency)), finding.KindDependency)
		if kr.Status != StatusOK || !slices.Equal(kr.NoEnd, c.want) {
			t.Errorf("%s: %s %q %v, want %v", c.name, kr.Status, kr.Reason, kr.NoEnd, c.want)
		}
	}
	for name, in := range map[string][]string{"too many": long, "empty": {""}, "no ID": {"GHSA-a; do this"}, "twice": {"GHSA-a", "GHSA-a"}} {
		e := newFake("x", finding.KindDependency)
		e.noEnd = in
		kr := kindOf(t, run(t, mustNew(t, 1, e), only(finding.KindDependency)), finding.KindDependency)
		if kr.Status != StatusFailed || kr.Reason != ReasonBadCount || len(kr.NoEnd) != 0 {
			t.Errorf("%s: %s %q %v, want failed %q and no ID", name, kr.Status, kr.Reason, kr.NoEnd, ReasonBadCount)
		}
	}
}

// The requirements files that speak for the environments reach the kind. A
// path that is not clean, or a number below zero, fails the engine.
func TestPinsReachTheKind(t *testing.T) {
	for _, c := range []struct {
		pins Pins
		ok   bool
	}{
		{Pins{}, true}, {Pins{"a/requirements.txt", 2}, true}, {Pins{"", 1}, true},
		{Pins{"../requirements.txt", 0}, false}, {Pins{"requirements.txt", -1}, false},
	} {
		e := newFake("x", finding.KindDependency)
		e.pins = c.pins
		kr := kindOf(t, run(t, mustNew(t, 1, e), only(finding.KindDependency)), finding.KindDependency)
		if c.ok && (kr.Status != StatusOK || kr.Pins != c.pins) || !c.ok && (kr.Reason != ReasonBadCount || kr.Pins != (Pins{})) {
			t.Errorf("%+v: %s %q %+v", c.pins, kr.Status, kr.Reason, kr.Pins)
		}
	}
}
