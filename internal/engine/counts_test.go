package engine

import (
	"encoding/json"
	"errors"
	"maps"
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
		CountUnsupported: 2, CountUnresolved: 4,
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
