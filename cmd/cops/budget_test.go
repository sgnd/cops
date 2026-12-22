package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The budgets of cops: it starts fast and its release archives stay small.
// A change that breaks one (work at start, a large embedded file, a heavy
// module) is a decision made in the open: the bound moves in the same pull
// request, with the new measurement and the reason in its text.
const (
	// startBudget bounds the median time of cops version, from start to
	// exit. 20 runs of a release build on an Apple silicon Mac took 12 to
	// 19 ms, median 15 ms; the rest is room for slower CI machines, Windows
	// above all, that run the other tests at the same time.
	startBudget = 300 * time.Millisecond
	// archiveBudget bounds the bytes of each release archive: 6 MiB. The
	// five archives of make dist were 3.5 to 4.0 MB when it was set.
	archiveBudget = 6 << 20
)

// startRuns is how many times cops version runs after one run to warm up
// (a first run of a new binary also waits for the disk and, on Windows,
// for the virus scanner). The median of these is held to startBudget, so
// one slow run on a busy CI machine does not fail the test.
const startRuns = 9

// A heavy start costs every command, also each call an agent makes. This
// builds cops as the release does and holds the median of its runs of
// cops version to startBudget.
func TestVersionStartsWithinBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cops")
	}
	bin := buildCops(t, "-s -w -buildid= -X main.version=v0.0.0")
	if err := exec.Command(bin, "version").Run(); err != nil {
		t.Fatalf("cops version: %v", err)
	}
	took := make([]time.Duration, startRuns)
	for i := range took {
		start := time.Now()
		if err := exec.Command(bin, "version").Run(); err != nil {
			t.Fatalf("cops version: %v", err)
		}
		took[i] = time.Since(start)
	}
	slices.Sort(took)
	if median := took[len(took)/2]; median > startBudget {
		t.Fatalf("cops version took %v (median of %v), want at most %v", median, took, startBudget)
	}
}

// Every release archive stays under archiveBudget. COPS_DIST names the
// folder make dist wrote; make budget builds the archives and sets it, and
// CI runs make budget. Without COPS_DIST the test is skipped, as building
// the archives of every system is slow.
func TestReleaseArchivesStayUnderBudget(t *testing.T) {
	dir := os.Getenv("COPS_DIST")
	if dir == "" {
		t.Skip("COPS_DIST is not set; make budget sets it")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading COPS_DIST: %v", err)
	}
	seen := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "cops_") || !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".zip") {
			continue
		}
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		seen++
		t.Logf("%s: %d bytes", name, info.Size())
		if info.Size() > archiveBudget {
			t.Errorf("%s is %d bytes, want at most %d", name, info.Size(), archiveBudget)
		}
	}
	if seen == 0 {
		t.Fatalf("no release archive in %s", dir)
	}
}
