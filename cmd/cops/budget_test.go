package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	// startBudget bounds what cops version takes from start to exit beyond a
	// Go program that does nothing, both timed in turns on the same machine:
	// the median of the differences. So it holds cops, and not how busy the
	// machine is: a bound of 300 ms on the time itself failed once on a busy
	// Windows runner, at 225 to 446 ms. 20 runs of a release build on an Apple
	// silicon Mac took 12 to 19 ms in all, median 15 ms.
	startBudget = 150 * time.Millisecond
	// archiveBudget bounds the bytes of each release archive: 6 MiB. The
	// five archives of make dist were 3.5 to 4.0 MB when it was set.
	archiveBudget = 6 << 20
)

// startRuns is how many times each program runs after one run to warm up (a
// first run of a new binary also waits for the disk and, on Windows, for the
// virus scanner). The median is held to startBudget, so one slow run on a busy
// CI machine does not fail the test.
const startRuns = 15

// A heavy start costs every command, also each call an agent makes. This
// builds cops as the release does, and holds what its start costs beyond an
// empty program to startBudget.
func TestVersionStartsWithinBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cops")
	}
	const ldflags = "-s -w -buildid="
	bin := buildCops(t, ldflags+" -X main.version=v0.0.0")
	empty := buildEmpty(t, ldflags)
	run := func(name string, args ...string) time.Duration {
		start := time.Now()
		if err := exec.Command(name, args...).Run(); err != nil {
			t.Fatalf("%s %v: %v", filepath.Base(name), args, err)
		}
		return time.Since(start)
	}
	run(bin, "version")
	run(empty)
	beyond := make([]time.Duration, startRuns)
	for i := range beyond {
		// the order changes each time, so a machine that slows down or
		// speeds up in between favours neither
		if i%2 == 0 {
			e := run(empty)
			beyond[i] = run(bin, "version") - e
		} else {
			c := run(bin, "version")
			beyond[i] = c - run(empty)
		}
	}
	slices.Sort(beyond)
	median := beyond[len(beyond)/2]
	t.Logf("cops version takes %v longer than an empty program (median of %v)", median, beyond)
	if median > startBudget {
		t.Fatalf("cops version takes %v longer than an empty program (median of %v), want at most %v", median, beyond, startBudget)
	}
}

// buildEmpty builds a Go program that does nothing.
func buildEmpty(t *testing.T, ldflags string) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "empty")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if b, err := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	return bin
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
