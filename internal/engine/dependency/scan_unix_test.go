//go:build !windows

package dependency

import (
	"context"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// pipe makes a named pipe, which nobody writes to, at root/rel.
func pipe(t *testing.T, root, rel string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// inTime fails the test when do has not ended after ten seconds.
func inTime(t *testing.T, what string, do func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		do()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waits for a writer", what)
	}
}

// A pipe in the place of a lockfile, of a file beside one and of an advisory
// is counted and not waited for.
func TestPipesInTheFolderAreCounted(t *testing.T) {
	root, pack := fixture(t)
	write(t, root, "pipes/keep", "")
	pipe(t, root, "pipes/go.mod")
	pipe(t, root, "pipes/package-lock.json")
	write(t, root, "old/go.mod", "module example.invalid/fake/old\n\ngo 1.16\n")
	pipe(t, root, "old/go.sum")
	pipe(t, pack, "pipe.json")
	pipe(t, pack, "pipe.zip")
	inTime(t, "a scan", func() {
		fs, sum, err := New(Config{Pack: pack}).Scan(context.Background(), root)
		if err != nil || len(fs) != 2 || sum.NotRegular != 5 || sum.Files != 3 {
			t.Errorf("%d findings, %+v, %v; want 2 findings, 3 files and 5 not regular", len(fs), sum, err)
		}
	})
}

// A pipe in the place of a data file is a damaged file, and not waited for.
func TestPipesInPlaceOfTheDataAreRefused(t *testing.T) {
	p := pipe(t, t.TempDir(), "pipe")
	for name, c := range map[string]struct {
		check func() (Tally, error)
		want  error
	}{
		"exploited vulnerabilities": {func() (Tally, error) { return CheckKEV(p) }, errKEV},
		"exploit scores":            {func() (Tally, error) { return CheckEPSS(context.Background(), p) }, errEPSS},
		"advisories":                {func() (Tally, error) { return CheckPack(context.Background(), p, ecosystemGo) }, errPackRead},
	} {
		inTime(t, name, func() {
			if _, err := c.check(); err != c.want {
				t.Errorf("%s = %v, want %v", name, err, c.want)
			}
		})
	}
}
