//go:build !windows

package openfile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestNoWaitIsTheFlagOfThisSystem(t *testing.T) {
	if noWait != syscall.O_NONBLOCK {
		t.Errorf("noWait = %#x, want %#x", noWait, syscall.O_NONBLOCK)
	}
}

// A named pipe nobody writes to is opened, or refused, at once.
func TestAPipeIsNotWaitedFor(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for name, c := range map[string]struct {
		open func() (*os.File, error)
		want error
	}{
		"Open":      {func() (*os.File, error) { return Open(p) }, nil},
		"In":        {func() (*os.File, error) { return In(root, "pipe") }, nil},
		"Regular":   {func() (*os.File, error) { f, _, err := Regular(p); return f, err }, ErrNotRegular},
		"RegularIn": {func() (*os.File, error) { f, _, err := RegularIn(root, "pipe"); return f, err }, ErrNotRegular},
		"Root":      {func() (*os.File, error) { _, err := Root(p); return nil, err }, ErrNotFolder},
	} {
		done := make(chan error, 1)
		go func() {
			f, err := c.open()
			if err == nil {
				f.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, c.want) {
				t.Errorf("%s = %v, want %v", name, err, c.want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s waits for a writer", name)
		}
	}
}
