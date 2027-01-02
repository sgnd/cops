//go:build !windows

package template

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe with the name of a template is refused, and not waited for.
func TestAPipeIsNoTemplate(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "x.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ts, l, err := LoadDir(dir)
		if err != nil || len(ts) != 0 || l.Files != 1 || l.Refused != 1 {
			t.Errorf("LoadDir = %d templates, %+v, %v; want one file, refused", len(ts), l, err)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("LoadDir waits for a writer")
	}
}
