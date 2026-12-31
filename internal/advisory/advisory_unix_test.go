//go:build !windows

package advisory

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A pipe in the place of the time a file was fetched gives no time, at once.
func TestAPipeIsNoTime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := syscall.Mkfifo(p+timeSuffix, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		_, ok := fetchedAt(p)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Error("a pipe gave a time")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("fetchedAt waits for a writer")
	}
}
