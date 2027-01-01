//go:build !windows

package githistory

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A .git file may name any path. A pipe there, or in the place of the folder
// that is shared, is no repository, and is not waited for.
func TestAPipeInPlaceOfAGitFolder(t *testing.T) {
	for _, shared := range []bool{false, true} {
		root := t.TempDir()
		pipe := filepath.Join(root, "pipe")
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{".git": "gitdir: pipe\n"}
		if shared {
			files = map[string]string{".git": "gitdir: own\n", "own/gitdir": filepath.Join(root, ".git") + "\n", "own/commondir": pipe + "\n"}
		}
		for name, content := range files {
			p := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() {
			_, err := Open(root)
			done <- err
		}()
		select {
		case err := <-done:
			if err != ErrPlace {
				t.Errorf("shared %v: Open = %v, want %v", shared, err, ErrPlace)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("shared %v: Open waits for a writer", shared)
		}
	}
}
