package home

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sgnd/cops/internal/finding"
)

func TestSecretKeyIsMadeOnceAndKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cops")
	var wg sync.WaitGroup
	keys := make([]finding.SecretKey, 8)
	var made atomic.Int32
	for i := range keys {
		wg.Go(func() {
			k, m, err := SecretKey(dir)
			if err != nil {
				t.Error(err)
			}
			if m {
				made.Add(1)
			}
			keys[i] = k
		})
	}
	wg.Wait()
	for _, k := range keys {
		if k != keys[0] || k == (finding.SecretKey{}) {
			t.Fatal("runs at once did not end with one set key")
		}
	}
	// Only the run whose file it is says so, and no later one.
	if _, again, err := SecretKey(dir); err != nil || again || made.Load() != 1 {
		t.Errorf("%d runs at once said they made the key, a later one %v (%v); want 1 and false", made.Load(), again, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("the folder holds %d files (%v), want the key only", len(entries), err)
	}
	if info, err := os.Stat(filepath.Join(dir, keyFile)); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key file: %v %v, want mode 0600", info, err)
	}
}

// A bad key file is an error, and it is left as it is.
func TestSecretKeyRefusesABadFile(t *testing.T) {
	good := make([]byte, 32)
	good[0] = 1
	for name, c := range map[string]struct {
		content []byte
		mode    os.FileMode
	}{
		"empty": {nil, 0o600}, "short": {good[:31], 0o600}, "long": {append(good[:32:32], 1), 0o600},
		"zero": {make([]byte, 32), 0o600}, "readable by others": {good, 0o644},
	} {
		t.Run(name, func(t *testing.T) {
			if c.mode != 0o600 && runtime.GOOS == "windows" {
				t.Skip("no such modes")
			}
			dir := t.TempDir()
			p := filepath.Join(dir, keyFile)
			if err := os.WriteFile(p, c.content, c.mode); err != nil {
				t.Fatal(err)
			}
			if _, _, err := SecretKey(dir); err == nil {
				t.Error("took the file")
			}
			if b, err := os.ReadFile(p); err != nil || string(b) != string(c.content) {
				t.Errorf("the file was changed (%v)", err)
			}
		})
	}
}

func TestDir(t *testing.T) {
	t.Setenv("COPS_HOME", "relative")
	if _, err := Dir(); err == nil {
		t.Error("took a relative COPS_HOME")
	}
	abs := t.TempDir()
	t.Setenv("COPS_HOME", abs)
	if d, err := Dir(); err != nil || d != abs {
		t.Errorf("Dir = %q, %v", d, err)
	}
}
