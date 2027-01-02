//go:build !windows

package grant

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// A lockfile that cannot be opened for writing gives no lock, so nothing is
// written.
func TestGrantLockfileThatIsReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not stop this user")
	}
	dir := t.TempDir()
	s := Open(dir)
	if err := os.WriteFile(s.lockPath(), nil, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ownedGrant("example.com")); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Put: err = %v, want a permission error", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, file)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a grants file is there after the refusal (err %v)", err)
	}
}

// The owner can read the file back whatever the umask is.
func TestGrantFileModeUnderAStrictUmask(t *testing.T) {
	dir := t.TempDir()
	old := syscall.Umask(0o400)
	err := Open(dir).write([]Grant{ownedGrant("example.com")})
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("the grants file is mode %v, want 0600", got)
	}
}

// shortWrite names the folder for the second run of the test below.
const shortWrite = "COPS_TEST_SHORT_WRITE"

// A write that the system cuts short, as on a full disk, keeps the saved
// grants as they were and leaves no part of a file. A limit on the size of a
// file stands in for the full disk. It holds for the whole process, so the
// write is made by a second run of this test.
func TestGrantWriteCutShortKeepsTheOldFile(t *testing.T) {
	if dir := os.Getenv(shortWrite); dir != "" {
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		limit.Cur = 16
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Fatal(err)
		}
		if err := Open(dir).Put(ownedGrant("b.example")); !errors.Is(err, syscall.EFBIG) {
			t.Errorf("Put: err = %v, want %v", err, syscall.EFBIG)
		}
		return
	}
	dir := t.TempDir()
	s := Open(dir)
	if err := s.Put(ownedGrant("a.example")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, file)
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	again := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	again.Env = append(os.Environ(), shortWrite+"="+dir)
	if printed, err := again.CombinedOutput(); err != nil {
		t.Errorf("the write that is cut short: %v\n%s", err, printed)
	}
	if after, err := os.ReadFile(p); err != nil || string(after) != string(before) {
		t.Errorf("the grants file is now %q (err %v), want %q", after, err, before)
	}
	if beside, err := filepath.Glob(p + ".*"); err != nil || len(beside) != 1 || beside[0] != s.lockPath() {
		t.Errorf("beside the grants file: %q (err %v), want only the lockfile", beside, err)
	}
}
