//go:build !windows

package grant

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive advisory lock on the sidecar lockfile at path
// and returns a function that releases it. The lock blocks until it is free,
// and the kernel drops it if the process exits, so a crash leaves no stale
// lock. It fails closed: an error opening or locking the file is returned, and
// the caller then does not write.
func lockFile(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
