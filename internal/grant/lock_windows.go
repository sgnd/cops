//go:build windows

package grant

import (
	"errors"
	"os"
	"syscall"
	"time"
)

// lockWait bounds how long lockFile waits for another writer to finish.
const lockWait = 10 * time.Second

// errSharingViolation is ERROR_SHARING_VIOLATION: another process, or another
// handle of this one, has the file open.
const errSharingViolation = syscall.Errno(32)

// lockFile takes an exclusive lock by opening the lockfile at path with no
// sharing, which Windows grants to one handle at a time, and returns a function
// that releases it. Windows closes the handle if the process ends, so a crash
// leaves no stale lock. The file itself stays: removing it would make the next
// writer fail while Windows still finishes the removal. It waits, up to
// lockWait, for a concurrent writer to release the lock, then fails closed, so
// no writer proceeds without the lock.
func lockFile(path string) (func(), error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "lock", Path: path, Err: err}
	}
	deadline := time.Now().Add(lockWait)
	for {
		h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
			syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			return func() { _ = syscall.CloseHandle(h) }, nil
		}
		if err != errSharingViolation {
			return nil, &os.PathError{Op: "lock", Path: path, Err: err}
		}
		if time.Now().After(deadline) {
			return nil, errors.New("the grants store is locked by another cops; try again")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
