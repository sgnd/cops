//go:build windows

package grant

import (
	"errors"
	"os"
	"time"
)

// lockWait bounds how long lockFile waits for another writer to finish.
const lockWait = 10 * time.Second

// lockFile takes an exclusive lock by creating the lockfile at path with
// O_EXCL, which only one writer can hold, and returns a function that removes
// it. It waits, up to lockWait, for a concurrent writer to release the lock,
// then fails closed, so no writer proceeds without the lock.
func lockFile(path string) (func(), error) {
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err == nil {
			return func() {
				_ = f.Close()
				_ = os.Remove(path)
			}, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, errors.New("the grants store is locked by another cops; try again")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
