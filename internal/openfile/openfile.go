// Package openfile opens files for reading without waiting for another
// program. Opening a named pipe the usual way waits until something writes to
// it. The engines look at the kind of a file before they open it, and open it
// here, so that neither step waits.
package openfile

import (
	"errors"
	"io/fs"
	"os"
)

// ErrNotRegular is for a path that is a folder, a pipe, a socket or a device.
var ErrNotRegular = errors.New("not a regular file")

// Open is os.Open that does not wait. The caller looks at the kind of the open
// file before it reads.
func Open(name string) (*os.File, error) {
	return os.OpenFile(name, os.O_RDONLY|noWait, 0)
}

// In is Open for a name below root, which no link leads out of.
func In(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|noWait, 0)
}

// Regular opens the regular file at name, or the one a link there leads to,
// and gives what is known of it. Anything else is ErrNotRegular.
func Regular(name string) (*os.File, fs.FileInfo, error) {
	// Before the open: opening a device can do something by itself.
	info, err := os.Stat(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, ErrNotRegular
	}
	f, err := Open(name)
	if err != nil {
		return nil, nil, err
	}
	info, err = f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = ErrNotRegular
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}
