//go:build !linux && !windows

package openfile

// noWait is O_NONBLOCK of macOS and the BSDs. It is written out, and a test
// compares it: the packages a blue check reaches do not import syscall.
const noWait = 0x4
