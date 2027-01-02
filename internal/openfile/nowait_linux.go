package openfile

// noWait is O_NONBLOCK. It is written out, and a test compares it: the
// packages a blue check reaches do not import syscall.
const noWait = 0x800
