//go:build !windows

package exposure

import "syscall"

// connRefused is the error of a connection the host refused.
const connRefused = syscall.ECONNREFUSED
