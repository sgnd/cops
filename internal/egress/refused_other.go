//go:build !windows

package egress

import "syscall"

// ConnRefused is the error of a connection the host refused.
const ConnRefused = syscall.ECONNREFUSED
