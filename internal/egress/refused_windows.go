package egress

import "syscall"

// ConnRefused is the error of a connection the host refused. Windows gives
// the Winsock code WSAECONNREFUSED, 10061; syscall.ECONNREFUSED is a number
// Go gave the name there, and no connect returns it.
const ConnRefused = syscall.Errno(10061)
