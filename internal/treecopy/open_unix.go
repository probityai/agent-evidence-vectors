//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package treecopy

import "syscall"

// openFlags are added to the open of a file read: O_NONBLOCK so that a FIFO swapped in
// after the lstat never blocks the open, and O_NOFOLLOW so that a link swapped in is not
// followed. The identity check after the open, not these flags, is the guarantee.
const openFlags = syscall.O_NONBLOCK | syscall.O_NOFOLLOW
