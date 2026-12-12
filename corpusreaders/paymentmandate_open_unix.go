//go:build unix

package corpusreaders

import "syscall"

// pmOpenFlags make an open refuse a final symbolic link and never block on a file that is not
// a regular one (a pipe swapped in after the Lstat).
const pmOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
