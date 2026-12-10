//go:build unix

package corpusreaders

import (
	"os"
	"syscall"
)

// openNonBlocking opens path read-only with O_NONBLOCK, so a FIFO opens at once
// with no writer instead of blocking until one appears; os.OpenFile adds
// O_CLOEXEC. readRegular then checks the open descriptor (fstat), not the name,
// so nothing can be swapped in between the check and the read.
// #nosec G304 -- see readIn in common.go.
func openNonBlocking(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- see readIn
}
