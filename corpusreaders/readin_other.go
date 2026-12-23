//go:build !unix

package corpusreaders

import "os"

// openNonBlocking opens path read-only. A platform outside unix has no FIFO that
// blocks an open, so a plain open is the non-blocking one; readRegular still
// refuses anything the descriptor does not report as a regular file.
// #nosec G304 -- see readIn in common.go.
func openNonBlocking(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- see readIn
}
