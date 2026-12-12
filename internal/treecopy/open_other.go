//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package treecopy

// openFlags is empty where the platform has no O_NONBLOCK and O_NOFOLLOW for an open;
// the identity check after the open is the guarantee.
const openFlags = 0
