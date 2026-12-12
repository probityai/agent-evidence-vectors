//go:build !unix

package corpusreaders

// pmOpenFlags add nothing where the platform has no flag for them: pmReadRegularFile's Lstat
// before the open and its SameFile check after it still refuse a link.
const pmOpenFlags = 0
