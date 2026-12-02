// Command census writes the Go half of the parse, value and verdict census of
// this repository: one line per corpus file the strict profile reads, per value
// it yields, per corpus member a Go reader judges, per verification-fee payload
// and per network spelling. scripts/census/census.py writes the Python half in
// the same line forms, and scripts/census/census_diff.py compares two censuses
// and the two languages within one.
//
// This command is measurement tooling, not part of the consumer surface.
//
// Usage, from the repository root:
//
//	go run ./cmd/census [-root DIR]
package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("census", flag.ContinueOnError)
	fl.SetOutput(stderr)
	root := fl.String("root", ".", "the repository root")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if err := corpusreaders.Census(*root, stdout); err != nil {
		fmt.Fprintf(stderr, "census: %v\n", err)
		return 1
	}
	return 0
}
