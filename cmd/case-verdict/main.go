// Command case-verdict is the Go rail of a one-case corpus contract,
// "verifier case.json --json", for the suites corpusreaders.CaseVerdict reads:
// owner-checks/v1 and agent-did-identity-binding/v1.
//
//	case-verdict -suite SUITE CASE.json [--json]
//
// prints the decision and reason (with --json, one JSON object that also
// carries every per-kind or per-check status) and exits 0 for supported or
// verified, 1 for contradicted or rejected and 2 for not_established: the
// codes of evaluation_claim.verification_decision. Input the reader gives no
// decision on exits 2 and prints nothing on stdout.
//
//	case-verdict -suite SUITE -batch
//
// reads one case.json path per line on stdin and writes one JSON line per path:
// {"outcome": "decision/reason" or "invalid", "statuses": {...}}. It is how
// scripts/identity-owner-rails-test.py holds the Go readers to the Python
// readers on thousands of cases without a process per case.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

var exitFor = map[string]int{
	"supported": 0, "verified": 0, "contradicted": 1, "rejected": 1, "not_established": 2,
}

const exitInvalid = 2

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("case-verdict", flag.ContinueOnError)
	fs.SetOutput(stderr)
	suite := fs.String("suite", "", "the suite of the case")
	batch := fs.Bool("batch", false, "read case.json paths on stdin, one JSON line each")
	if err := fs.Parse(args); err != nil {
		return exitInvalid
	}
	if *batch {
		return runBatch(*suite, stdin, stdout, stderr)
	}
	rest := fs.Args()
	asJSON := false
	var paths []string
	for _, arg := range rest {
		if arg == "--json" {
			asJSON = true
		} else {
			paths = append(paths, arg)
		}
	}
	if len(paths) != 1 {
		fmt.Fprintln(stderr, "usage: case-verdict -suite SUITE CASE.json [--json]")
		return exitInvalid
	}
	decision, reason, statuses, err := corpusreaders.CaseVerdict(*suite, paths[0])
	if err != nil {
		fmt.Fprintf(stderr, "invalid input: %v\n", err)
		return exitInvalid
	}
	if asJSON {
		body, _ := json.Marshal(map[string]any{"decision": decision, "reason": reason, "statuses": statuses})
		fmt.Fprintln(stdout, string(body))
	} else {
		fmt.Fprintln(stdout, decision, reason)
	}
	return exitFor[decision]
}

func runBatch(suite string, stdin io.Reader, stdout, stderr io.Writer) int {
	in := bufio.NewScanner(stdin)
	in.Buffer(make([]byte, 0, 1<<16), 1<<20)
	out := bufio.NewWriter(stdout)
	defer out.Flush()
	for in.Scan() {
		line := map[string]any{"outcome": "invalid", "statuses": map[string]string{}}
		decision, reason, statuses, err := corpusreaders.CaseVerdict(suite, in.Text())
		if err == nil {
			line = map[string]any{"outcome": decision + "/" + reason, "statuses": statuses}
		}
		body, _ := json.Marshal(line)
		fmt.Fprintln(out, string(body))
	}
	if err := in.Err(); err != nil {
		fmt.Fprintf(stderr, "stdin: %v\n", err)
		return exitInvalid
	}
	return 0
}
