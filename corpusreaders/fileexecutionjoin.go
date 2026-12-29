package corpusreaders

import "fmt"

func init() { register(fileExecutionJoin{}) }

// The file execution join is currently judged by the packaged Python reader.
// Return the typed refusal so directory callers cannot mistake it for a pass.
type fileExecutionJoin struct{}

func (fileExecutionJoin) Suite() string { return "file-execution-join/v1" }

func (s fileExecutionJoin) Judge(dir string, _ []byte) (*Result, error) {
	return nil, &JudgedElsewhereError{
		Suite: s.Suite(), Dir: dir, Check: "check_vectors.py",
		msg: fmt.Sprintf("%s declares suite %q and its only reader is the Python reference reader. "+
			"Run check_vectors.py in that directory. This refusal is not a pass.", dir, s.Suite()),
	}
}
