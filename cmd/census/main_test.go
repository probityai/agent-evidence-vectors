package main

import (
	"bytes"
	"testing"
)

func TestRunExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"-no-such-flag"}, &out, &errOut); code != 2 {
		t.Errorf("an unknown flag exits %d, want 2", code)
	}
	if code := run([]string{"-root", t.TempDir()}, &out, &errOut); code != 1 {
		t.Errorf("a tree with no corpora exits %d, want 1", code)
	}
}
