package cli

import (
	"bytes"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	Version = "test-version"
	cmd := NewRootCommand()
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	cmd.SetArgs([]string{"version"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if buf.String() != "test-version\n" {
		t.Fatalf("output = %q", buf.String())
	}
}
