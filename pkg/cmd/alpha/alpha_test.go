package alpha

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestRemovedCommandsFail(t *testing.T) {
	// The CLI adds alpha under the root command; cobra accepts unknown args only on a child.
	root := &cobra.Command{Use: "apoxy"}
	root.AddCommand(Cmd())
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	for _, args := range [][]string{
		{"vpc", "connect", "default"},
		{"vpc", "enroll", "default"},
		{"vpc", "status"},
		{"tunnel", "run", "my-tunnel"},
		{"tunnel", "relay"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			root.SetArgs(append([]string{"alpha"}, args...))
			want := fmt.Sprintf("unknown command %q for %q", args[0], "apoxy alpha")
			if err := root.Execute(); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("apoxy alpha %s: error = %v, want %q", strings.Join(args, " "), err, want)
			}
		})
	}
}
