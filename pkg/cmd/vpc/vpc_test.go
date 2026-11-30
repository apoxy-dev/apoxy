package vpc

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestHostCommandsAreVisible checks that the host commands are in the vpc
// tree and are not hidden.
func TestHostCommandsAreVisible(t *testing.T) {
	for _, name := range []string{"connect", "enroll", "status"} {
		t.Run(name, func(t *testing.T) {
			c, _, err := Cmd().Find([]string{name})
			require.NoError(t, err)
			require.Equal(t, name, c.Name())
			require.Equal(t, "vpc", c.Parent().Name())
			require.True(t, c.IsAvailableCommand())
		})
	}
}
