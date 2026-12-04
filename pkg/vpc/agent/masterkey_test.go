// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/stretchr/testify/assert"
)

// TestMasterKeyLifetimeConfig checks that Run refuses a master key lifetime that is not longer than
// the SA lifetime of 10 min.
func TestMasterKeyLifetimeConfig(t *testing.T) {
	cases := []struct {
		name string
		life time.Duration
	}{
		{name: "10m, the SA lifetime", life: 10 * time.Minute},
		{name: "1m", life: time.Minute},
		{name: "negative", life: -time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorContains(t, New(Config{MasterKeyLifetime: tc.life}).Run(t.Context()), "master key lifetime")
		})
	}
}

// TestMasterKeyLifetimeAccepted checks that an agent attaches with the shortest master key
// lifetime that Run accepts: 1 ns more than the SA lifetime.
func TestMasterKeyLifetimeAccepted(t *testing.T) {
	w := newWorld(t)
	r := w.relay(t, "relay-1")
	w.agent(t, "a", r, agentOptions{masterLife: engine.DefaultLifetime + time.Nanosecond}).attached(t)
}
