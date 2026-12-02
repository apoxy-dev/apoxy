// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dp "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// TestMasterKeyLifetimeConfig checks that Run refuses a master key lifetime below the least one.
func TestMasterKeyLifetimeConfig(t *testing.T) {
	cases := []struct {
		name string
		life time.Duration
	}{
		{name: "59s, below the least of 1m", life: 59 * time.Second},
		{name: "negative", life: -time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorContains(t, New(Config{MasterKeyLifetime: tc.life}).Run(t.Context()), "master key lifetime")
		})
	}
}

// TestMasterKeyRenewal changes the master key while the relay fails the Rekey calls of the session.
// The tries go on until the old SAs end at V = 15 s; then the session ends and the agent connects again.
func TestMasterKeyRenewal(t *testing.T) {
	const master = time.Minute
	cases := []struct {
		name  string
		fails int32 // The Rekey calls of the session that the relay fails. -1 fails each one.
		mode  failMode
	}{
		{name: "the relay resets the first Rekey call: the next try works", fails: 1},
		{name: "the relay applies the first Rekey call and its answer is lost: the next try has new SAs", fails: 1, mode: failLose},
		{name: "the relay resets each Rekey call: the session ends at the end of the old SAs", fails: -1},
		{name: "the relay does not answer: the session ends at the end of the old SAs", fails: -1, mode: failHold},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			r := w.relay(t, "relay-1")
			a := w.agent(t, "a", r, agentOptions{tcp: true, masterLife: master})
			b := w.agent(t, "b", r, agentOptions{tcp: true})
			a.attached(t)
			eb := b.attached(t)
			serveTCP(t, b.stack, eb.addr, 9000)
			c := dialTCP(t, a, eb.addr, 9000)
			roundTrip(t, c, "before the change")
			old := a.current()
			fail := r.failRekeys(old.qc, tc.fails, tc.mode)
			require.NotNil(t, fail)
			change := time.Now()
			require.NoError(t, a.binding().Rotate(change))
			ends := change.Add(master / 4)

			if tc.fails > 0 {
				require.Eventually(t, func() bool { return fail.failed.Load() == tc.fails }, time.Until(ends), 10*time.Millisecond,
					"the relay did not get the Rekey call")
				// After the old SAs end, the relay sends to a with the SAs of the second try.
				time.Sleep(time.Until(ends) + 2*time.Second)
				roundTrip(t, c, "after the end of the old SAs")
				sameSession(t, old, a.current(), "the agent keeps the session")
				assert.Equal(t, tc.fails, fail.failed.Load(), "Rekey calls that the relay failed")
				// The relay refuses the SPIs that it holds, so a try with the same SAs gets a refusal.
				assert.Zero(t, fail.refused.Load(), "Rekey answers that refused SPIs")
				return
			}
			// The session ends at the end of the old SAs, also while a call waits for its keysTimeout.
			require.Eventually(t, old.ended, time.Until(ends)+1500*time.Millisecond, 10*time.Millisecond, "the session did not end")
			if tc.mode == failReset {
				assert.Greater(t, fail.failed.Load(), int32(1), "Rekey calls that the relay reset")
			}
			// The new session carries the traffic again.
			a.attached(t)
			c2 := dialTCP(t, a, eb.addr, 9000)
			roundTrip(t, c2, "on the new session")
		})
	}
}

// TestMasterKeyChangeInAttempt changes the master key while the relay holds the Rekey call of the
// PSP attempt of a session. The rekey of the change goes to the relay after the commit, so the
// session stays in PSP mode after the old SAs end at V = 15 s.
func TestMasterKeyChangeInAttempt(t *testing.T) {
	const master = time.Minute
	w := newWorld(t)
	r := w.relay(t, "relay-1")
	b := w.agent(t, "b", r, agentOptions{tcp: true})
	eb := b.attached(t)
	serveTCP(t, b.stack, eb.addr, 9000)
	fail := r.failNext(1, failSlow)
	a := w.agent(t, "a", r, agentOptions{tcp: true, masterLife: master})
	require.Eventually(t, func() bool { return fail.failed.Load() == 1 }, 10*time.Second, 10*time.Millisecond,
		"no Rekey call of the attempt")
	// The change is 6 s in the past, so each lane is due in V/2 - 6 s = 1.5 s: before the 5 s call ends.
	change := time.Now().Add(-6 * time.Second)
	require.NoError(t, a.binding().Rotate(change))
	ea := a.attached(t)
	old := a.current()

	// The PSP path check of the session runs on the SAs of the rekey after the old SAs end.
	time.Sleep(time.Until(change.Add(master/4 + 5*time.Second)))
	assert.Equal(t, dp.Mode_MODE_PSP, a.modeOf(ea.addr), "the mode of the session")
	sameSession(t, old, a.current(), "the agent keeps the session")
	c := dialTCP(t, a, eb.addr, 9000)
	roundTrip(t, c, "after the end of the old SAs")
}
