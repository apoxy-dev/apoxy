// SPDX-License-Identifier: AGPL-3.0-only

package p2p

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/tunnel/bfdl"
)

const testTx = time.Second

// pass gives the next packet of from to to, in a path probe, and returns the
// result of Receive.
func pass(t *testing.T, from, to *Check) bool {
	t.Helper()
	p, err := OpenProbe(from.Append(nil, Probe{SID: testKeys.SID}, &testKeys.Dialer), &testKeys.Dialer)
	require.NoError(t, err)
	require.Len(t, p.BFD, 24)
	return to.Receive(p)
}

// upPair returns the two ends of a check after the packets that make them Up.
func upPair(t *testing.T) (agent, relay *Check) {
	t.Helper()
	agent, relay = NewCheck(RoleAgent, testTx), NewCheck(RoleRelay, testTx)
	t.Cleanup(agent.Close)
	t.Cleanup(relay.Close)
	// Relay: Down to Init. Agent: Down to Up. Relay: Init to Up.
	for _, ends := range [][2]*Check{{agent, relay}, {relay, agent}, {agent, relay}} {
		require.True(t, pass(t, ends[0], ends[1]), "a packet of the start changed no state")
	}
	require.True(t, agent.Up() && relay.Up())
	require.False(t, pass(t, agent, relay), "a packet between two Up ends changed a state")
	return agent, relay
}

// TestCheckLost checks when an end of the check reports the path as lost.
func TestCheckLost(t *testing.T) {
	const detect = bfdl.DefaultDetectMult * testTx
	cases := []struct {
		name string
		// run returns the end to ask and the time after its packet.
		run  func(t *testing.T) (*Check, time.Duration)
		lost bool
	}{
		{name: "packet now", run: func(t *testing.T) (*Check, time.Duration) {
			_, r := upPair(t)
			return r, 0
		}},
		{name: "silence of the detect time", run: func(t *testing.T) (*Check, time.Duration) {
			_, r := upPair(t)
			return r, detect
		}},
		{name: "silence above the detect time", lost: true, run: func(t *testing.T) (*Check, time.Duration) {
			_, r := upPair(t)
			return r, detect + time.Millisecond
		}},
		{name: "other end is Down", lost: true, run: func(t *testing.T) (*Check, time.Duration) {
			a, r := upPair(t)
			require.True(t, a.Lost(a.s.LastRx().Add(detect+time.Millisecond)))
			// A packet of a Down end makes the other end Down.
			require.True(t, pass(t, a, r))
			return r, 0
		}},
		{name: "new end with no packet", lost: true, run: func(t *testing.T) (*Check, time.Duration) {
			c := NewCheck(RoleRelay, testTx)
			t.Cleanup(c.Close)
			return c, detect + time.Millisecond
		}},
		{name: "end that is not Up yet", run: func(t *testing.T) (*Check, time.Duration) {
			a, r := NewCheck(RoleAgent, testTx), NewCheck(RoleRelay, testTx)
			t.Cleanup(a.Close)
			t.Cleanup(r.Close)
			require.True(t, pass(t, a, r))
			return r, detect
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			timeouts := testutil.ToFloat64(bfdl.BFDDetectTimeouts.WithLabelValues(RoleRelay))
			c, after := tc.run(t)
			last := c.s.LastRx()
			if last.IsZero() {
				last = c.start
			}
			assert.Equal(t, tc.lost, c.Lost(last.Add(after)))
			assert.Equal(t, tc.lost, c.Lost(last), "a lost path must stay lost")
			if tc.lost {
				assert.False(t, c.Up(), "the end of a lost path is Up")
			}
			if after > 0 && tc.lost {
				assert.Equal(t, timeouts+1, testutil.ToFloat64(bfdl.BFDDetectTimeouts.WithLabelValues(RoleRelay)))
			}
		})
	}
}

// TestCheckMetrics checks that a check counts its session in the gauge of its
// state, and its packets.
func TestCheckMetrics(t *testing.T) {
	up := func() float64 { return testutil.ToFloat64(bfdl.BFDSessionsActive.WithLabelValues(RoleRelay, "Up")) }
	down := func() float64 { return testutil.ToFloat64(bfdl.BFDSessionsActive.WithLabelValues(RoleRelay, "Down")) }
	rx := func() float64 { return testutil.ToFloat64(bfdl.BFDPacketsRx.WithLabelValues(RoleRelay)) }
	tx := func() float64 { return testutil.ToFloat64(bfdl.BFDPacketsTx.WithLabelValues(RoleRelay)) }
	up0, down0, rx0, tx0 := up(), down(), rx(), tx()
	_, r := upPair(t)
	assert.Equal(t, up0+1, up())
	assert.Equal(t, down0, down())
	assert.Equal(t, rx0+3, rx(), "packets of the agent end")
	assert.Equal(t, tx0+1, tx(), "packets of the relay end")
	require.True(t, r.Lost(r.s.LastRx().Add(time.Hour)))
	assert.Equal(t, up0, up())
	assert.Equal(t, down0+1, down())
	r.Close()
	r.Close()
	assert.Equal(t, down0, down())
	assert.False(t, r.Receive(Probe{BFD: make([]byte, 3)}), "a short BFD packet changed the state")
}

// TestCheckSize checks the size of the probes with a BFD packet, and that the
// other end reads a padded BFD packet.
func TestCheckSize(t *testing.T) {
	small := MinProbeLen + 24
	cases := []struct {
		name string
		size int
		want int
	}{
		{name: "no size", want: small},
		{name: "largest PSP packet", size: 1412 + 40, want: 1412 + 40},
		{name: "size below the probe", size: 10, want: small},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, r := NewCheck(RoleAgent, testTx), NewCheck(RoleRelay, testTx)
			t.Cleanup(a.Close)
			t.Cleanup(r.Close)
			a.SetSize(tc.size)
			b := a.Append(nil, Probe{SID: testKeys.SID}, &testKeys.Dialer)
			require.Len(t, b, tc.want)
			p, err := OpenProbe(b, &testKeys.Dialer)
			require.NoError(t, err)
			assert.Len(t, p.BFD, tc.want-MinProbeLen)
			assert.True(t, r.Receive(p), "the padded BFD packet changed no state")
		})
	}
}

// newEndNotNamed returns a new end whose discriminator is not that of old.
func newEndNotNamed(t *testing.T, role string, old *Check) *Check {
	t.Helper()
	for {
		c := NewCheck(role, testTx)
		if c.discr != old.discr {
			t.Cleanup(c.Close)
			return c
		}
		c.Close()
	}
}

// withState returns packet with the State and YourDiscr set.
func withState(t *testing.T, packet []byte, state bfdl.State, yourDiscr uint32) []byte {
	t.Helper()
	pkt, err := bfdl.Unmarshal(packet)
	require.NoError(t, err)
	pkt.State, pkt.YourDiscr = state, yourDiscr
	return bfdl.Marshal(pkt)
}

// TestCheckOldSession checks that a packet of an older session changes nothing.
func TestCheckOldSession(t *testing.T) {
	cases := []struct {
		name string
		// run returns the end and the result of its last Receive.
		run     func(t *testing.T) (*Check, bool)
		changed bool
		state   bfdl.State
	}{
		{name: "Init of this session", changed: true, state: bfdl.StateUp, run: func(t *testing.T) (*Check, bool) {
			a, r := NewCheck(RoleAgent, testTx), NewCheck(RoleRelay, testTx)
			t.Cleanup(a.Close)
			t.Cleanup(r.Close)
			require.True(t, pass(t, r, a), "the agent end is Init")
			return r, pass(t, a, r)
		}},
		{name: "Init of an older session", state: bfdl.StateDown, run: func(t *testing.T) (*Check, bool) {
			old, a := NewCheck(RoleRelay, testTx), NewCheck(RoleAgent, testTx)
			t.Cleanup(old.Close)
			t.Cleanup(a.Close)
			r := newEndNotNamed(t, RoleRelay, old)
			require.True(t, pass(t, old, a), "the agent end is Init for the older session")
			return r, pass(t, a, r)
		}},
		{name: "Up of an older session to an end in Init", state: bfdl.StateInit, run: func(t *testing.T) (*Check, bool) {
			old, oldRelay := upPair(t)
			a := NewCheck(RoleAgent, testTx)
			t.Cleanup(a.Close)
			r := newEndNotNamed(t, RoleRelay, oldRelay)
			require.True(t, pass(t, a, r), "the new relay end is Init")
			return r, pass(t, old, r)
		}},
		{name: "Down of this session to an end in Up", changed: true, state: bfdl.StateDown, run: func(t *testing.T) (*Check, bool) {
			a, r := upPair(t)
			return a, a.Receive(Probe{BFD: withState(t, r.Packet(), bfdl.StateDown, a.discr)})
		}},
		{name: "Down that names no session to an end in Up", changed: true, state: bfdl.StateDown, run: func(t *testing.T) (*Check, bool) {
			a, r := upPair(t)
			return a, a.Receive(Probe{BFD: withState(t, r.Packet(), bfdl.StateDown, 0)})
		}},
		{name: "AdminDown that names no session to an end in Up", state: bfdl.StateUp, run: func(t *testing.T) (*Check, bool) {
			a, r := upPair(t)
			return a, a.Receive(Probe{BFD: withState(t, r.Packet(), bfdl.StateAdminDown, 0)})
		}},
		{name: "Init that names no session to an end in Down", state: bfdl.StateDown, run: func(t *testing.T) (*Check, bool) {
			a, r := NewCheck(RoleAgent, testTx), NewCheck(RoleRelay, testTx)
			t.Cleanup(a.Close)
			t.Cleanup(r.Close)
			return a, a.Receive(Probe{BFD: withState(t, r.Packet(), bfdl.StateInit, 0)})
		}},
		{name: "Up that names no session to an end in Init", state: bfdl.StateInit, run: func(t *testing.T) (*Check, bool) {
			a, r := NewCheck(RoleAgent, testTx), NewCheck(RoleRelay, testTx)
			t.Cleanup(a.Close)
			t.Cleanup(r.Close)
			require.True(t, pass(t, r, a), "the agent end is Init")
			return a, a.Receive(Probe{BFD: withState(t, r.Packet(), bfdl.StateUp, 0)})
		}},
		{name: "Down of an older session to an end in Up", state: bfdl.StateUp, run: func(t *testing.T) (*Check, bool) {
			a, r := upPair(t)
			other := a.discr + 1
			if other == 0 {
				other = 1
			}
			return a, a.Receive(Probe{BFD: withState(t, r.Packet(), bfdl.StateDown, other)})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, changed := tc.run(t)
			assert.Equal(t, tc.changed, changed)
			assert.Equal(t, tc.state, r.s.State())
		})
	}
}
