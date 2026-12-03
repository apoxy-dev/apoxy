// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics"
	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics/tlsmetricstest"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
)

// isDirect reports whether ta has one pair, and it has a direct path.
func isDirect(ta *testAgent) bool {
	d := ta.a.Status().Direct
	return len(d) == 1 && d[0].State == DirectDirect
}

// TestPairHandshakes checks that only the agent that accepts the channel of a pair counts its TLS
// handshake, one time, with a named group and with the dialing agent as the peer. The test is not parallel, so no other pair opens at
// the same time.
func TestPairHandshakes(t *testing.T) {
	before := tlsmetricstest.Counts(t, tlsmetrics.ChannelAgentPair)
	logs := tlsmetricstest.CaptureLogs(t)
	w := newWorld(t)
	r := w.relay(t, "relay-1")
	a := w.agent(t, "a", r, agentOptions{direct: true})
	ea := a.attached(t)
	b := w.agent(t, "b", r, agentOptions{direct: true})
	eb := b.attached(t)
	// Only a sends, so only a starts the pair and dials. The socket on b reads with no reply, so b
	// sends no port unreachable error to a.
	sink, err := gonet.DialUDP(b.stack, fullAddr(eb.addr, 9000), nil, netProto(eb.addr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sink.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := sink.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	for end := time.Now().Add(pairWait); !isDirect(a); time.Sleep(100 * time.Millisecond) {
		require.False(t, time.Now().After(end), "a: no direct pair")
		send(t, a.stack, ea.addr, eb.addr, 9000, "a to b")
	}
	require.True(t, directPair(t, a, "a").Dialed, "a dialed")
	require.False(t, directPair(t, b, "b").Dialed, "b accepted")

	var added map[string]float64
	require.Eventually(t, func() bool {
		added = tlsmetricstest.Added(before, tlsmetricstest.Counts(t, tlsmetrics.ChannelAgentPair))
		return len(added) > 0
	}, pairWait, 20*time.Millisecond, "no agent_pair handshake")
	require.Len(t, added, 1)
	for group, n := range added {
		assert.Equal(t, 1.0, n, "count of group %s", group)
		assert.NotContains(t, []string{"none", "other"}, group)
	}
	// The log of the count names the channel address of a as the peer, so b counted it when it
	// accepted.
	got := logs(tlsmetrics.ChannelAgentPair)
	require.Len(t, got, 1)
	assert.Equal(t, netip.AddrPortFrom(channelOf(ea.addr), psp.ChannelPort).String(), got[0].Remote)
	assert.Contains(t, added, got[0].Group)
}
