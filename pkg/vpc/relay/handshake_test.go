// SPDX-License-Identifier: AGPL-3.0-only

package relay_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics"
	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics/tlsmetricstest"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay"
	"github.com/apoxy-dev/apoxy/pkg/vpc/vpctest"
)

// TestHandshakeGroups checks that the relay counts each handshake that it accepts one time, with
// the group of the peer: an agent connection and a mesh session.
func TestHandshakeGroups(t *testing.T) {
	t.Run("agent connection", func(t *testing.T) {
		e := newEnv(t)
		before := tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayAgent)
		beforeMesh := tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayMesh)
		a := e.dial(t, "agent-1")
		want := map[string]float64{tlsmetrics.GroupLabel(a.qc.ConnectionState().TLS.CurveID): 1}
		var added map[string]float64
		require.Eventually(t, func() bool {
			added = tlsmetricstest.Added(before, tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayAgent))
			return len(added) > 0
		}, wait, 10*time.Millisecond, "no relay_agent handshake")
		assert.Equal(t, want, added)
		assert.Empty(t, tlsmetricstest.Added(beforeMesh, tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayMesh)),
			"an agent connection is not a mesh session")
	})
	t.Run("mesh session", func(t *testing.T) {
		ca, err := vpctest.NewCA()
		require.NoError(t, err)
		e := newEnvWith(t, envOpts{id: "relay-1", ca: ca, mesh: true})
		// The member has the lower name, so only the member dials.
		f := newFakeMember(t, ca, "relay-0")
		f.ack.Store(true)
		e.r.SetMembers([]relay.MeshMember{f.member()})
		before := tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayMesh)
		beforeAgent := tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayAgent)
		qc := f.open(e)
		want := map[string]float64{tlsmetrics.GroupLabel(qc.ConnectionState().TLS.CurveID): 1}
		var added map[string]float64
		require.Eventually(t, func() bool {
			added = tlsmetricstest.Added(before, tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayMesh))
			return len(added) > 0
		}, wait, 10*time.Millisecond, "no relay_mesh handshake")
		assert.Equal(t, want, added)
		assert.Empty(t, tlsmetricstest.Added(beforeAgent, tlsmetricstest.Counts(t, tlsmetrics.ChannelRelayAgent)),
			"a mesh session is not an agent connection")
	})
}
