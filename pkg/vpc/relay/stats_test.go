// SPDX-License-Identifier: AGPL-3.0-only

package relay_test

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

func TestBuildLabel(t *testing.T) {
	cases := []struct {
		name, build, want string
	}{
		{name: "no build", want: "unknown"},
		{name: "release", build: "v0.19.2", want: "v0.19.2"},
		{name: "other characters", build: "v1.0.0 (abc), built today", want: "v1.0.0__abc___built_today"},
		{name: "long", build: strings.Repeat("a", 50), want: strings.Repeat("a", 40)},
		{name: "bytes of a character", build: "ü", want: "__"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, relay.BuildLabel(tc.build))
		})
	}
}

// TestAttachmentStatsMode checks the agent fields and the mode at each step.
func TestAttachmentStatsMode(t *testing.T) {
	e := newEnv(t)
	a := e.dial(t, "agent-a")
	h := hello(dpv1.Mode_MODE_PSP)
	h.Version.Revision = dpv1.MinRevision + 1
	h.Instance = 0x0123456789abcdef
	m, err := a.session(h)
	require.NoError(t, err)
	require.NotNil(t, m.GetWelcome(), "first message: %v", m)
	resA := a.attach()
	sockA := pspSocket(t)
	b := e.dial(t, "agent-b")
	b.open(dpv1.Mode_MODE_QUIC)
	resB := b.attach()
	sockB := pspSocket(t)

	st := e.statsOf(resA.GetAttachmentId())
	require.NotNil(t, st)
	assert.Equal(t, h.Version.Revision, st.Revision)
	assert.Equal(t, h.Instance, st.AgentInstance)
	assert.Equal(t, identity.ID{Project: project, VPC: vpcUID, Agent: "agent-a"}.String(), st.Identity)

	steps := []struct {
		name       string
		id         string
		do         func()
		doEachPoll bool
		mode       dpv1.Mode
		cause      string
	}{
		{name: "attach with no path probe", id: resA.GetAttachmentId(), do: func() {}, mode: dpv1.Mode_MODE_QUIC, cause: "no_probe"},
		{name: "path probe", id: resA.GetAttachmentId(), do: func() {
			a.probes++
			a.probe(e, sockA, a.probes)
		}, mode: dpv1.Mode_MODE_QUIC, cause: "no_rekey"},
		{name: "rekey with the path not checked", id: resA.GetAttachmentId(), do: func() { a.offerKeys(1) }, mode: dpv1.Mode_MODE_QUIC, cause: "no_rekey"},
		{name: "path check passed", id: resA.GetAttachmentId(), do: func() { a.upCheck(e, sockA) }, mode: dpv1.Mode_MODE_PSP, cause: "none"},
		{name: "path check failed", id: resA.GetAttachmentId(), do: a.downCheck(e, sockA), doEachPoll: true, mode: dpv1.Mode_MODE_QUIC, cause: "path_lost"},
		{name: "rekey after the failed check", id: resA.GetAttachmentId(), do: func() { a.toPSP(e, sockA, 2) }, mode: dpv1.Mode_MODE_QUIC, cause: "path_lost"},
		{name: "path check passed again", id: resA.GetAttachmentId(), do: func() { a.upCheck(e, sockA) }, mode: dpv1.Mode_MODE_PSP, cause: "none"},
		{name: "QUIC agent attach", id: resB.GetAttachmentId(), do: func() {}, mode: dpv1.Mode_MODE_QUIC, cause: "agent"},
		{name: "QUIC agent rekey", id: resB.GetAttachmentId(), do: func() {
			b.rxSPI = 0x2001
			b.toPSP(e, sockB, 1)
		}, mode: dpv1.Mode_MODE_QUIC, cause: "agent"},
		{name: "QUIC agent path check passed", id: resB.GetAttachmentId(), do: func() { b.upCheck(e, sockB) }, mode: dpv1.Mode_MODE_PSP, cause: "none"},
		{name: "QUIC agent path check failed", id: resB.GetAttachmentId(), do: b.downCheck(e, sockB), doEachPoll: true, mode: dpv1.Mode_MODE_QUIC, cause: "path_lost"},
	}
	for _, step := range steps {
		step.do()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			if step.doEachPoll {
				step.do()
			}
			s := e.statsOf(step.id)
			if !assert.NotNil(c, s, "step %q: no stats", step.name) {
				return
			}
			assert.Equal(c, step.mode, s.Mode, "step %q: mode", step.name)
			assert.Equal(c, step.cause, s.QUICCause.String(), "step %q: cause", step.name)
		}, wait, 10*time.Millisecond, "step %q", step.name)
	}
}

// dropConn drops and counts the packets that it reads while drop is true.
type dropConn struct {
	net.PacketConn
	drop    atomic.Bool
	dropped atomic.Int64
}

func (c *dropConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.PacketConn.ReadFrom(p)
		if err != nil || !c.drop.Load() {
			return n, from, err
		}
		c.dropped.Add(1)
	}
}

// TestAttachmentLostPackets checks the lost QUIC packets of two attachments.
func TestAttachmentLostPackets(t *testing.T) {
	e := newEnv(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	sock := &dropConn{PacketConn: udp}
	cred, err := e.ca.Credential(project, vpcUID, "agent-a", time.Hour)
	require.NoError(t, err)
	a, err := e.dialOn(t, "agent-a", cred, sock)
	require.NoError(t, err)
	a.open(dpv1.Mode_MODE_QUIC)
	resA := a.attach()
	b := e.dial(t, "agent-b")
	b.open(dpv1.Mode_MODE_QUIC)
	resB := b.attach()

	p := packet(addr(t, resB), addr(t, resA), 200)
	b.waitDelivers(a, addr(t, resB), addr(t, resA))
	// lose drops 5 or more frames to the agent, then sends frames until found returns true.
	lose := func(found func() bool) {
		dropped := sock.dropped.Load()
		sock.drop.Store(true)
		require.Eventually(t, func() bool {
			b.sendFrame(p)
			return sock.dropped.Load() >= dropped+5
		}, wait, 10*time.Millisecond, "the socket of the agent dropped no packet")
		sock.drop.Store(false)
		require.Eventually(t, func() bool {
			b.sendFrame(p)
			return found()
		}, wait, 50*time.Millisecond, "no new lost packet of the connection")
	}
	var second *dpv1.AttachResponse
	pair := func() (first, next relay.AttachmentStats) {
		for _, s := range e.r.AttachmentStats() {
			switch {
			case s.ID == resA.GetAttachmentId():
				first = s
			case second != nil && s.ID == second.GetAttachmentId():
				next = s
			}
		}
		return first, next
	}

	before := e.statsOf(resA.GetAttachmentId()).LostPackets
	var lost uint64
	lose(func() bool {
		lost = e.statsOf(resA.GetAttachmentId()).LostPackets
		return lost > before
	})
	t.Logf("The relay found %d packets lost after %d drops", lost, sock.dropped.Load())

	second, err = a.rc.Attach(t.Context(), &dpv1.AttachRequest{Vpc: vpcRef, Name: "agent-a-2"})
	require.NoError(t, err)
	first, next := pair()
	require.GreaterOrEqual(t, first.LostPackets, lost, "the count must not decrease")
	require.GreaterOrEqual(t, first.LostPackets, next.LostPackets)
	require.GreaterOrEqual(t, first.LostPackets-next.LostPackets, lost, "the second attachment counts the losses before it")
	before = next.LostPackets
	lose(func() bool {
		_, n := pair()
		return n.LostPackets > before
	})
	first2, next2 := pair()
	assert.Equal(t, first.LostPackets-next.LostPackets, first2.LostPackets-next2.LostPackets,
		"the two attachments count the same new losses")
	t.Logf("The second attachment found %d packets lost", next2.LostPackets)

	require.NoError(t, a.qc.CloseWithError(0, ""))
	ends := map[string]relay.AttachmentStats{}
	for len(ends) < 2 {
		select {
		case s := <-e.ends:
			ends[s.ID] = s
		case <-time.After(wait):
			require.FailNow(t, "no end of the attachments", "got %v", ends)
		}
	}
	firstEnd, nextEnd := ends[resA.GetAttachmentId()], ends[second.GetAttachmentId()]
	assert.GreaterOrEqual(t, firstEnd.LostPackets, first2.LostPackets, "the end stats of the first attachment")
	assert.GreaterOrEqual(t, nextEnd.LostPackets, next2.LostPackets, "the end stats of the second attachment")
	assert.Equal(t, first2.LostPackets-next2.LostPackets, firstEnd.LostPackets-nextEnd.LostPackets,
		"the end stats count the same losses after the second attach")
}
