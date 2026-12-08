// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

func subDirect(x, y DirectStats) DirectStats {
	return DirectStats{x.SentPackets - y.SentPackets, x.SentBytes - y.SentBytes, x.ReceivedPackets - y.ReceivedPackets, x.ReceivedBytes - y.ReceivedBytes}
}

// TestDirectStats checks the direct path counts of each link for each kind of packet.
func TestDirectStats(t *testing.T) {
	for _, kind := range []directRx{directNoPipe, directConsume, directWorkers} {
		t.Run(kind.String(), func(t *testing.T) {
			a, b := newDirect(t, kind, 0)
			secondLink(t, a)
			a.b.mu.Lock()
			l1, l2 := a.l, a.b.links[1]
			a.b.mu.Unlock()
			a.b.SetDefault(l2)
			direct(t, a, b)
			routes := append(slices.Clone(a.own), netip.PrefixFrom(advertised, 64).Masked())
			require.NoError(t, b.b.SetDirect(b.direct, a.own, routes))

			cases := []struct {
				name           string
				from, to       *dnode
				pkt            []byte
				txLink, rxLink *Link
				take, replay   bool
			}{
				{name: "first session of a to b", from: a, to: b, pkt: udp6(base(ownA[0]), base(ownB[0]), 1, 2), txLink: l1, rxLink: b.l},
				{name: "b to the second session of a", from: b, to: a, pkt: udp6(base(ownB[1]), base(ownA[1]), 1, 2), txLink: b.l, rxLink: l2},
				{name: "b to the default link of a", from: b, to: a, pkt: udp6(base(ownB[0]), advertised, 1, 2), txLink: b.l, rxLink: l2},
				{name: "channel packet", from: a, to: b, pkt: channelPkt(ownA[0], ownB[0]), take: true},
				{name: "relay route", from: a, to: b, pkt: udp6(base(ownA[0]), elsewhere, 1, 2)},
				{name: "replay and auth drops", from: a, to: b, pkt: udp6(base(ownA[0]), base(ownB[0]), 3, 4), txLink: l1, rxLink: b.l, replay: true},
			}
			links := []*Link{l1, l2, b.l}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					before := make([]DirectStats, len(links))
					for i, l := range links {
						before[i] = l.DirectStats()
					}
					rx := tc.to.b.Stats()
					nGot := len(driverPkts(tc.to))
					if tc.replay {
						f := seal(tc.from.node, tc.pkt)
						require.NotNil(t, f)
						frame := bytes.Clone(f[addrLen:])
						replay, bad := bytes.Clone(frame), bytes.Clone(frame)
						bad[len(bad)-1] ^= 1
						for _, p := range [][]byte{frame, replay, bad} {
							tc.to.b.demux.Handle(p, net.UDPAddrFromAddrPort(addrOf(tc.from.tr)))
						}
						tc.to.b.demux.BatchEnd()
						waitRx(t, tc.to, rx, 3)
						st := sub(tc.to.b.Stats(), rx)
						assert.Equal(t, [3]uint64{1, 2, 1}, [3]uint64{st.RxPackets, st.RxDrops, st.RxAuth})
					} else {
						n, err := tc.from.b.Send([][]byte{tc.pkt})
						require.NoError(t, err)
						require.Equal(t, 1, n)
						waitRx(t, tc.to, rx, 1)
					}
					if tc.take {
						takeOne(t, tc.to)
					} else {
						require.Eventually(t, func() bool { return len(driverPkts(tc.to)) > nGot }, 5*time.Second, time.Millisecond)
						noTake(t, tc.to)
					}
					size := uint64(len(tc.pkt))
					for i, l := range links {
						var want DirectStats
						if l == tc.txLink {
							want.SentPackets, want.SentBytes = 1, size
						}
						if l == tc.rxLink {
							want.ReceivedPackets, want.ReceivedBytes = 1, size
						}
						assert.Equal(t, want, subDirect(l.DirectStats(), before[i]), "link %d", i)
					}
				})
			}
		})
	}
	t.Run("TCP segments", func(t *testing.T) {
		a, b := newDirect(t, directNone, 0)
		direct(t, a, b)
		for _, n := range []*dnode{a, b} {
			require.True(t, n.b.RemoveRoute(netip.MustParsePrefix("::/0"), n.peer))
		}
		a.v6, b.v6 = base(ownA[0]), base(ownB[0])
		sa, sb := startNetstack(t, a.node, testWindow), startNetstack(t, b.node, testWindow)
		echo(t, sb, b.v6, 8000)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c, err := gonet.DialContextTCP(ctx, sa, fullAddr(b.v6, 8000), protoOf(b.v6))
		require.NoError(t, err)
		defer c.Close()
		data := make([]byte, testData)
		_, _ = rand.Read(data)
		go func() { _, _ = c.Write(data) }()
		_, err = io.ReadFull(c, make([]byte, len(data)))
		require.NoError(t, err)
		assert.GreaterOrEqual(t, a.l.DirectStats().SentPackets, uint64(testData/b.b.mtu), "packets that a sent")
		assert.GreaterOrEqual(t, b.l.DirectStats().ReceivedBytes, uint64(testData), "bytes that b got")
		assert.Less(t, sa.NICInfo()[1].Stats.Tx.Packets.Value(), a.b.Stats().TxPackets, "TCP used GSO")
	})
}
