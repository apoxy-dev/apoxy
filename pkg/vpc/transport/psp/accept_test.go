// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/peerconn"
)

// TestAccepts checks the destinations that a binding takes: its sources and its exported networks,
// only for global unicast addresses.
func TestAccepts(t *testing.T) {
	_, b := newPair(t)
	require.NoError(t, b.l.AddSource(ownB[0]))
	// A source and an export that hold loopback and unspecified addresses do not let them pass.
	require.NoError(t, b.l.AddSource(netip.MustParsePrefix("127.0.0.0/8")))
	// The relay accepts link-local and multicast routes. An IPv4 export does not let raw IPv4 pass.
	b.b.SetExported([]netip.Prefix{netip.MustParsePrefix("fd00:7::/64"), netip.MustParsePrefix("fe80::/64"),
		netip.MustParsePrefix("ff02::/16"), netip.MustParsePrefix("10.9.0.0/16"), netip.MustParsePrefix("::/127")})
	cases := []struct {
		name string
		dst  string
		want bool
	}{
		{"own address", "fd00:b::1", true},
		{"other address in the own /96", "fd00:b::5:6", true},
		{"4-in-6 address in the own /96", "fd00:b::a01:203", true},
		{"exported network", "fd00:7::5", true},
		{"IPv4 with an own IPv4 source", "10.0.0.2", true},
		{"other agent", stranger.String(), false},
		{"host network that is not exported", "fd00:8::1", false},
		{"loopback inside an exported network", "::1", false},
		{"link-local inside an exported network", "fe80::1", false},
		{"multicast inside an exported network", "ff02::1", false},
		{"IPv4-mapped loopback", "::ffff:127.0.0.1", false},
		{"IPv4-mapped own IPv4 address", "::ffff:10.0.0.2", false},
		{"unspecified inside an exported network", "::", false},
		{"IPv4 with no own IPv4 source", "10.8.0.1", false},
		{"IPv4 in an exported IPv4 network", "10.9.9.9", false},
		{"IPv4 loopback inside an own source", "127.0.0.1", false},
		{"IPv4 broadcast", "255.255.255.255", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, b.b.Accepts(netip.MustParseAddr(tc.dst)))
		})
	}
}

// stranger is an address of another agent, which the tests do not export.
var stranger = netip.MustParseAddr("fd00:d::1")

// rxPath is the way that a packet comes to the binding.
type rxPath string

const (
	pathRelay  rxPath = "relay"
	pathDirect rxPath = "direct"
	pathQUIC   rxPath = "quic"
)

// deniedMetric reads the destination drops of path from the metrics registry.
func deniedMetric(t *testing.T, path rxPath) float64 {
	t.Helper()
	mfs, err := metrics.Registry.Gather()
	require.NoError(t, err)
	for _, mf := range mfs {
		if mf.GetName() != "apoxy_vpc_agent_dropped_packets_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			l := map[string]string{}
			for _, lp := range m.GetLabel() {
				l[lp.GetName()] = lp.GetValue()
			}
			if l["reason"] == "destination" && l["path"] == string(path) {
				return m.GetCounter().GetValue()
			}
		}
	}
	return 0
}

// sendOn sends pkt from a to b on path: a PSP packet of the relay peer or the direct peer, or a
// data frame of the relay session of b.
func sendOn(t *testing.T, a, b *dnode, path rxPath, pkt []byte) {
	t.Helper()
	switch path {
	case pathRelay:
		require.NoError(t, a.b.SendVia(a.peer, pkt, netip.AddrPort{}))
	case pathDirect:
		require.NoError(t, a.b.SendVia(a.direct, pkt, netip.AddrPort{}))
	case pathQUIC:
		b.l.HandleData(peerconn.EncodeData(nil, testVNI, pkt))
		b.l.BatchEnd()
	}
}

// TestDestinationCheck sends packets to b on each path, to each driver. b takes the packets to its
// own /96 and its exported network, and drops the others before the replay window.
func TestDestinationCheck(t *testing.T) {
	from := base(ownA[0])
	dsts := []struct {
		name string
		dst  netip.Addr
		pass bool
	}{
		{"own address", base(ownB[0]), true},
		{"4-in-6 address in the own /96", netip.MustParseAddr("fd00:b::a01:203"), true},
		{"exported network", netip.MustParseAddr("fd00:9::5"), true},
		{"other agent", stranger, false},
		{"link-local", netip.MustParseAddr("fe80::1"), false},
		// The driver gets this packet after the refused ones, in order with one inject worker.
		{"own address after the refused packets", base(ownB[0]), true},
	}
	for _, path := range []rxPath{pathRelay, pathDirect, pathQUIC} {
		for _, kind := range rxKinds {
			t.Run(string(path)+"/"+string(kind), func(t *testing.T) {
				a, b := newDirect(t, directNone, 0)
				direct(t, a, b)
				b.b.SetExported([]netip.Prefix{netip.MustParsePrefix("fd00:9::/64"), netip.MustParsePrefix("fe80::/64")})
				_, sink := useDriverWith(t, b.node, kind, 1)
				var want [][]byte
				for i, d := range dsts {
					pkt := udp6(from, d.dst, uint16(1+i), 2)
					before, metric := b.b.Stats(), deniedMetric(t, path)
					sendOn(t, a, b, path, pkt)
					waitRx(t, b, before, 1)
					st := Stats{RxDrops: 1, RxDenied: 1}
					if d.pass {
						st = Stats{RxPackets: 1}
						want = append(want, pkt)
					}
					assert.Equal(t, st, sub(b.b.Stats(), before), d.name)
					// The worker counts RxDenied before the metric.
					assert.Eventually(t, func() bool { return deniedMetric(t, path)-metric == float64(st.RxDenied) },
						5*time.Second, time.Millisecond, "%s: the metric", d.name)
				}
				assert.Eventually(t, func() bool { return len(sink.packets()) >= len(want) }, 5*time.Second, time.Millisecond)
				assert.Equal(t, want, sink.packets(), "the packets that the driver got")
			})
		}
	}
}

// TestDeniedAfterRemoval opens a packet to a refused destination, then removes its SA or its peer
// before the check. The packet drops for its SA, with no destination drop.
func TestDeniedAfterRemoval(t *testing.T) {
	cases := []struct {
		name   string
		remove func(b *node)
	}{
		{"SA revoked, peer still in the SPI table", func(b *node) {
			b.b.mu.Lock()
			defer b.b.mu.Unlock()
			b.peer.rx.Revoke()
		}},
		{"peer removed", func(b *node) { b.b.RemovePeer(b.peer) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newPair(t)
			offer(t, time.Now(), a, b)
			require.NoError(t, a.b.AddRoute(netip.PrefixFrom(stranger, 128), a.peer))
			pkt := seal(a, udp6(a.v6, stranger, 1, 2))
			require.NotNil(t, pkt)
			inner, o, err := b.b.rxq.Open(pkt[addrLen:])
			require.NoError(t, err)
			tc.remove(b)
			before, metric := b.b.Stats(), deniedMetric(t, pathRelay)
			assert.True(t, b.b.denied(inner, o, nil))
			assert.Equal(t, Stats{RxDrops: 1}, sub(b.b.Stats(), before))
			assert.Equal(t, metric, deniedMetric(t, pathRelay))
		})
	}
}

// TestDestinationChange keeps one SA or one relay session of b, and changes the destinations that
// b takes. The next packet on the same SA or session drops, also a channel packet to the own list.
func TestDestinationChange(t *testing.T) {
	second := base(ownB[1])
	cases := []struct {
		name   string
		dst    netip.Addr
		change func(b *dnode, l2 *Link)
		take   bool // The take-out gets the packet before the change: the own list has dst.
	}{
		{"source removed", second, func(_ *dnode, l2 *Link) { l2.RemoveSource(ownB[1]) }, true},
		{"link removed", second, func(b *dnode, l2 *Link) { b.b.RemoveLink(l2) }, true},
		{"exported network removed", netip.MustParseAddr("fd00:9::5"), func(b *dnode, _ *Link) { b.b.SetExported(nil) }, false},
	}
	for _, kind := range []directRx{directNoPipe, directWorkers} {
		for _, path := range []rxPath{pathDirect, pathQUIC} {
			for _, tc := range cases {
				t.Run(kind.String()+"/"+string(path)+"/"+tc.name, func(t *testing.T) {
					a, b := newDirect(t, kind, 0)
					direct(t, a, b)
					// The second session of b has its own link, as in the agent.
					b.l.RemoveSource(ownB[1])
					l2, err := b.b.AddLink()
					require.NoError(t, err)
					require.NoError(t, l2.AddSource(ownB[1]))
					b.b.SetExported([]netip.Prefix{netip.MustParsePrefix("fd00:9::/64")})
					// A channel packet: the take-out gets it while the destination is in the own list.
					pkt := udp6(base(ownA[0]), tc.dst, ChannelPort, ChannelPort)
					for i, want := range []Stats{{RxPackets: 1}, {RxDrops: 1, RxDenied: 1}} {
						if i == 1 {
							tc.change(b, l2)
						}
						before, count := b.b.Stats(), rxCount(b.direct)
						sendOn(t, a, b, path, pkt)
						waitRx(t, b, before, 1)
						assert.Equal(t, want, sub(b.b.Stats(), before))
						if path == pathDirect && want.RxPackets == 1 {
							count++
						}
						assert.Equal(t, count, rxCount(b.direct), "the replay window of the same SA")
						if tc.take && i == 0 {
							assert.Equal(t, pkt, takeOne(t, b).pkt)
						}
						noTake(t, b)
					}
				})
			}
		}
	}
}

// TestDeniedBatch gives b one read with refused, failed and permitted packets, and checks the
// counters, the driver and the take-out after the whole read.
func TestDeniedBatch(t *testing.T) {
	from := base(ownA[0])
	for _, kind := range rxKinds {
		t.Run(string(kind), func(t *testing.T) {
			a, b := newDirect(t, directNone, 0)
			_, sink := useDriverWith(t, b.node, kind, 1)
			data := udp6(from, base(ownB[0]), 5, 6)
			ch := udp6(from, base(ownB[0]), ChannelPort, ChannelPort)
			bad := seal(a.node, udp6(from, base(ownB[0]), 7, 8))
			require.NotNil(t, bad)
			bad[len(bad)-1] ^= 1 // The open fails.
			batch := [][]byte{seal(a.node, udp6(from, stranger, 1, 2)), seal(a.node, data), bad,
				seal(a.node, udp6(from, stranger, 3, 4)), seal(a.node, ch)}
			before := b.b.Stats()
			for _, phy := range batch {
				require.NotNil(t, phy)
				b.b.demux.Handle(phy[addrLen:], peerUDP(b.b))
			}
			b.b.demux.BatchEnd()
			waitRx(t, b, before, uint64(len(batch)))
			assert.Equal(t, Stats{RxPackets: 2, RxDrops: 3, RxDenied: 2, RxAuth: 1}, sub(b.b.Stats(), before))
			assert.Equal(t, ch, takeOne(t, b).pkt)
			noTake(t, b)
			assert.Eventually(t, func() bool { return len(sink.packets()) >= 1 }, 5*time.Second, time.Millisecond)
			assert.Equal(t, [][]byte{data}, sink.packets(), "the packets that the driver got")
		})
	}
}

// TestDeniedReplay gives b a refused PSP packet, then the same packet after b exports its
// destination. The refused packet did not move the replay window, so the copy passes once.
func TestDeniedReplay(t *testing.T) {
	for _, kind := range []directRx{directNoPipe, directConsume, directWorkers} {
		t.Run(kind.String(), func(t *testing.T) {
			a, b := newDirect(t, kind, 0)
			phy := seal(a.node, udp6(a.v6, stranger, 1, 2))
			require.NotNil(t, phy)
			steps := []struct {
				name   string
				export []netip.Prefix
				want   Stats
			}{
				{"refused", nil, Stats{RxDrops: 1, RxDenied: 1}},
				{"exported", []netip.Prefix{netip.PrefixFrom(stranger, 64).Masked()}, Stats{RxPackets: 1}},
				{"replay", []netip.Prefix{netip.PrefixFrom(stranger, 64).Masked()}, Stats{RxDrops: 1}},
			}
			for _, st := range steps {
				b.b.SetExported(st.export)
				before := b.b.Stats()
				// Open works in place, so each step gives a new copy of the PSP packet.
				b.b.demux.Handle(bytes.Clone(phy[addrLen:]), peerUDP(b.b))
				b.b.demux.BatchEnd()
				waitRx(t, b, before, 1)
				assert.Equal(t, st.want, sub(b.b.Stats(), before), st.name)
			}
		})
	}
}
