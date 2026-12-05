// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/keys"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	"github.com/apoxy-dev/softpsp/vtep/netstack"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/apoxy-dev/apoxy/pkg/vpc/p2p"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/peerconn"
)

// The largest PSP packet of an agent must fit in one quic-go read of 1452 B. A relay
// sends it to another relay with no change.
func TestMaxMTU(t *testing.T) {
	assert.Equal(t, 1412, MaxMTU)
	assert.Equal(t, 1452, MaxMTU+pspwire.Overhead)
}

func TestNew(t *testing.T) {
	dm, used := &Demux{}, &Demux{}
	tr := demuxTransport(t, dm)
	b, err := New(Config{Transport: tr, Demux: used})
	require.NoError(t, err)
	defer b.Close()
	cases := []struct {
		name             string
		cfg              Config
		wantMTU, wantDev int // Zero means New fails.
	}{
		{"default MTU", Config{Transport: tr, Demux: dm, VNI: 1}, DefaultMTU, DefaultMTU},
		{"largest MTU", Config{Transport: tr, Demux: dm, VNI: pspwire.MaxVNI, MTU: MaxMTU}, MaxMTU, MaxMTU},
		{"smaller device MTU", Config{Transport: tr, Demux: dm, MTU: 1360, DeviceMTU: DefaultMTU}, 1360, DefaultMTU},
		{"no transport", Config{Demux: dm, VNI: 1}, 0, 0},
		{"no demux", Config{Transport: tr, VNI: 1}, 0, 0},
		{"transport has no handler", Config{Transport: newTransport(t, nil), Demux: dm}, 0, 0},
		{"transport has no batch end", Config{Transport: newTransport(t, dm.Handle), Demux: dm}, 0, 0},
		{"demux has a binding", Config{Transport: tr, Demux: used}, 0, 0},
		{"VNI too large", Config{Transport: tr, Demux: dm, VNI: pspwire.MaxVNI + 1}, 0, 0},
		{"MTU too large", Config{Transport: tr, Demux: dm, MTU: MaxMTU + 1}, 0, 0},
		{"negative MTU", Config{Transport: tr, Demux: dm, MTU: -1}, 0, 0},
		{"device MTU above MTU", Config{Transport: tr, Demux: dm, DeviceMTU: DefaultMTU + 1}, 0, 0},
		{"negative device MTU", Config{Transport: tr, Demux: dm, DeviceMTU: -1}, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := New(tc.cfg)
			if tc.wantMTU == 0 {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantMTU, b.mtu)
			assert.Equal(t, tc.wantDev, b.DeviceMTU())
			require.NoError(t, b.Close())
		})
	}
}

// xfer sends pkt from one node to the other through the engines, as the
// driver does, and returns the inner packet that arrived.
func xfer(t *testing.T, from *node, pkt []byte) []byte {
	t.Helper()
	phy := seal(from, pkt)
	if phy == nil {
		return nil
	}
	dst := netip.AddrPortFrom(netip.AddrFrom16([16]byte(phy[:16])).Unmap(), binary.BigEndian.Uint16(phy[16:laneOff]))
	require.Equal(t, from.peer.Addr(), dst)
	return open(from.other.b, phy[addrLen:])
}

func TestDatapath(t *testing.T) {
	a, b := newPair(t)
	offer(t, time.Now(), a, b)
	spoof := netip.MustParseAddr("10.0.0.77")
	far := netip.MustParseAddr("10.9.9.9")
	cases := []struct {
		name string
		pkt  []byte
		want Stats // Counter changes on a, then b.
	}{
		{"IPv4", packet(a.v4, b.v4, 17, 1, 2, 1000), Stats{RxPackets: 1}},
		{"IPv6", packet(a.v6, b.v6, 6, 1, 2, 1000), Stats{RxPackets: 1}},
		{"MTU-size packet", packet(a.v4, b.v4, 17, 1, 2, DefaultMTU), Stats{RxPackets: 1}},
		{"no route", packet(a.v4, far, 17, 1, 2, 100), Stats{TxNoRoute: 1}},
		{"too large", packet(a.v4, b.v4, 17, 1, 2, DefaultMTU+1), Stats{TxDrops: 1}},
		{"not IP", make([]byte, 100), Stats{TxDrops: 1}},
		{"source not routed to the sender", packet(spoof, b.v4, 17, 1, 2, 100), Stats{RxDrops: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := add(a.b.Stats(), b.b.Stats())
			got := xfer(t, a, tc.pkt)
			assert.Equal(t, tc.want, sub(add(a.b.Stats(), b.b.Stats()), before))
			if tc.want.RxPackets == 1 {
				assert.Equal(t, tc.pkt, got)
			} else {
				assert.Empty(t, got)
			}
		})
	}
}

func add(x, y Stats) Stats {
	return Stats{x.RxPackets + y.RxPackets, x.RxDrops + y.RxDrops, x.RxDenied + y.RxDenied, x.RxNoDriver + y.RxNoDriver, x.RxOther + y.RxOther,
		x.TxPackets + y.TxPackets, x.TxNoRoute + y.TxNoRoute, x.TxDrops + y.TxDrops, x.TxLimitDrops + y.TxLimitDrops,
		x.TxTooBig + y.TxTooBig, x.RxMalformed + y.RxMalformed, x.RxUnknownSPI + y.RxUnknownSPI,
		x.RxOpenLimit + y.RxOpenLimit, x.RxAuth + y.RxAuth}
}

func sub(x, y Stats) Stats {
	return Stats{x.RxPackets - y.RxPackets, x.RxDrops - y.RxDrops, x.RxDenied - y.RxDenied, x.RxNoDriver - y.RxNoDriver, x.RxOther - y.RxOther,
		x.TxPackets - y.TxPackets, x.TxNoRoute - y.TxNoRoute, x.TxDrops - y.TxDrops, x.TxLimitDrops - y.TxLimitDrops,
		x.TxTooBig - y.TxTooBig, x.RxMalformed - y.RxMalformed, x.RxUnknownSPI - y.RxUnknownSPI,
		x.RxOpenLimit - y.RxOpenLimit, x.RxAuth - y.RxAuth}
}

// TestReceive gives packets to the receive path. It opens them in place and
// gives the inner packet to the driver.
func TestReceive(t *testing.T) {
	a, b := newPair(t)
	offer(t, time.Now(), a, b)
	pkt := packet(a.v4, b.v4, 17, 1, 2, 500)
	cases := []struct {
		name    string
		pkt     []byte
		drv     *capture // Nil means no driver.
		want    Stats
		deliver bool
	}{
		{"PSP", seal(a, pkt)[addrLen:], &capture{}, Stats{RxPackets: 1}, true},
		{"no driver", seal(a, pkt)[addrLen:], nil, Stats{RxNoDriver: 1}, false},
		{"driver drops", seal(a, pkt)[addrLen:], &capture{fail: true}, Stats{RxDrops: 1}, false},
		{"bad header", append([]byte{pspwire.NextHdrV4, 1}, make([]byte, 100)...), &capture{}, Stats{RxDrops: 1, RxMalformed: 1}, false},
		{"unknown SA", unknownSA(seal(a, pkt)[addrLen:]), &capture{}, Stats{RxDrops: 1, RxUnknownSPI: 1}, false},
		{"PSP in IPv6", []byte{pspwire.NextHdrV6, 1}, &capture{}, Stats{RxDrops: 1, RxMalformed: 1}, false},
		{"probe", []byte{0x02, 1}, &capture{}, Stats{RxOther: 1}, false},
		{"empty", nil, &capture{}, Stats{RxOther: 1}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.drv != nil {
				d := fakeDriver(b.b, tc.drv.deliver)
				b.b.drv.Store(d)
				defer b.b.drv.Store(nil)
			}
			before := b.b.Stats()
			b.b.demux.Handle(tc.pkt, peerUDP(b.b))
			assert.Equal(t, tc.want, sub(b.b.Stats(), before))
			if tc.deliver {
				assert.Equal(t, [][]byte{pkt}, tc.drv.got)
			} else if tc.drv != nil {
				assert.Empty(t, tc.drv.got)
			}
		})
	}

	// A closed binding leaves the demux.
	require.NoError(t, b.b.Close())
	before := b.b.Stats()
	b.b.demux.Handle(seal(a, pkt)[addrLen:], peerUDP(b.b))
	assert.Equal(t, before, b.b.Stats())
}

func TestDemux(t *testing.T) {
	a, b := newPair(t)
	offer(t, time.Now(), a, b)
	c := &capture{}
	b.b.drv.Store(fakeDriver(b.b, c.deliver))
	var probes [][]byte
	cases := []struct {
		name      string
		probe     bool // The demux has a Probe function.
		pkt       []byte
		wantProbe bool
		want      Stats
	}{
		{"probe", true, []byte{p2p.TypeProbe, 1}, true, Stats{}},
		{"PSP", true, seal(a, packet(a.v4, b.v4, 17, 1, 2, 100))[addrLen:], false, Stats{RxPackets: 1}},
		{"other", true, []byte{0x01, 1}, false, Stats{RxOther: 1}},
		{"probe with no Probe function", false, []byte{p2p.TypeProbe, 1}, false, Stats{RxOther: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probes = nil
			b.b.demux.Probe = nil
			if tc.probe {
				b.b.demux.Probe = func(pkt []byte, _ net.Addr) { probes = append(probes, pkt) }
			}
			before := b.b.Stats()
			b.b.demux.Handle(tc.pkt, peerUDP(b.b))
			assert.Equal(t, tc.want, sub(b.b.Stats(), before))
			if tc.wantProbe {
				assert.Equal(t, [][]byte{tc.pkt}, probes)
			} else {
				assert.Empty(t, probes)
			}
		})
	}
}

// tcpSyn returns an IPv4 TCP packet with flags and an MSS option, with a valid checksum.
func tcpSyn(src, dst netip.Addr, flags header.TCPFlags, mss uint16) []byte {
	opts := []byte{2, 4, byte(mss >> 8), byte(mss)}
	pkt := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize+len(opts))
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4(src.As4()), DstAddr: tcpip.AddrFrom4(dst.As4()),
	})
	tcp := header.TCP(pkt[header.IPv4MinimumSize:])
	tcp.Encode(&header.TCPFields{SrcPort: 1, DstPort: 2, DataOffset: uint8(len(tcp)), Flags: flags, WindowSize: 1000})
	copy(tcp.Options(), opts)
	x := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tcp)))
	tcp.SetChecksum(^tcp.CalculateChecksum(x))
	return pkt
}

// xferQUIC sends pkt from one node to the other as a QUIC data frame, and returns the inner
// packet that arrived.
func xferQUIC(t *testing.T, from *node, pkt []byte) []byte {
	t.Helper()
	f := seal(from, pkt)
	require.NotNil(t, f)
	require.Zero(t, binary.BigEndian.Uint16(f[16:laneOff]), "not a data frame")
	to := from.other.b
	c := &capture{}
	to.drv.Store(fakeDriver(to, c.deliver))
	defer to.drv.Store(nil)
	from.other.l.HandleData(f[addrLen:])
	from.other.l.BatchEnd()
	if len(c.got) == 0 {
		return nil
	}
	return c.got[0]
}

// TestClampMSS sends TCP SYN packets from a to b. The clamp of a lowers the MSS when a
// sends, and the clamp of b when b receives. The QUIC path also clamps to QUICMTU.
func TestClampMSS(t *testing.T) {
	syn, synAck := header.TCPFlagSyn, header.TCPFlagSyn|header.TCPFlagAck
	cases := []struct {
		name           string
		mtu            int
		clampA, clampB int  // SetClampMTU of a and b.
		quicA, quicB   bool // UseQUIC of a and b.
		flags          header.TCPFlags
		mss, wantMSS   uint16
	}{
		{"no clamp", MaxMTU, 0, 0, false, false, syn, 1360, 1360},
		{"send clamp", MaxMTU, 1280, 0, false, false, syn, 1360, 1240},
		{"receive clamp", MaxMTU, 0, 1280, false, false, synAck, 1360, 1240},
		{"lower of two", MaxMTU, 1300, 1280, false, false, syn, 1360, 1240},
		{"mss below clamp", MaxMTU, 1280, 0, false, false, syn, 1000, 1000},
		{"clamp at device MTU", MaxMTU, MaxMTU, MaxMTU, false, false, syn, 1360, 1360},
		{"no SYN", MaxMTU, 1280, 1280, false, false, header.TCPFlagAck, 1360, 1360},
		{"QUIC send", MaxMTU, 0, 0, true, false, syn, 1360, QUICMTU - 40},
		{"QUIC receive", MaxMTU, 0, 0, false, true, synAck, 1360, QUICMTU - 40},
		{"QUIC with a lower clamp", MaxMTU, 1280, 0, true, false, syn, 1360, 1240},
		{"QUIC with a higher clamp", MaxMTU, 1340, 0, true, false, syn, 1332, QUICMTU - 40},
		{"QUIC at the default MTU", DefaultMTU, 0, 0, true, true, syn, 1240, 1240},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := newPairMTU(t, tc.mtu)
			offer(t, time.Now(), a, b)
			a.b.SetClampMTU(tc.clampA)
			b.b.SetClampMTU(tc.clampB)
			for _, x := range []struct {
				n  *node
				on bool
			}{{a, tc.quicA}, {b, tc.quicB}} {
				if x.on {
					require.NoError(t, x.n.peer.UseQUIC(&peerconn.Conn{}))
				}
			}
			pkt := tcpSyn(a.v4, b.v4, tc.flags, tc.mss)
			var got []byte
			if tc.quicA {
				got = xferQUIC(t, a, pkt)
			} else {
				got = xfer(t, a, pkt)
			}
			require.NotEmpty(t, got)
			assert.Equal(t, tcpSyn(a.v4, b.v4, tc.flags, tc.wantMSS), got)
			tcp := header.TCP(got[header.IPv4MinimumSize:])
			assert.True(t, tcp.IsChecksumValid(tcpip.AddrFrom4(a.v4.As4()), tcpip.AddrFrom4(b.v4.As4()), 0, 0))
		})
	}
}

func TestSetClampMTU(t *testing.T) {
	a, _ := newPairMTU(t, MaxMTU)
	steps := []struct{ set, want, wantOld int }{
		{1280, 1280, 0},
		{1300, 1300, 1280},
		{1000, DefaultMTU, 1300},
		{MaxMTU, 0, DefaultMTU},
		{1300, 1300, 0},
		{0, 0, 1300},
	}
	for _, s := range steps {
		assert.Equal(t, s.wantOld, a.b.SetClampMTU(s.set), "set %d", s.set)
		assert.Equal(t, s.want, a.b.ClampMTU(), "set %d", s.set)
	}
}

func TestRemovePeer(t *testing.T) {
	a, b := newPair(t)
	now := time.Now()
	pkt := packet(a.v4, b.v4, 17, 1, 2, 100)
	require.Empty(t, xfer(t, a, pkt), "no SA before the offer")
	offer(t, now, a, b)
	require.Equal(t, pkt, xfer(t, a, pkt))

	// b removes its peer for a: its receive SAs go at once.
	revoke := b.b.RemovePeer(b.peer)
	assert.Equal(t, keys.OpRevoke, revoke.Op)
	assert.Len(t, revoke.SPIs, 1)
	assert.Empty(t, xfer(t, a, pkt))
	assert.Equal(t, uint64(1), b.b.Stats().RxDrops)
	// a applies the revoke and has no SA to b.
	require.NoError(t, give(a, revoke, now))
	assert.Empty(t, xfer(t, a, pkt))
	assert.Equal(t, uint64(2), a.b.Stats().TxNoRoute, "one before the offer, one now")
	// b has no route to a.
	assert.Empty(t, xfer(t, b, packet(b.v4, a.v4, 17, 1, 2, 100)))
	assert.Equal(t, uint64(1), b.b.Stats().TxNoRoute)

	_, err := b.peer.Offer(now)
	assert.ErrorIs(t, err, ErrClosed)
	_, err = b.peer.Refused(nil, now)
	assert.ErrorIs(t, err, ErrClosed)
	_, err = b.peer.Apply(keys.Request{Op: keys.OpRevoke}, now)
	assert.ErrorIs(t, err, ErrClosed)
	assert.ErrorIs(t, b.b.AddRoute(netip.MustParsePrefix("10.0.0.1/32"), b.peer), ErrClosed)
	assert.Equal(t, keys.Request{Op: keys.OpRevoke}, b.b.RemovePeer(b.peer), "a second remove does nothing")
}

func TestRoutes(t *testing.T) {
	a, b := newPair(t)
	p2, err := a.l.AddRelay(addrOf(b.tr))
	require.NoError(t, err)
	pfx := netip.MustParsePrefix("10.1.0.0/24")
	steps := []struct {
		name string
		do   func() error
		want error // For bool results, ErrRouteTaken stands for false.
	}{
		{"add", func() error { return a.b.AddRoute(netip.MustParsePrefix("10.1.0.9/24"), a.peer) }, nil},
		{"add again", func() error { return a.b.AddRoute(pfx, a.peer) }, nil},
		{"add for another peer", func() error { return a.b.AddRoute(pfx, p2) }, engine.ErrRouteTaken},
		{"remove for another peer", func() error { return removed(a.b.RemoveRoute(pfx, p2)) }, engine.ErrRouteTaken},
		{"remove unmasked", func() error { return removed(a.b.RemoveRoute(netip.MustParsePrefix("10.1.0.1/24"), a.peer)) }, nil},
		{"remove again", func() error { return removed(a.b.RemoveRoute(pfx, a.peer)) }, engine.ErrRouteTaken},
		{"add for the other peer", func() error { return a.b.AddRoute(pfx, p2) }, nil},
	}
	for _, s := range steps {
		assert.ErrorIs(t, s.do(), s.want, s.name)
	}
	assert.Equal(t, []netip.Prefix{netip.PrefixFrom(b.v4, 32), netip.PrefixFrom(b.v6, 128)}, a.peer.routes)
	assert.Equal(t, []netip.Prefix{pfx}, p2.routes)
	// RemovePeer removes the routes of the peer.
	a.b.RemovePeer(p2)
	assert.Equal(t, 2, a.l.routes.Len())
}

func removed(ok bool) error {
	if !ok {
		return engine.ErrRouteTaken
	}
	return nil
}

// TestLanes gives the peer 4 lanes from a receiver with 4 queues.
func TestLanes(t *testing.T) {
	a, b := newPair(t)
	tab, err := engine.NewRxTable(engine.RxConfig{Queues: 4})
	require.NoError(t, err)
	r, err := keys.NewReceiver(tab, keys.ReceiverConfig{Version: pspwire.AESGCM128})
	require.NoError(t, err)
	rp, err := r.NewPeer(keys.PeerConfig{VNI: testVNI, MTU: DefaultMTU, Lanes: 4, Sources: func(netip.Addr) bool { return true }})
	require.NoError(t, err)
	now := time.Now()
	req, err := rp.Offer(now)
	require.NoError(t, err)
	require.NoError(t, give(a, req, now))
	lane := map[uint32]int{}
	for _, sa := range req.SAs {
		lane[sa.SPI] = sa.Lane
	}

	flows := func() map[int]int {
		used := map[int]int{}
		for port := range uint16(256) {
			pkt := packet(a.v4, b.v4, 6, port, 443, 100)
			sa, l := a.peer.txSA(pkt)
			require.NotNil(t, sa)
			require.Equal(t, lane[sa.SPI()], l, "lane of the SA")
			again, _ := a.peer.txSA(pkt)
			require.Equal(t, sa, again, "one flow uses one lane")
			used[l]++
		}
		return used
	}
	assert.Len(t, flows(), 4)
	assert.Equal(t, int32(4), a.peer.lanes.Load())
	for l := range byte(keys.MaxLanes) {
		assert.Equal(t, l > 0 && l < 4, a.b.laneConn(l) != nil, "socket of lane %d", l)
	}
	assert.Len(t, a.b.LaneConns(), 3)

	// The flows of a lane with no SA use another lane.
	revoke := func(l int) {
		_, err := a.peer.Apply(keys.Request{Op: keys.OpRevoke, SPIs: []uint32{req.SAs[l].SPI}}, now)
		require.NoError(t, err)
	}
	revoke(1)
	used := flows()
	assert.Len(t, used, 3)
	assert.Zero(t, used[1])
	assert.Equal(t, int32(4), a.peer.lanes.Load())
	revoke(3)
	assert.Len(t, flows(), 2)
	assert.Equal(t, int32(3), a.peer.lanes.Load())

	// An SA must have the VNI of the binding.
	other := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: 5, Key: make([]byte, 16), VNI: testVNI + 1, ExpiresIn: time.Minute}}}
	_, err = a.peer.Apply(other, now)
	assert.ErrorContains(t, err, "VNI")
}

func TestOpenLanes(t *testing.T) {
	cases := []struct {
		name string
		n    int
		want int
	}{
		{"one lane", 1, 0},
		{"4 lanes", 4, 3},
		{"all lanes", keys.MaxLanes, keys.MaxLanes - 1},
		{"above the most lanes", keys.MaxLanes + 4, keys.MaxLanes - 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newPair(t)
			ports := a.b.OpenLanes(tc.n)
			require.Len(t, ports, tc.want)
			for i, p := range ports {
				c := a.b.laneConn(byte(i + 1))
				require.NotNil(t, c, "lane %d", i+1)
				assert.Equal(t, uint16(c.LocalAddr().(*net.UDPAddr).Port), p, "lane %d", i+1)
				assert.NotEqual(t, addrOf(a.tr).Port(), p)
			}
			assert.Equal(t, ports, a.b.OpenLanes(tc.n), "a second call opens no new sockets")
			require.NoError(t, a.b.Close())
			assert.Empty(t, a.b.OpenLanes(tc.n), "no lanes after Close")
		})
	}
}

// TestReadLanes reads PSP packets on the lane sockets, and sends a keepalive from
// each lane socket.
func TestReadLanes(t *testing.T) {
	a, b := newPair(t)
	offer(t, time.Now(), a, b)
	r, ep := newRecorder(t)
	useNetstack(t, a, ep, 1, noPipe)
	ports := a.b.OpenLanes(4)
	require.Len(t, ports, 3)
	require.NoError(t, a.b.ReadLanes())
	readers := a.b.readers
	require.NoError(t, a.b.ReadLanes())
	assert.Equal(t, readers, a.b.readers, "a second call starts no read loops")

	f := seal(b, packet(b.v4, a.v4, 17, 1, 2, 100))
	require.NotNil(t, f)
	for i, p := range ports {
		dst := net.UDPAddrFromAddrPort(netip.AddrPortFrom(addrOf(a.tr).Addr(), p))
		for range i + 1 {
			_, err := b.tr.WriteTo(f[addrLen:], dst)
			require.NoError(t, err)
		}
	}
	// The replay window drops the copies.
	require.Eventually(t, func() bool { return a.b.Stats().RxPackets+a.b.Stats().RxDrops == 6 },
		5*time.Second, time.Millisecond)
	assert.Equal(t, []uint64{0, 1, 2, 3}, a.b.RxLanePackets())
	assert.Eventually(t, func() bool { return r.count() == 1 }, 5*time.Second, time.Millisecond)

	ka := newTransport(t, nil)
	got := make(chan netip.AddrPort, 3)
	ka.NonQUICPacketHandler = func(pkt []byte, from net.Addr) {
		if assert.Equal(t, []byte{p2p.TypeKeepalive}, pkt) {
			got <- from.(*net.UDPAddr).AddrPort()
		}
	}
	require.NoError(t, ka.Start())
	a.b.KeepLanes(addrOf(ka))
	var from []uint16
	for range ports {
		select {
		case p := <-got:
			from = append(from, p.Port())
		case <-time.After(5 * time.Second):
			t.Fatalf("keepalives from %v of %v", from, ports)
		}
	}
	assert.ElementsMatch(t, ports, from)

	require.NoError(t, a.b.Close())
	assert.ErrorIs(t, a.b.ReadLanes(), ErrClosed)
}

func TestSendLane(t *testing.T) {
	cases := []struct {
		name    string
		sockets int // Zero keeps the count of a new peer.
		lane    int
		want    int
	}{
		{"new peer uses all lane sockets", 0, keys.MaxLanes - 1, keys.MaxLanes - 1},
		{"lane 0", 1, 0, 0},
		{"no lane sockets", 1, 3, 0},
		{"lane with a socket", 4, 3, 3},
		{"lane above the sockets", 4, 4, 0},
		{"count below 1", -1, 1, 0},
		{"count above the most lanes", keys.MaxLanes + 1, keys.MaxLanes - 1, keys.MaxLanes - 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newPair(t)
			if tc.sockets != 0 {
				a.peer.SetLaneSockets(tc.sockets)
			}
			assert.Equal(t, tc.want, a.peer.SendLane(tc.lane))
		})
	}
}

// TestRekeyInFlight seals packets before each rekey and opens them after
// it, in reverse order. No packet is lost.
func TestRekeyInFlight(t *testing.T) {
	a, b := newPair(t)
	now := time.Now()
	offer(t, now, a, b)
	const rounds, perRound = 10, 50
	for round := range rounds {
		var inFlight [][]byte
		for _, n := range []*node{a, b} {
			for i := range perRound {
				phy := make([]byte, 2048)
				m, _ := (&driver{b: n.b}).VirtToPhy(packet(n.v4, n.other.v4, 17, uint16(i), 9, 500), phy)
				require.NotZero(t, m)
				inFlight = append(inFlight, phy[addrLen:m])
			}
		}
		now = now.Add(engine.DefaultLifetime * 4 / 5)
		ups, err := rekey(now, a, b)
		require.NoError(t, err)
		require.Equal(t, 2, ups, "round %d", round)
		for i := len(inFlight) - 1; i >= 0; i-- {
			to := b // The first perRound packets are from a.
			if i >= perRound {
				to = a
			}
			require.NotNil(t, open(to.b, inFlight[i]), "round %d packet %d", round, i)
		}
	}
	for _, n := range []*node{a, b} {
		st := n.b.Stats()
		assert.Equal(t, Stats{RxPackets: rounds * perRound}, st)
	}
}

// TestMasterKeyChange checks 3 master key changes, 11 min apart, with a Tick each second. One SA
// lifetime after each change, no SA of the old master key may be left. a does not get one rekey of
// b, so its packets to b must open until the SA that the rekey replaced expires, and not after.
func TestMasterKeyChange(t *testing.T) {
	const master, changes = 11 * time.Minute, 3
	a, b := newPairWith(t, "udp4", Config{MasterKeyLifetime: master}, 1)
	life := a.b.table.Lifetime()
	seal := func(n *node) []byte { // nil when n has no transmit SA.
		phy := make([]byte, 2048)
		m, _ := (&driver{b: n.b}).VirtToPhy(packet(n.v4, n.other.v4, 17, 1, 9, 500), phy)
		if m == 0 {
			return nil
		}
		return phy[addrLen:m]
	}
	start := time.Now()
	spis := map[*node][]uint32{}  // The receive SPIs that each node made.
	last := map[*node]time.Time{} // The time of the last SAs of each node.
	for _, n := range []*node{a, b} {
		req, err := n.peer.Offer(start)
		require.NoError(t, err)
		require.NoError(t, give(n.other, req, start))
		spis[n], last[n] = append(spis[n], req.SAs[0].SPI), start
	}
	rotations, forced := testutil.ToFloat64(keyRotations), testutil.ToFloat64(keyForced)
	ups := 0
	var ends time.Time // The expiry of the replaced SA of b that a still sends with, or zero.
	skipped := false
	for now := start.Add(time.Second); !now.After(start.Add(changes*master + life)); now = now.Add(time.Second) {
		inFlight, held := [2][]byte{seal(a), seal(b)}, ends
		since := now.Sub(start)
		cur := int(since/master) % 2
		for _, x := range []*node{a, b} {
			got, _, err := x.b.Tick(now)
			require.NoError(t, err)
			for _, u := range got {
				assert.Equal(t, life*3/4, now.Sub(last[x]), "the time of the rekey at %v after the SAs before it", since)
				for _, sa := range u.SAs {
					assert.Equal(t, cur, pspwire.MasterKeyIndex(sa.SPI), "the master key of the rekey at %v", since)
					spis[x] = append(spis[x], sa.SPI)
				}
				if x == b && !skipped && since > master {
					// a does not get the first rekey of b after the first change.
					skipped, ends = true, last[x].Add(life)
				} else {
					if x == b {
						ends = time.Time{}
					}
					require.NoError(t, give(x.other, u.Request, now))
				}
				last[x] = now
				ups++
			}
			if since > master && since%master == life {
				for _, spi := range spis[x] {
					_, ok := x.b.table.Stats(spi)
					assert.False(t, ok && pspwire.MasterKeyIndex(spi) != cur, "SA %#x of the old master key one SA lifetime after the change at %v", spi, since-life)
				}
			}
		}
		if !held.IsZero() && !now.Before(held) {
			require.True(t, inFlight[0] == nil || open(b.b, inFlight[0]) == nil, "the packet of a at %v with the SA that ended at %v", since, held.Sub(start))
		} else {
			require.NotNil(t, inFlight[0], "the packet of a at %v", since)
			require.NotNil(t, open(b.b, inFlight[0]), "the packet of a at %v", since)
		}
		require.NotNil(t, inFlight[1], "the packet of b at %v", since)
		require.NotNil(t, open(a.b, inFlight[1]), "the packet of b at %v", since)
	}
	require.True(t, skipped, "a rekey of b that a did not get")
	assert.Equal(t, 2*int((changes*master+life)/(life*3/4)), ups, "rekeys")
	assert.Equal(t, float64(2*changes), testutil.ToFloat64(keyRotations)-rotations, "master key changes in the metric")
	assert.Zero(t, testutil.ToFloat64(keyForced)-forced, "forced deletes in the metric")

	// The receive SA of a that b sends with uses the current master key. Two more changes in one SA
	// lifetime must delete it at the second change, and the metric must count it as forced.
	now := start.Add(changes*master + life)
	require.NoError(t, a.b.Rotate(now))
	pkt := seal(b)
	require.NoError(t, a.b.Rotate(now.Add(time.Second)))
	assert.Nil(t, open(a.b, pkt), "a packet of the SA that the second change deleted")
	assert.Equal(t, float64(2*changes+2), testutil.ToFloat64(keyRotations)-rotations, "master key changes in the metric")
	assert.Equal(t, 1.0, testutil.ToFloat64(keyForced)-forced, "forced deletes in the metric")
}

func TestInnerDst(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")
	cases := []struct {
		name string
		pkt  []byte
		want netip.Addr // Invalid means no address.
	}{
		{"IPv4", packet(v4, v4, 17, 1, 2, 28), v4},
		{"IPv6", packet(v6, v6, 17, 1, 2, 48), v6},
		{"short IPv4", packet(v4, v4, 17, 1, 2, 28)[:19], netip.Addr{}},
		{"short IPv6", packet(v6, v6, 17, 1, 2, 48)[:39], netip.Addr{}},
		{"empty", nil, netip.Addr{}},
		{"version 5", append([]byte{0x50}, make([]byte, 40)...), netip.Addr{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := innerDst(tc.pkt)
			assert.Equal(t, tc.want.IsValid(), ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestLinks sends from a binding with two links. The source address of an inner
// packet selects its link, and each link routes the destination to its own peer.
func TestLinks(t *testing.T) {
	a, b := newPair(t)
	own, extra := netip.MustParseAddr("10.0.1.1"), netip.MustParseAddr("10.7.0.5")
	forwarded := netip.MustParseAddr("192.168.4.4")
	route := func(src netip.Addr) *Peer {
		l := a.b.linkOf(packet(src, b.v4, 17, 1, 2, 100))
		if l == nil {
			return nil
		}
		p, _ := l.routes.Lookup(b.v4)
		return p
	}
	assert.Same(t, a.peer, route(forwarded), "one link sends each packet")

	l2, err := a.b.AddLink()
	require.NoError(t, err)
	p2, err := l2.AddRelay(netip.MustParseAddrPort("192.0.2.1:1"))
	require.NoError(t, err)
	require.NoError(t, a.b.AddRoute(netip.PrefixFrom(b.v4, 32), p2))
	require.NoError(t, a.l.AddSource(netip.PrefixFrom(a.v4, 32)))
	require.NoError(t, l2.AddSource(netip.PrefixFrom(own, 32)))
	require.NoError(t, l2.AddSource(netip.MustParsePrefix("10.7.0.1/24")))
	require.ErrorIs(t, l2.AddSource(netip.PrefixFrom(a.v4, 32)), engine.ErrRouteTaken)

	cases := []struct {
		name string
		def  *Link
		src  netip.Addr
		want *Peer
	}{
		{"address of the first link", nil, a.v4, a.peer},
		{"address of the second link", nil, own, p2},
		{"extra prefix of the second link", nil, extra, p2},
		{"forwarded source, no default link", nil, forwarded, nil},
		{"forwarded source, default link", l2, forwarded, p2},
		{"address of a link, other default link", l2, a.v4, a.peer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a.b.SetDefault(tc.def)
			assert.Same(t, tc.want, route(tc.src))
		})
	}

	t.Run("no link counts no route", func(t *testing.T) {
		a.b.SetDefault(nil)
		before := a.b.Stats()
		assert.Nil(t, seal(a, packet(forwarded, b.v4, 17, 1, 2, 100)))
		assert.Equal(t, Stats{TxNoRoute: 1}, sub(a.b.Stats(), before))
	})
	t.Run("PSP link and QUIC link", func(t *testing.T) {
		offer(t, time.Now(), a, b)
		require.NoError(t, p2.UseQUIC(&peerconn.Conn{}))
		var sealed, data netstack.TxFrame
		require.NoError(t, a.b.prepare(packet(a.v4, b.v4, 17, 1, 2, 100), &sealed))
		require.NoError(t, a.b.prepare(packet(own, b.v4, 17, 1, 2, 100), &data))
		assert.NotNil(t, sealed.SA)
		assert.Equal(t, netstack.TxFrame{Lane: int(p2.slot.Load())}, data)
		require.NoError(t, p2.UseQUIC(nil))
	})
	t.Run("removed link", func(t *testing.T) {
		a.b.SetDefault(l2)
		a.b.RemovePeer(p2)
		a.b.RemoveLink(l2)
		assert.Same(t, a.peer, route(own), "one link sends each packet")
		assert.Nil(t, a.b.def.Load())
		assert.ErrorIs(t, l2.AddSource(netip.PrefixFrom(own, 32)), ErrClosed)
		_, err := l2.AddRelay(netip.MustParseAddrPort("192.0.2.1:1"))
		assert.ErrorIs(t, err, ErrClosed)
	})
}

// TestLinkReceive gives a binding with two links a PSP packet whose source only the second
// link routes. The packet drops; TestHandleData has the same check for data frames.
func TestLinkReceive(t *testing.T) {
	a, b := newPair(t)
	offer(t, time.Now(), a, b)
	l2, err := b.b.AddLink()
	require.NoError(t, err)
	p2, err := l2.AddRelay(netip.MustParseAddrPort("192.0.2.1:1"))
	require.NoError(t, err)
	src := netip.MustParseAddr("10.5.0.1")
	require.NoError(t, b.b.AddRoute(netip.PrefixFrom(src, 32), p2))
	got := &capture{}
	b.b.drv.Store(fakeDriver(b.b, got.deliver))
	defer b.b.drv.Store(nil)
	require.NotNil(t, xferRaw(a, packet(src, b.v4, 17, 1, 2, 100)))
	assert.Equal(t, Stats{RxDrops: 1}, b.b.Stats())
	assert.Empty(t, got.got)
}

// xferRaw seals pkt on from and gives the PSP packet to the receive path of the
// other node. It returns the PSP packet.
func xferRaw(from *node, pkt []byte) []byte {
	phy := seal(from, pkt)
	if phy != nil {
		from.other.b.demux.Handle(phy[addrLen:], peerUDP(from.other.b))
	}
	return phy
}
