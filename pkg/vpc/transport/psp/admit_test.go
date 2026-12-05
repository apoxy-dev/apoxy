// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOpenLimit checks the opens of an openLimit at the times of the test. Each step tries a number
// of opens at one time.
func TestOpenLimit(t *testing.T) {
	type step struct {
		at    int64
		n     int
		takes int // The opens that pass.
	}
	const start = int64(time.Hour)
	drain := step{at: start, n: openBurst + 10, takes: openBurst}
	cases := []struct {
		name  string
		steps []step
	}{
		{"all opens at the start", []step{drain}},
		{"one open each token time", []step{drain,
			{at: start + tokenTime - 1, n: 1},
			{at: start + tokenTime, n: 2, takes: 1},
			{at: start + 11*tokenTime, n: 20, takes: 10},
		}},
		{"all opens again after the burst time", []step{drain,
			{at: start + burstTime, n: 2 * openBurst, takes: openBurst},
		}},
		{"no more opens than the burst after a long time", []step{
			{at: start + 10*burstTime, n: 2 * openBurst, takes: openBurst},
		}},
		{"a zero limit at time zero", []step{{at: 0, n: openBurst + 1, takes: openBurst}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var l openLimit
			for i, s := range tc.steps {
				takes := 0
				for range s.n {
					if l.take(s.at) {
						takes++
					}
				}
				require.Equal(t, s.takes, takes, "step %d", i)
			}
		})
	}
}

// TestOpenLimitConcurrent takes opens on many goroutines at one time, as many read loops do. They
// get exactly openBurst opens, and then exactly one open for each token time.
func TestOpenLimitConcurrent(t *testing.T) {
	const goroutines = 8
	const start = int64(time.Hour)
	var l openLimit
	for _, round := range []struct {
		at   int64
		want int64
	}{{start, openBurst}, {start + 5*tokenTime, 5}, {start + 5*tokenTime, 0}} {
		var took atomic.Int64
		var wg sync.WaitGroup
		begin := make(chan struct{})
		for range goroutines {
			wg.Go(func() {
				<-begin
				for range openBurst {
					if l.take(round.at) {
						took.Add(1)
					}
				}
			})
		}
		close(begin)
		wg.Wait()
		require.Equal(t, round.want, took.Load(), "opens at %d", round.at-start)
	}
}

// admitBinding is the receive side of a pair with a relay peer and a direct peer, with a packet for
// the SPI of each SA: relay, rekeyed (a second offer) and direct. Only admit takes the packets.
type admitBinding struct {
	b             *Binding
	relay, direct *Peer
	pkts          map[string][]byte
}

// newAdmitBinding returns an admitBinding. The relay peer sends from relayIP, and the direct peer
// from directIP.
func newAdmitBinding(t *testing.T, relayIP, directIP netip.Addr) *admitBinding {
	t.Helper()
	a, b := newPair(t)
	now := time.Now()
	offer(t, now, a, b)
	direct, err := b.b.AddDirect(netip.AddrPortFrom(directIP, 4000))
	require.NoError(t, err)
	_, err = direct.Offer(now)
	require.NoError(t, err)
	b.peer.SetFromAddrs([]netip.Addr{relayIP})
	first := rxSPIs(b.b, b.peer)
	_, err = b.peer.Offer(now)
	require.NoError(t, err)
	rekeyed := slices.DeleteFunc(rxSPIs(b.b, b.peer), func(spi uint32) bool { return slices.Contains(first, spi) })
	require.Len(t, first, 1)
	require.Len(t, rekeyed, 1)
	require.Len(t, rxSPIs(b.b, direct), 1)
	sealed := seal(a, packet(a.v4, b.v4, 17, 1, 2, 100))[addrLen:]
	withSPI := func(spi uint32) []byte {
		pkt := slices.Clone(sealed)
		binary.BigEndian.PutUint32(pkt[4:], spi)
		return pkt
	}
	return &admitBinding{b: b.b, relay: b.peer, direct: direct, pkts: map[string][]byte{
		"relay": withSPI(first[0]), "rekeyed": withSPI(rekeyed[0]), "direct": withSPI(rxSPIs(b.b, direct)[0]),
	}}
}

// rxSPIs returns the SPIs of the receive SAs of p in the SPI table of b.
func rxSPIs(b *Binding, p *Peer) []uint32 {
	var spis []uint32
	for spi, q := range *b.spis.Load() {
		if q == p {
			spis = append(spis, spi)
		}
	}
	return spis
}

// TestAdmit gives one packet to admit of a binding with no open left. It passes only from an
// address that the peer of its SA sends from, not from an address of the other peer.
func TestAdmit(t *testing.T) {
	relayFrom := netip.MustParseAddrPort("192.0.2.1:4000")
	directFrom := netip.MustParseAddrPort("[2001:db8::2]:4000")
	stranger := netip.MustParseAddrPort("198.51.100.7:4000")
	cases := []struct {
		name   string
		sa     string // The SA of the packet: relay, rekeyed or direct.
		from   netip.AddrPort
		change func(direct *Peer) // Changes the direct peer before the packet.
		limit  bool               // The packet needs an open.
		size   int                // The length of the packet, when not 0.
	}{
		{name: "an address of the relay", sa: "relay", from: relayFrom},
		{name: "another port of an address of the relay", sa: "relay", from: netip.AddrPortFrom(relayFrom.Addr(), 9)},
		{name: "an IPv4-mapped address of the relay", sa: "relay", from: netip.AddrPortFrom(netip.AddrFrom16(relayFrom.Addr().As16()), 4000)},
		{name: "a rekeyed SA from an address of the relay", sa: "rekeyed", from: relayFrom},
		{name: "an address of the direct peer", sa: "direct", from: directFrom},
		{name: "another address", sa: "relay", from: stranger, limit: true},
		{name: "a rekeyed SA from another address", sa: "rekeyed", from: stranger, limit: true},
		{name: "no address", sa: "relay", limit: true},
		{name: "an address of the relay with an SA of the direct peer", sa: "direct", from: relayFrom, limit: true},
		{name: "an address of the direct peer with an SA of the relay", sa: "relay", from: directFrom, limit: true},
		{name: "a new address of the direct peer", sa: "direct", from: stranger, change: func(d *Peer) {
			d.SetFromAddrs([]netip.Addr{directFrom.Addr(), stranger.Addr()})
		}},
		{name: "an address that the direct peer has no more", sa: "direct", from: directFrom, change: func(d *Peer) {
			d.SetFromAddrs([]netip.Addr{stranger.Addr()})
		}, limit: true},
		{name: "an address that discovery added", sa: "direct", from: stranger, change: func(d *Peer) {
			d.AddFromAddr(netip.AddrFrom16(stranger.Addr().As16()))
		}},
		{name: "an address that discovery added before SetFromAddrs", sa: "direct", from: stranger, change: func(d *Peer) {
			d.AddFromAddr(stranger.Addr())
			d.SetFromAddrs([]netip.Addr{directFrom.Addr()})
		}, limit: true},
		{name: "the send address of the direct peer", sa: "direct", from: stranger, change: func(d *Peer) {
			d.SetAddr(stranger)
		}, limit: true},
		{name: "a direct peer with no addresses", sa: "direct", from: directFrom, change: func(d *Peer) {
			d.SetFromAddrs([]netip.Addr{netip.IPv6Unspecified(), {}})
		}, limit: true},
		{name: "the largest PSP packet", sa: "relay", from: relayFrom, size: MaxMTU + pspwire.Overhead},
		{name: "a longer packet", sa: "relay", from: relayFrom, size: MaxMTU + pspwire.Overhead + 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := newAdmitBinding(t, relayFrom.Addr(), directFrom.Addr())
			if tc.change != nil {
				tc.change(x.direct)
			}
			// The binding has no open for a long time.
			x.b.opens.full.Store(monoNow() + 100*burstTime)
			pkt := x.pkts[tc.sa]
			if tc.size > 0 {
				pkt = append(slices.Clone(pkt), make([]byte, tc.size-len(pkt))...)
			}
			took, err := x.b.admit(pkt, tc.from)
			assert.False(t, took, "an open")
			switch {
			case tc.size > MaxMTU+pspwire.Overhead:
				assert.ErrorIs(t, err, errTooLong)
			case tc.limit:
				assert.ErrorIs(t, err, errOpenLimit)
			default:
				assert.NoError(t, err)
			}
		})
	}
}

// TestDropMetrics checks the series of the PSP drops in the registry: each drop adds one to the
// series of its reason, and to the stats of its binding.
func TestDropMetrics(t *testing.T) {
	value := func(reason string) (float64, bool) {
		mfs, err := metrics.Registry.Gather()
		require.NoError(t, err)
		for _, mf := range mfs {
			if mf.GetName() != "apoxy_vpc_agent_psp_dropped_packets_total" {
				continue
			}
			for _, m := range mf.GetMetric() {
				if l := m.GetLabel(); len(l) == 1 && l[0].GetName() == "reason" && l[0].GetValue() == reason {
					return m.GetCounter().GetValue(), true
				}
			}
		}
		return 0, false
	}
	cases := []struct {
		name   string
		drop   func(b *Binding)
		reason string
		want   Stats
	}{
		{name: "a bad header", drop: func(b *Binding) { b.reject(pspwire.ErrShort) }, reason: "malformed", want: Stats{RxDrops: 1, RxMalformed: 1}},
		{name: "a long packet", drop: func(b *Binding) { b.reject(errTooLong) }, reason: "malformed", want: Stats{RxDrops: 1, RxMalformed: 1}},
		{name: "an unknown SPI", drop: func(b *Binding) { b.reject(engine.ErrUnknownSA) }, reason: "unknown_spi", want: Stats{RxDrops: 1, RxUnknownSPI: 1}},
		{name: "no open", drop: func(b *Binding) { b.reject(errOpenLimit) }, reason: "open_limit", want: Stats{RxDrops: 1, RxOpenLimit: 1}},
		{name: "a bad ICV", drop: func(b *Binding) { b.failedOpen(pspwire.ErrAuth) }, reason: "auth", want: Stats{RxAuth: 1}},
		{name: "an SA that a rekey removed", drop: func(b *Binding) { b.failedOpen(engine.ErrUnknownSA) }, reason: "unknown_spi", want: Stats{RxUnknownSPI: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &Binding{}
			before, ok := value(tc.reason)
			require.True(t, ok, "the series of %s", tc.reason)
			tc.drop(b)
			after, _ := value(tc.reason)
			// Other tests do not run at the same time, so the series changes by this drop only.
			assert.Equal(t, before+1, after)
			assert.Equal(t, tc.want, b.Stats())
		})
	}
}

// TestAdmitShared gives admit packets of three SAs of two peers from another address: they share
// the openBurst opens of the binding. Then each peer still gets its packets from its own address.
func TestAdmitShared(t *testing.T) {
	relayIP, directIP := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2")
	x := newAdmitBinding(t, relayIP, directIP)
	stranger := netip.MustParseAddrPort("198.51.100.7:4000")
	sas := []string{"relay", "rekeyed", "direct"}
	began := time.Now()
	passed := 0
	for i := range 3 * openBurst {
		took, err := x.b.admit(x.pkts[sas[i%len(sas)]], stranger)
		if err == nil {
			require.True(t, took, "an open")
			passed++
		} else {
			require.ErrorIs(t, err, errOpenLimit)
		}
	}
	// The binding gets one more open for each token time of the test.
	more := int(time.Since(began).Nanoseconds()/tokenTime) + 1
	assert.GreaterOrEqual(t, passed, openBurst)
	assert.LessOrEqual(t, passed, openBurst+more)
	for sa, ip := range map[string]netip.Addr{"relay": relayIP, "rekeyed": relayIP, "direct": directIP} {
		took, err := x.b.admit(x.pkts[sa], netip.AddrPortFrom(ip, 4000))
		assert.NoError(t, err, sa)
		assert.False(t, took, "an open for %s", sa)
	}
}
