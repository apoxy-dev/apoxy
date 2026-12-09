// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/apoxy-dev/apoxy/pkg/vpc/internal/proc"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
	dp "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

var (
	hOwn = netip.MustParsePrefix("fd00::a:0:0/96")
	pb1  = netip.MustParsePrefix("fd00::b:0:0/96")
	pb2  = netip.MustParsePrefix("fd00::c:0:0/96")
	pc1  = netip.MustParsePrefix("fd00::d:0:0/96")
)

// healthRoot returns a root with one attached relay session for the address hOwn.
func healthRoot(t *testing.T, routes ...netip.Prefix) (*root, *home) {
	r := &root{
		a: New(Config{}), b: testBinding(t), pp: newPairTable(true), specs: map[string]*AttachmentSpec{},
		attaches: map[*AttachmentSpec]*attachReq{}, reported: map[netip.Prefix]routeInfo{},
		hs: healthState{hist: peerHistory{}, gather: prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) { return nil, nil }),
			mem: func() (uint64, error) { return 0, nil }, links: (*psp.Link).DirectStats},
	}
	return r, addHome(t, r, hOwn, routes...)
}

func addHome(t *testing.T, r *root, own netip.Prefix, routes ...netip.Prefix) *home {
	l, err := r.b.AddLink()
	require.NoError(t, err)
	require.NoError(t, l.AddSource(own))
	h := &home{
		s: &session{d: &dialed{}}, up: &proc.Values{}, unwatch: func() {}, held: map[string]heldX{}, pending: map[string]*AttachmentSpec{},
		st:     sessState{attached: true, link: l, base: Attachment{Address: relay.OverlayAddr(own), Prefixes: []netip.Prefix{own}}},
		routes: map[netip.Prefix]routeInfo{}, synced: true, rank: uint32(len(r.homes)),
	}
	for _, p := range routes {
		h.routes[p] = routeInfo{}
	}
	r.homes = append(r.homes, h)
	r.syncPairs()
	return h
}

// addRec adds an open pair of the peer process (name, inst) to r.
func addRec(t *testing.T, r *root, name string, inst uint64, list ...netip.Prefix) *pairRec {
	return openRec(t, r, pairKey{key: [32]byte{byte(inst), byte(len(r.pp.recs))}, inst: inst}, name, list...)
}

func openRec(t *testing.T, r *root, key pairKey, name string, list ...netip.Prefix) *pairRec {
	p := &pair{mb: proc.NewMailbox(0)}
	f := flow{own: relay.OverlayAddr(hOwn), peer: relay.OverlayAddr(list[0])}
	rec := &pairRec{p: p, ref: &flowRef{rx: proc.NewMailbox(pairRx)}, flow: f, h: r.homes[0]}
	r.pp.recs[p], r.pp.flows[f] = rec, rec
	r.pairOpen(pairOpen{p: p, key: key, name: name, list: list})
	require.True(t, rec.open, "pairOpen opened the pair")
	return rec
}

func setDirect(r *root, rec *pairRec, direct bool) {
	st := pairState{open: true}
	if direct {
		st.direct, st.addr = true, netip.MustParseAddrPort("192.0.2.7:4000")
	}
	r.pairStatus(pairStatus{rec.p, st})
}

func endRec(r *root, rec *pairRec, cause endCause) {
	r.removeDirect(removePeerMsg{rec.p, cause})
	r.pairEnded(pairEnded{rec.p})
}

// headTo gives the root the head of a packet from the host to an address in pfx.
func headTo(r *root, pfx netip.Prefix, at time.Time) {
	f := flow{own: relay.OverlayAddr(hOwn), peer: relay.OverlayAddr(pfx)}
	if r.claimHolder(f.peer) == nil && r.pp.flows[f] == nil {
		r.pp.flows[f] = &pairRec{p: &pair{mb: proc.NewMailbox(0)}, ref: &flowRef{rx: proc.NewMailbox(pairRx)}, flow: f}
	}
	r.head(psp.Head{Src: f.own, Dst: f.peer, At: at}, time.Now())
}

// bfdLoss gives r the messages of a direct pair at a BFD loss, in the order that the pair sends
// them. With endFirst, the pair ends for a different cause before peerRemoved comes.
func bfdLoss(t *testing.T, r *root, h *home, endFirst bool) {
	b := addRec(t, r, "b", 1, pb1)
	setDirect(r, b, true)
	p := b.p
	p.up, p.cancel, p.chk, p.st, p.sent = proc.NewMailbox(0), func() {}, &check{mb: proc.NewMailbox(0)}, b.st, b.st
	toRoot := func() {
		for _, m := range p.up.Take() {
			r.handle(m)
		}
	}
	p.lost(p.chk)
	require.False(t, p.ending, "the pair waits for peerRemoved")
	if endFirst {
		p.end(endIdleTimeout, dp.PeerCloseCode_PEER_CLOSE_CODE_UNSPECIFIED, "channel ended")
	}
	toRoot()
	for _, m := range p.mb.Take() {
		if m, ok := m.(peerRemoved); ok {
			p.handle(m)
		}
	}
	toRoot()
	require.True(t, p.ending && p.removed, "the pair ends at peerRemoved")
	r.pairEnded(pairEnded{p})
	got := r.buildHealth(h, time.Now()).Recent
	assert.Equal(t, [4]uint32{1, 1, 1, 0}, [4]uint32{got.DirectOpened, got.DirectLost, got.PairEndOther, got.PairEndIdleTimeout})
	e := r.hs.hist[peerProc{"b", 1}]
	require.NotNil(t, e)
	assert.Len(t, e.losses, 1, "one loss in the peer history")
}

func gauge(name string, v float64) *dto.MetricFamily {
	return &dto.MetricFamily{Name: proto.String(name), Metric: []*dto.Metric{{Gauge: &dto.Gauge{Value: proto.Float64(v)}}}}
}

func TestHealth(t *testing.T) {
	ap := netip.MustParseAddrPort
	cases := []struct {
		name   string
		routes []netip.Prefix
		run    func(t *testing.T, r *root, h *home)
	}{{
		name: "process values and the cgroup memory limit",
		run: func(t *testing.T, r *root, h *home) {
			r.hs.gather = prometheus.GathererFunc(func() ([]*dto.MetricFamily, error) {
				return []*dto.MetricFamily{gauge("process_start_time_seconds", 1.7e9), gauge("process_resident_memory_bytes", 4096)},
					errors.New("one value failed")
			})
			r.hs.mem = func() (uint64, error) { return 512 << 20, nil }
			got := r.buildHealth(h, time.Now())
			assert.Equal(t, time.Unix(1.7e9, 0), got.StartTime)
			assert.Equal(t, [2]uint64{4096, 512 << 20}, [2]uint64{got.ResidentBytes, got.MemoryLimitBytes})
			assert.NotZero(t, got.HeapInuseBytes)
			assert.NotZero(t, got.Goroutines)
			assert.Equal(t, uint64(1), got.Sequence)
			assert.Equal(t, uint64(2), r.buildHealth(h, time.Now()).Sequence)
		},
	}, {
		name: "the process collector of this process, and a cgroup read that fails",
		run: func(t *testing.T, r *root, h *home) {
			r.hs.gather = newHealthState().gather
			r.hs.mem = func() (uint64, error) { return 256 << 20, errors.New("read failed") }
			got := r.buildHealth(h, time.Now())
			assert.WithinDuration(t, time.Now(), got.StartTime, 24*time.Hour)
			if runtime.GOOS == "linux" {
				assert.NotZero(t, got.ResidentBytes)
			}
			assert.Zero(t, got.MemoryLimitBytes)
		},
	}, {
		name: "the recent counts are the counters now less the newest reading of 5 minutes ago",
		run: func(t *testing.T, r *root, h *home) {
			sendBad := func(n int) {
				for range n {
					_, err := r.b.Send([][]byte{make([]byte, 100)})
					require.NoError(t, err)
				}
			}
			now := time.Now()
			r.hs.ev.ends[endOpenTimeout] = 1
			sendBad(1)
			r.healthTick(now.Add(-7 * time.Minute))
			r.hs.ev.ends[endOpenTimeout] = 2
			sendBad(1)
			r.healthTick(now.Add(-6 * time.Minute))
			got := r.buildHealth(h, now.Add(-3*time.Minute)).Recent
			assert.Equal(t, [2]uint32{2, 0}, [2]uint32{got.PairEndOpenTimeout, got.DirectOpened}, "less zero before a reading of 5 minutes ago")
			assert.Equal(t, uint64(2), got.TxDrops)
			r.hs.ev.ends[endOpenTimeout] = 3
			sendBad(1)
			r.healthTick(now.Add(-4 * time.Minute))
			r.hs.ev.ends[endOpenTimeout], r.hs.ev.opened = 5, 3
			sendBad(2)
			r.healthTick(now)
			got = r.buildHealth(h, now).Recent
			assert.Equal(t, [2]uint32{3, 3}, [2]uint32{got.PairEndOpenTimeout, got.DirectOpened})
			assert.Equal(t, uint64(3), got.TxDrops)
			assert.Equal(t, now.Add(-6*time.Minute), r.hs.readings[0].at, "the reading of 7 minutes ago went")
		},
	}, {
		name:   "the pairs by the state that Status shows",
		routes: []netip.Prefix{pb1, pc1},
		run: func(t *testing.T, r *root, h *home) {
			pfx := func(i byte) netip.Prefix { return netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 2, i}), 96) }
			setDirect(r, addRec(t, r, "b", 1, pb1), true)
			for i := range byte(2) {
				r.pairStatus(pairStatus{addRec(t, r, string(rune('c'+i)), uint64(2+i), pfx(i)).p, pairState{open: true, probing: true}})
			}
			for i := range byte(4) {
				addRec(t, r, string(rune('m'+i)), uint64(4+i), pfx(10+i))
			}
			for i := range byte(3) {
				opening := &pairRec{p: &pair{mb: proc.NewMailbox(0)}, flow: flow{own: relay.OverlayAddr(hOwn), peer: relay.OverlayAddr(pfx(20 + i))}}
				r.pp.recs[opening.p], r.pp.flows[opening.flow] = opening, opening
			}
			got := r.buildHealth(h, time.Now())
			assert.Equal(t, [4]uint32{3, 2, 1, 4}, [4]uint32{got.PairsOpening, got.PairsProbing, got.PairsDirect, got.PairsRelay})
		},
	}, {
		name:   "direct path events and the pair ends by cause",
		routes: []netip.Prefix{pb1, pc1},
		run: func(t *testing.T, r *root, h *home) {
			b := addRec(t, r, "b", 1, pb1)
			setDirect(r, b, true)
			setDirect(r, b, false)
			setDirect(r, b, true)
			endRec(r, b, endIdleTimeout)
			endRec(r, addRec(t, r, "c", 2, pc1), endCert)
			stop := addRec(t, r, "c", 3, pc1)
			setDirect(r, stop, true)
			r.ending = true
			r.removeDirect(removePeerMsg{stop.p, endOther})
			r.ending = false
			r.pairEnded(pairEnded{stop.p})
			got := r.buildHealth(h, time.Now()).Recent
			assert.Equal(t, [5]uint32{3, 2, 1, 1, 0}, [5]uint32{got.DirectOpened, got.DirectLost, got.PairEndIdleTimeout, got.PairEndCert, got.PairEndOther})
			for err, want := range map[error]endCause{
				fmt.Errorf("read: %w", &quic.IdleTimeoutError{}):                                                                       endIdleTimeout,
				&quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(dp.PeerCloseCode_PEER_CLOSE_CODE_CERT), Remote: true}:      endCert,
				&quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(dp.PeerCloseCode_PEER_CLOSE_CODE_DUPLICATE), Remote: true}: endDuplicate,
				&quic.ApplicationError{ErrorCode: quic.ApplicationErrorCode(dp.PeerCloseCode_PEER_CLOSE_CODE_CERT)}:                    endOther,
			} {
				assert.Equal(t, want, connCause(err), "%v", err)
			}
		},
	}, {
		name:   "a BFD loss ends the pair: one loss, one end",
		routes: []netip.Prefix{pb1},
		run:    func(t *testing.T, r *root, h *home) { bfdLoss(t, r, h, false) },
	}, {
		name:   "a BFD loss, then an end before the removal: one loss, one end",
		routes: []netip.Prefix{pb1},
		run:    func(t *testing.T, r *root, h *home) { bfdLoss(t, r, h, true) },
	}, {
		name: "the direct traffic of the session link",
		run: func(t *testing.T, r *root, h *home) {
			h2 := addHome(t, r, netip.MustParsePrefix("fd00::e:0:0/96"))
			stats := map[*psp.Link]psp.DirectStats{h.st.link: {SentPackets: 1, SentBytes: 2, ReceivedPackets: 3, ReceivedBytes: 4}}
			r.hs.links = func(l *psp.Link) psp.DirectStats { return stats[l] }
			for hh, want := range map[*home][4]uint64{h: {1, 2, 3, 4}, h2: {}} {
				got := r.buildHealth(hh, time.Now())
				assert.Equal(t, want, [4]uint64{got.DirectRxPackets, got.DirectRxBytes, got.DirectTxPackets, got.DirectTxBytes})
			}
		},
	}, {
		name: "the NAT mapping from the addresses that the relays see",
		run: func(t *testing.T, r *root, h1 *home) {
			h2 := addHome(t, r, netip.MustParsePrefix("fd00::e:0:0/96"))
			h1.id, h2.id = "relay-1", "relay-2"
			r.cands.host = []netip.AddrPort{ap("10.0.0.5:4000")}
			h1.reflexive, h2.reflexive = ap("198.51.100.1:4000"), ap("198.51.100.1:4000")
			seen := func(h *home, a string) func() { return func() { r.handleLive(seenMsg{h.s, ap(a)}) } }
			for _, st := range []struct {
				do   func()
				want NATMapping
			}{
				{func() {}, NATMappingSamePort},
				{seen(h2, "198.51.100.1:4100"), NATMappingPortChanges},
				{seen(h2, "198.51.100.2:4000"), NATMappingUnknown},
				{seen(h1, "10.0.0.5:4000"), NATMappingNone},
				{func() { h1.seen, h2.st.attached = ap("198.51.100.1:4000"), false }, NATMappingUnknown},
			} {
				st.do()
				assert.Equal(t, st.want, r.buildHealth(h1, time.Now()).NATMapping)
				r.publish(true)
				assert.Equal(t, st.want, r.a.Status().NATMapping, "Status")
			}
		},
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, h := healthRoot(t, tc.routes...)
			tc.run(t, r, h)
		})
	}
}
