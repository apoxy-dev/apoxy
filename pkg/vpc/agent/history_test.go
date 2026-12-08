// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/apoxy-dev/apoxy/pkg/vpc/relay"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
)

type notBack struct {
	open, none uint32
	oldest     bool
	flapping   uint32
}

// TestPeerHistory checks the health report after each step, at the time that the step returns.
func TestPeerHistory(t *testing.T) {
	type step func(t *testing.T, r *root) (notBack, time.Duration)
	cases := []struct {
		name  string
		steps []step
	}{{
		name: "a loss, a use from before it and a use from another source, and recovery",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			rec := addRec(t, r, "b", 1, pb1, pb2)
			setDirect(r, rec, true)
			before := time.Now().Add(-time.Millisecond)
			setDirect(r, rec, false)
			headTo(r, pb1, before)
			return notBack{}, time.Second
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			now := time.Now()
			r.head(psp.Head{Src: netip.MustParseAddr("fd00::e:0:1"), Dst: relay.OverlayAddr(pb2), At: now}, now)
			headTo(r, pb1, now.Add(-time.Minute))
			return notBack{open: 1, oldest: true}, time.Second
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			setDirect(r, r.pp.byKey[pairKey{key: [32]byte{1, 0}, inst: 1}], true)
			return notBack{}, time.Second
		}},
	}, {
		name: "the prefixes stay after the end of a direct pair, and a quiet time hides the period",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			rec := addRec(t, r, "b", 1, pb1)
			setDirect(r, rec, true)
			endRec(r, rec, endIdleTimeout)
			headTo(r, pb1, time.Now())
			return notBack{none: 1, oldest: true}, time.Second
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			return notBack{}, 6 * time.Minute
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			headTo(r, pb1, time.Now().Add(7*time.Minute))
			return notBack{none: 1, oldest: true}, 8 * time.Minute
		}},
	}, {
		name: "recovery by a new process of the same peer",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			rec := addRec(t, r, "b", 1, pb1, pb2)
			setDirect(r, rec, true)
			endRec(r, rec, endCert)
			headTo(r, pb1, time.Now())
			return notBack{none: 1, oldest: true}, time.Second
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			setDirect(r, addRec(t, r, "b", 2, pb2), true)
			headTo(r, pb1, time.Now())
			return notBack{}, time.Second
		}},
	}, {
		name: "another peer gets one prefix while the other stays on the relay route",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			rec := addRec(t, r, "b", 1, pb1, pb2)
			setDirect(r, rec, true)
			endRec(r, rec, endOther)
			addRec(t, r, "c", 3, pb1)
			headTo(r, pb1, time.Now())
			return notBack{}, time.Second
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			headTo(r, pb2, time.Now())
			return notBack{none: 1, oldest: true}, time.Second
		}},
	}, {
		name: "a later pair of the same peer lists one prefix less",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			rec := addRec(t, r, "b", 1, pb1, pb2)
			setDirect(r, rec, true)
			endRec(r, rec, endOther)
			addRec(t, r, "b", 2, pb1)
			headTo(r, pb2, time.Now())
			return notBack{}, time.Second
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			headTo(r, pb1, time.Now())
			return notBack{open: 1, oldest: true}, time.Second
		}},
	}, {
		name: "three losses in 30 minutes, also with a new cert key, show for 10 minutes",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			rec := addRec(t, r, "b", 1, pb1)
			for range 2 {
				setDirect(r, rec, true)
				setDirect(r, rec, false)
			}
			endRec(r, rec, endCert)
			return notBack{}, time.Second
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			rec := openRec(t, r, pairKey{key: [32]byte{1, 0, 31: 0xff}, inst: 1}, "b", pb1)
			setDirect(r, rec, true)
			setDirect(r, rec, false)
			return notBack{flapping: 1}, 39 * time.Minute
		}, func(t *testing.T, r *root) (notBack, time.Duration) {
			return notBack{}, 41 * time.Minute
		}},
	}, {
		name: "two live processes of one peer keep their own losses",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			b1, b2 := addRec(t, r, "b", 1, pb1), addRec(t, r, "b", 2, pb2)
			setDirect(r, b2, true)
			setDirect(r, b2, false)
			r.peerListMsg(peerList{b1.p, []netip.Prefix{pb1}})
			headTo(r, pb2, time.Now())
			return notBack{open: 1, oldest: true}, time.Second
		}},
	}, {
		name: "a second process of the peer with a shared prefix keeps the loss of the first",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			b1 := addRec(t, r, "b", 1, pb1, pb2)
			setDirect(r, b1, true)
			setDirect(r, b1, false)
			addRec(t, r, "b", 2, pb1)
			headTo(r, pb2, time.Now())
			return notBack{open: 1, oldest: true}, time.Second
		}},
	}, {
		name: "a replacement that leaves a prefix of the old process ends its loss",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			b1 := addRec(t, r, "b", 1, pb1)
			setDirect(r, b1, true)
			endRec(r, b1, endOther)
			b2 := addRec(t, r, "b", 2, pc1, pb1)
			r.peerListMsg(peerList{b2.p, []netip.Prefix{pc1}})
			headTo(r, pb1, time.Now())
			return notBack{}, time.Second
		}},
	}, {
		name: "a full history keeps a flapping peer with no use",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			h, now := r.hs.hist, time.Now()
			for i := range maxPairs - 1 {
				p := netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 1, byte(i)}), 96)
				h.add(peerProc{"p", uint64(i)}, []netip.Prefix{p}, now, false)
				h.use(p.Addr(), now.Add(-time.Hour))
			}
			for range flapLosses {
				h.add(peerProc{"flap", 0}, []netip.Prefix{pb2}, now, true)
			}
			h.add(peerProc{"new", 0}, []netip.Prefix{pb1}, now, false)
			assert.NotNil(t, h[peerProc{"flap", 0}], "the flapping peer stays")
			return notBack{flapping: 1}, time.Second
		}},
	}, {
		name: "a full history drops the entry with the oldest use",
		steps: []step{func(t *testing.T, r *root) (notBack, time.Duration) {
			h, now := r.hs.hist, time.Now()
			for i := range maxPairs {
				p := netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 1, byte(i)}), 96)
				h.add(peerProc{"p", uint64(i)}, []netip.Prefix{p}, now, true)
				h.use(p.Addr(), now.Add(time.Duration(i+1)*time.Millisecond))
			}
			h.add(peerProc{"new", 0}, []netip.Prefix{pb1}, now, true)
			assert.Len(t, h, maxPairs)
			assert.Nil(t, h[peerProc{"p", 0}], "the oldest use went")
			return notBack{none: maxPairs - 1, oldest: true}, time.Second
		}},
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, h := healthRoot(t, pb1, pb2, pc1)
			for i, s := range tc.steps {
				want, after := s(t, r)
				hl := r.buildHealth(h, time.Now().Add(after))
				got := notBack{hl.NotBackOpen, hl.NotBackNone, hl.NotBackOldest > 0, hl.FlappingPeers}
				assert.Equal(t, want, got, "step %d", i)
			}
		})
	}
}
