// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/keys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSameSPI checks that Apply refuses a repeated SPI only for the same peer.
// Reinstalling the same SA would restart its sequence number at zero.
func TestSameSPI(t *testing.T) {
	const spi = 0x4b940001
	key := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }
	change := func(op keys.Op, spi uint32, k byte, life time.Duration) keys.Request {
		return keys.Request{Op: op, SAs: []keys.SA{{SPI: spi, Key: key(k), VNI: testVNI, ExpiresIn: life}}}
	}
	relay := func(t *testing.T, b *Binding) *Peer {
		l, err := b.AddLink()
		require.NoError(t, err)
		p, err := l.AddRelay(netip.MustParseAddrPort("192.0.2.1:443"))
		require.NoError(t, err)
		return p
	}
	direct := func(t *testing.T, b *Binding) *Peer {
		p, err := b.AddDirect(netip.MustParseAddrPort("192.0.2.2:4000"))
		require.NoError(t, err)
		return p
	}
	cases := []struct {
		name string
		add  func(*testing.T, *Binding) *Peer
		op   keys.Op
	}{
		{"offer of a second relay", relay, keys.OpOffer},
		{"rekey of a second relay", relay, keys.OpRekey},
		{"offer of a direct peer", direct, keys.OpOffer},
		{"rekey of a direct peer", direct, keys.OpRekey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := newPair(t)
			first, second, removed := a.peer, tc.add(t, a.b), tc.add(t, a.b)
			now := time.Now()
			apply := func(p *Peer, req keys.Request) []uint32 {
				t.Helper()
				refused, err := p.Apply(req, now)
				require.NoError(t, err)
				return refused
			}
			has := func(p *Peer, k byte, msg string) {
				t.Helper()
				sa := p.tx.SA(0)
				require.NotNil(t, sa, msg)
				assert.Equal(t, uint32(spi), sa.SPI(), msg)
				assert.Equal(t, key(k), sa.Key(), msg)
				assert.Equal(t, int32(1), p.lanes.Load(), msg)
			}
			gone := func(p *Peer, msg string) {
				t.Helper()
				assert.Nil(t, p.tx.SA(0), msg)
				assert.Zero(t, p.lanes.Load(), msg)
			}

			require.Empty(t, apply(first, change(keys.OpOffer, spi, 1, time.Minute)))
			if tc.op == keys.OpRekey {
				require.Empty(t, apply(second, change(keys.OpOffer, spi+1, 5, time.Second)))
			}
			require.Empty(t, apply(second, change(tc.op, spi, 2, 2*time.Minute)), "the SPI from the second receiver")
			require.Empty(t, apply(removed, change(tc.op, spi, 3, time.Minute)), "the SPI from the third receiver")

			held := second.tx.SA(0)
			for _, op := range []keys.Op{keys.OpOffer, keys.OpRekey} {
				assert.Equal(t, []uint32{spi}, apply(second, change(op, spi, 2, time.Hour)), "the SA again from the second receiver")
				assert.Same(t, held, second.tx.SA(0), "the SA after the refusal")
			}
			has(removed, 3, "the third peer before its removal")
			a.b.RemovePeer(removed)
			gone(removed, "the removed peer")
			has(first, 1, "the first peer after the removal")
			has(second, 2, "the second peer after the removal")

			first.StopRekeys()
			for _, step := range []struct {
				at   time.Duration
				live []*Peer
				gone []*Peer
			}{
				{time.Minute - 1, []*Peer{first, second}, nil},
				{time.Minute, []*Peer{second}, []*Peer{first}},
				{2 * time.Minute, nil, []*Peer{first, second}},
			} {
				_, _, err := a.b.Tick(now.Add(step.at))
				require.NoError(t, err)
				for _, p := range step.live {
					assert.NotNil(t, p.tx.SA(0), "an SA before its expiry, at %v", step.at)
				}
				for _, p := range step.gone {
					gone(p, "an SA after its expiry, at "+step.at.String())
				}
			}
		})
	}
}
