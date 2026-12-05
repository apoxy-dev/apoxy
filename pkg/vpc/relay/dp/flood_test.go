// SPDX-License-Identifier: AGPL-3.0-only

package dp_test

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/softpsp/psp"

	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp/aead"
)

// countingAEAD is aead.GCM that counts its open ops.
type countingAEAD struct {
	aead.GCM
	opens atomic.Int64
}

func (c *countingAEAD) Open(mems [][]byte, ops []dp.AEADOp) {
	c.opens.Add(int64(len(ops)))
	c.GCM.Open(mems, ops)
}

// TestFlood mixes a session of A1 with random SPIs and bad ICVs from other sources and from A1. Each
// packet of A1 goes to A2, and the relay opens no flood packet from another source.
func TestFlood(t *testing.T) {
	const (
		parts    = 200
		perPart  = 64
		realEach = 8 // Packets of A1 in each part.
	)
	c := &countingAEAD{}
	r := newRelayAEAD(t, c)
	rng := rand.New(rand.NewPCG(1, 2))
	stranger := func() netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(rng.Uint32())}), uint16(1024+rng.IntN(60000)))
	}
	inner := ipv4("100.64.1.5", "100.64.2.5", 1200)
	template := seal(spiA1In, vniA, 1, inner)
	badICV := func() []byte {
		b := bytes.Clone(template)
		binary.BigEndian.PutUint64(b[len(b)-psp.ICVLen:], rng.Uint64())
		binary.BigEndian.PutUint64(b[len(b)-8:], rng.Uint64())
		return b
	}
	var seq uint32
	var unknownSPI, otherSource, spoofed int
	for range parts {
		part := make([]dp.RxPacket, 0, perPart)
		for i := range perPart {
			switch {
			case i%(perPart/realEach) == 0:
				seq++
				part = append(part, dp.RxPacket{From: addrA1, Payload: seal(spiA1In, vniA, seq, inner)})
			case i == 1:
				// A sender that spoofs the source of A1 gets its packets opened, as with IPsec.
				part = append(part, dp.RxPacket{From: addrA1, Payload: badICV()})
				spoofed++
			case i%2 == 0:
				b := bytes.Clone(template)
				binary.BigEndian.PutUint32(b[4:], 0x8000_0000|rng.Uint32())
				part = append(part, dp.RxPacket{From: stranger(), Payload: b})
				unknownSPI++
			default:
				part = append(part, dp.RxPacket{From: stranger(), Payload: badICV()})
				otherSource++
			}
		}
		r.Receive(part, &dp.TxBatch{})
	}

	toA2 := 0
	for _, s := range r.sent {
		if s.to == addrA2 {
			toA2++
		}
	}
	require.Equal(t, parts*realEach, toA2, "packets of A1 that went to A2")
	drops := counts(t, r, dp.CounterDrops)
	t.Logf("%d flood packets: unknown_spi %d, unknown_source %d, auth %d; %d opens",
		unknownSPI+otherSource+spoofed, drops[int64(dp.ReasonUnknownSPI)], drops[int64(dp.ReasonUnknownSource)],
		drops[int64(dp.ReasonAuth)], c.opens.Load())
	assert.Equal(t, int64(unknownSPI), drops[int64(dp.ReasonUnknownSPI)], "unknown_spi")
	assert.Equal(t, int64(otherSource), drops[int64(dp.ReasonUnknownSource)], "unknown_source")
	assert.Equal(t, int64(spoofed), drops[int64(dp.ReasonAuth)], "auth")
	assert.Equal(t, int64(parts*realEach+spoofed), c.opens.Load(), "open ops: only the packets from the source of A1")
}

// BenchmarkFlood runs one worker on parts of 64 flood packets of benchInner bytes: a bad ICV from
// other sources or from agent 1, or a random SPI. One op is one packet.
func BenchmarkFlood(b *testing.B) {
	for _, kind := range []string{"bad tag", "bad tag from the session source", "unknown SPI"} {
		b.Run(kind, func(b *testing.B) {
			p := benchPipeline(b, 1)
			rng := rand.New(rand.NewPCG(1, 2))
			part := make([]dp.RxPacket, 64)
			for i := range part {
				pkt := seal(benchSPI(1), vniA, uint32(i+1), ipv4("100.64.1.5", "100.64.200.5", benchInner))
				from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), uint16(1024+i))
				switch kind {
				case "bad tag":
					pkt[len(pkt)-1] ^= 0xff
				case "bad tag from the session source":
					pkt[len(pkt)-1] ^= 0xff
					from = benchAddr(1)
				default:
					binary.BigEndian.PutUint32(pkt[4:], 0x8000_0000|rng.Uint32())
				}
				part[i] = dp.RxPacket{From: from, Payload: pkt}
			}
			tx := &dp.TxBatch{}
			b.SetBytes(benchInner)
			b.ReportAllocs()
			b.ResetTimer()
			for left := b.N; left > 0; left -= len(part) {
				p.Receive(part[:min(left, len(part))], tx)
			}
		})
	}
}
