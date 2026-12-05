// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/vtep/netstack"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/peerconn"
)

// nullStack returns the endpoint of a netstack NIC with no addresses.
func nullStack(b *testing.B) *channel.Endpoint {
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}})
	b.Cleanup(s.Close)
	ep := channel.New(16, DefaultMTU, "")
	if err := s.CreateNIC(1, ep); err != nil {
		b.Fatalf("create NIC: %v", err)
	}
	return ep
}

// BenchmarkVirtToPhy makes the send frame of a 1280 B TCP packet, with the MSS clamp off and
// on, as PSP on 1 and 4 lanes and as a QUIC data frame.
func BenchmarkVirtToPhy(b *testing.B) {
	for _, bc := range []struct {
		clamp int
		quic  bool
		lanes int
	}{{0, false, 1}, {DefaultMTU, false, 1}, {0, true, 1}, {0, false, 4}} {
		b.Run(fmt.Sprintf("clamp=%d/quic=%t/lanes=%d", bc.clamp, bc.quic, bc.lanes), func(b *testing.B) {
			x, y := newPairLanes(b, MaxMTU, bc.lanes)
			offer(b, time.Now(), x, y)
			x.b.SetClampMTU(bc.clamp)
			if bc.quic {
				require.NoError(b, x.peer.UseQUIC(&peerconn.Conn{}))
			}
			d := &driver{b: x.b}
			pkt := packet(x.v4, y.v4, 6, 1, 2, DefaultMTU)
			phy := make([]byte, 2048)
			b.SetBytes(int64(len(pkt)))
			b.ReportAllocs()
			for b.Loop() {
				if n, _ := d.VirtToPhy(pkt, phy); n == 0 {
					b.Fatal("no packet")
				}
			}
		})
	}
}

// BenchmarkPrepareLinks reserves the send frame of one inner packet on the link of its source, or
// on the default link. The IPv6 cases use the relay route, a direct route, or an advertised source.
func BenchmarkPrepareLinks(b *testing.B) {
	cases := []struct {
		name       string
		links      int
		advertised bool // The source is an advertised address.
		ipv6       bool
		direct     bool // The direct table has the destination.
	}{
		{name: "links=1", links: 1},
		{name: "links=3", links: 3},
		{name: "links=2/advertised", links: 2, advertised: true},
		{name: "links=1/ipv6", links: 1, ipv6: true},
		{name: "links=1/ipv6/direct", links: 1, ipv6: true, direct: true},
		{name: "links=1/ipv6/direct/advertised", links: 1, ipv6: true, direct: true, advertised: true},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			var d *driver
			var pkt []byte
			var f netstack.TxFrame
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				if i%(1<<24) == 0 {
					// New SAs, before the present ones have no sequence numbers left.
					b.StopTimer()
					x, y := newPair(b)
					offer(b, time.Now(), x, y)
					require.NoError(b, x.l.AddSource(netip.PrefixFrom(x.v4, 32)))
					for n := 1; n < tc.links; n++ {
						l, err := x.b.AddLink()
						require.NoError(b, err)
						require.NoError(b, l.AddSource(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(n), 1}), 32)))
					}
					src, dst := x.v4, y.v4
					if tc.advertised {
						src = netip.MustParseAddr("10.7.0.5")
						x.b.SetDefault(x.l)
					}
					if tc.ipv6 {
						src, dst = base(ownA[0]), base(ownB[0])
						if tc.advertised {
							src = advertised
						}
						require.NoError(b, x.b.AddRoute(netip.MustParsePrefix("::/0"), x.peer))
						x.b.SetOwn(ownA)
					}
					if tc.direct {
						directSAs(b, x, y)
					}
					d, pkt = &driver{b: x.b}, packet(src, dst, 6, 1, 2, DefaultMTU)
					b.StartTimer()
				}
				if !d.Prepare(pkt, &f) {
					b.Fatal("no frame")
				}
			}
		})
	}
}

// directSAs gives x a direct peer for the list of b, with a transmit SA from y.
func directSAs(b *testing.B, x, y *node) {
	p, err := x.b.AddDirect(addrOf(y.tr))
	require.NoError(b, err)
	rx, err := y.b.AddDirect(addrOf(x.tr))
	require.NoError(b, err)
	req, err := rx.Offer(time.Now())
	require.NoError(b, err)
	_, err = p.Apply(req, time.Now())
	require.NoError(b, err)
	require.NoError(b, x.b.SetDirect(p, nil, ownB))
}

// BenchmarkTakeOut gives reads of 64 IPv6 UDP packets of 1280 B to the demux: data packets with
// no take-out or with a take-out, and channel packets, which all go to the take-out.
func BenchmarkTakeOut(b *testing.B) {
	for _, kind := range []string{"data/take-out=off", "data/take-out=on", "channel"} {
		for _, opens := range []int{noPipe, 0, 2} {
			name := fmt.Sprintf("%s/opens=%d", kind, opens)
			if opens == noPipe {
				name = kind + "/no pipe"
			}
			b.Run(name, func(b *testing.B) {
				x, y := newPair(b)
				offer(b, time.Now(), x, y)
				for _, n := range []*node{x, y} {
					require.NoError(b, n.b.AddRoute(netip.MustParsePrefix("::/0"), n.peer))
				}
				require.NoError(b, y.l.AddSource(ownB[0]))
				if kind != "data/take-out=off" {
					y.b.SetOwn(ownB)
					y.b.SetTakeOut(func([]byte, Source) {})
				}
				useNetstack(b, y, channel.New(16, DefaultMTU, ""), 4, opens)
				dport := uint16(2)
				if kind == "channel" {
					dport = ChannelPort
				}
				inner := make([][]byte, 64)
				for i := range inner {
					inner[i] = packet(base(ownA[0]), base(ownB[0]), 17, uint16(1+i%16), dport, DefaultMTU)
				}
				// Without the pipe the read loop opens the packets in place, so the packets
				// are sealed again after each use, with new sequence numbers.
				pkts := make([][]byte, 64*pipeSlots)
				sealAll := func() {
					for i := range pkts {
						pkts[i] = seal(x, inner[i%len(inner)])[addrLen:]
					}
				}
				sealAll()
				from := net.UDPAddrFromAddrPort(addrOf(x.tr))
				// The timer stops only after the pipe has counted all packets that it got.
				start, sent := counted(y.b.Stats()), uint64(0)
				wait := func() {
					for counted(y.b.Stats())-start < sent {
						runtime.Gosched()
					}
				}
				b.SetBytes(int64(pipeSlots * DefaultMTU))
				b.ReportAllocs()
				b.ResetTimer()
				i := 0
				for range b.N {
					if i == len(pkts) {
						wait()
						b.StopTimer()
						sealAll()
						i = 0
						b.StartTimer()
					}
					for _, p := range pkts[i : i+pipeSlots] {
						y.b.demux.Handle(p, from)
					}
					y.b.demux.BatchEnd()
					i += pipeSlots
					sent += pipeSlots
				}
				wait()
				b.StopTimer()
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*pipeSlots), "ns/pkt")
			})
		}
	}
}

// BenchmarkRoundTrip seals one packet and gives it to the receive path, which
// opens it in place.
func BenchmarkRoundTrip(b *testing.B) {
	for _, to := range []string{"none", "netstack"} {
		b.Run("deliver="+to, func(b *testing.B) {
			x, y := newPair(b)
			offer(b, time.Now(), x, y)
			deliver := func([]byte, int) bool { return true }
			if to == "netstack" {
				// The netstack drops the packet: it has no address.
				ep := nullStack(b)
				deliver = func(buf []byte, off int) bool { return inject(ep, buf[off:]) }
			}
			y.b.drv.Store(fakeDriver(y.b, deliver))
			tx := &driver{b: x.b}
			pkt := packet(x.v4, y.v4, 6, 1, 2, DefaultMTU)
			phy := make([]byte, 2048)
			from := peerUDP(y.b)
			b.SetBytes(int64(len(pkt)))
			b.ReportAllocs()
			for b.Loop() {
				n, _ := tx.VirtToPhy(pkt, phy)
				y.b.demux.Handle(phy[addrLen:n], from)
			}
			require.Equal(b, uint64(b.N), y.b.Stats().RxPackets)
		})
	}
}

// nopTun is a TUN device that drops the packets that it writes.
type nopTun struct{ *fakeTun }

func (nopTun) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }

// BenchmarkTunBatch copies 1280 B packets into a TUN batch, and writes each full batch.
func BenchmarkTunBatch(b *testing.B) {
	var bd Binding
	bt := newTunBatch(&tunWriter{dev: nopTun{newFakeTun(1)}}, &bd.stats)
	pkt := packet(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), 6, 1, 2, DefaultMTU)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	for b.Loop() {
		bt.add(pkt)
	}
	bt.flush()
	require.Equal(b, uint64(b.N), bd.Stats().RxPackets)
}

// BenchmarkHandleData opens one QUIC data frame and gives it to a driver, with the MSS
// clamp off and on.
func BenchmarkHandleData(b *testing.B) {
	for _, clamp := range []int{0, DefaultMTU} {
		b.Run(fmt.Sprintf("clamp=%d", clamp), func(b *testing.B) {
			x, y := newPairMTU(b, MaxMTU)
			y.b.SetClampMTU(clamp)
			y.b.drv.Store(fakeDriver(y.b, func([]byte, int) bool { return true }))
			frame := peerconn.EncodeData(nil, testVNI, packet(x.v4, y.v4, 6, 1, 2, DefaultMTU))
			b.SetBytes(int64(len(frame)))
			b.ReportAllocs()
			for b.Loop() {
				y.l.HandleData(frame)
			}
			require.Equal(b, uint64(b.N), y.b.Stats().RxPackets)
		})
	}
}

// BenchmarkWriteFrames sends the PSP packets of 64 flows to a UDP socket, with
// sendmmsg and with one write for each packet, on 1 and 4 lanes.
func BenchmarkWriteFrames(b *testing.B) {
	for _, bc := range []struct {
		batch bool
		lanes int
	}{{true, 1}, {true, 4}, {false, 1}, {false, 4}} {
		b.Run(fmt.Sprintf("sendmmsg=%t/lanes=%d", bc.batch, bc.lanes), func(b *testing.B) {
			x, y := newPairLanes(b, 0, bc.lanes)
			offer(b, time.Now(), x, y)
			sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(b, err)
			defer sink.Close()
			x.peer.SetAddr(sink.LocalAddr().(*net.UDPAddr).AddrPort())
			d := fakeDriver(x.b, nil)
			if !bc.batch {
				d.tx = nil
			}
			frames := make([][]byte, 64)
			for i := range frames {
				frames[i] = make([]byte, 2048)
				n, _ := d.VirtToPhy(packet(x.v4, y.v4, 6, uint16(1000+i), 2, DefaultMTU), frames[i])
				frames[i] = frames[i][:n]
			}
			b.SetBytes(int64(len(frames) * (len(frames[0]) - addrLen)))
			b.ReportAllocs()
			sent := uint64(0)
			for b.Loop() {
				_, _ = d.WriteFrames(frames)
				sent += uint64(len(frames))
			}
			// The lane senders send after WriteFrames returns.
			require.Len(b, lanePacketsAt(b, x.b, sent), bc.lanes)
			require.Zero(b, x.b.Stats().TxDrops)
		})
	}
}

// benchSet is the frames of one set of BenchmarkLaneQueue.
type benchSet struct {
	frames [][]byte
	k      *netstack.Kept
}

// BenchmarkLaneQueue measures the write of 1280 B packets to a lane queue,
// copied or kept. With cold, another goroutine writes each one first.
func BenchmarkLaneQueue(b *testing.B) {
	for _, bc := range []struct{ kept, cold bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		b.Run(fmt.Sprintf("kept=%t/cold=%t", bc.kept, bc.cold), func(b *testing.B) {
			x, y := newPair(b)
			offer(b, time.Now(), x, y)
			d := fakeDriver(x.b, nil)
			defer d.Close()
			l := d.newLane(0, nil)
			d.lanes[0] = l
			go func() {
				for {
					select {
					case q := <-l.work:
						q.done()
						l.free <- q
					case <-d.done:
						return
					}
				}
			}()
			// A warm set stays in the cache of the sender. Cold sets go around
			// as the sets of a pipe do.
			sets := 1
			if bc.cold {
				sets = 32
			}
			free := make(chan *benchSet, sets)
			full := free
			frame := seal(x, packet(x.v4, y.v4, 6, 1, 2, DefaultMTU))
			for range sets {
				s := &benchSet{frames: make([][]byte, laneFrames)}
				for i := range s.frames {
					s.frames[i] = bytes.Clone(frame)
				}
				s.k = netstack.NewKept(func() { free <- s })
				free <- s
			}
			if bc.cold {
				full = make(chan *benchSet, sets)
				go func() {
					for {
						select {
						case s := <-free:
							for _, f := range s.frames {
								for i := addrLen; i < len(f); i += 64 {
									f[i]++
								}
							}
							full <- s
						case <-d.done:
							return
						}
					}
				}()
			}
			b.SetBytes(int64(laneFrames * (len(frame) - addrLen)))
			b.ReportAllocs()
			var spent time.Duration
			for b.Loop() {
				s := <-full
				start := time.Now()
				var err error
				if bc.kept {
					// The sender is a user of the frames until the write returns.
					s.k.Keep()
					_, err = d.WriteKept(s.frames, s.k)
					s.k.Release()
				} else {
					_, err = d.WriteFrames(s.frames)
				}
				spent += time.Since(start)
				if err != nil {
					b.Fatal(err)
				}
				if !bc.kept {
					free <- s
				}
			}
			b.ReportMetric(float64(spent.Nanoseconds())/float64(b.N*laneFrames), "ns/packet")
		})
	}
}

// BenchmarkThroughput sends TCP from one netstack to another, directly, on 1
// or 4 flows.
func BenchmarkThroughput(b *testing.B) {
	for _, flows := range []int{1, 4} {
		b.Run(fmt.Sprintf("direct/flows=%d", flows), func(b *testing.B) {
			benchThroughput(b, flows)
		})
	}
}

func benchThroughput(b *testing.B, flows int) {
	x, y := newPair(b)
	offer(b, time.Now(), x, y)
	sx, sy := startNetstack(b, x, 4<<20), startNetstack(b, y, 4<<20)

	ln, err := gonet.ListenTCP(sy, fullAddr(y.v4, 5001), protoOf(y.v4))
	require.NoError(b, err)
	defer ln.Close()
	var got atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(counter{&got}, c)
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conns := make([]net.Conn, flows)
	for i := range conns {
		conns[i], err = gonet.DialContextTCP(ctx, sx, fullAddr(y.v4, 5001), protoOf(y.v4))
		require.NoError(b, err)
	}

	const perOp = 1 << 20
	buf := make([]byte, 64<<10)
	tx0, rx0 := x.b.Stats().TxPackets, y.b.Stats().RxPackets
	nicTx0, nicRx0 := sx.NICInfo()[1].Stats.Tx.Packets.Value(), sy.NICInfo()[1].Stats.Rx.Packets.Value()
	b.SetBytes(perOp)
	b.ResetTimer()
	start := time.Now()
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Go(func() {
			for left := int64(b.N) * perOp / int64(flows); left > 0; left -= int64(len(buf)) {
				if _, err := c.Write(buf[:min(left, int64(len(buf)))]); err != nil {
					b.Error(err)
					return
				}
			}
			_ = c.Close()
		})
	}
	wg.Wait()
	total := int64(b.N) * perOp / int64(flows) * int64(flows)
	for got.Load() < total && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	elapsed := time.Since(start)
	b.StopTimer()
	require.Equal(b, total, got.Load(), "x %+v; y %+v", x.b.Stats(), y.b.Stats())
	b.ReportMetric(float64(total)*8/elapsed.Seconds()/1e9, "Gbit/s")
	// Data packets that the sender sent and the receiver did not open.
	tx, rx := x.b.Stats().TxPackets-tx0, y.b.Stats().RxPackets-rx0
	if tx > 0 {
		b.ReportMetric(100*float64(tx-min(tx, rx))/float64(tx), "loss%")
	}
	// The packets of the binding for each packet of the NIC: GSO on the
	// sender, GRO on the receiver.
	if n := sx.NICInfo()[1].Stats.Tx.Packets.Value() - nicTx0; n > 0 {
		b.ReportMetric(float64(tx)/float64(n), "tx/gso")
	}
	if n := sy.NICInfo()[1].Stats.Rx.Packets.Value() - nicRx0; n > 0 {
		b.ReportMetric(float64(rx)/float64(n), "rx/gro")
	}
}

// counter counts the bytes written to it.
type counter struct{ n *atomic.Int64 }

func (c counter) Write(p []byte) (int, error) {
	c.n.Add(int64(len(p)))
	return len(p), nil
}
