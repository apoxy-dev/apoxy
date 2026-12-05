// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var floodRate = flag.Int("flood_rate", defaultFloodRate, "packets each second of the flood process of TestFlood")

const (
	// floodEnv has the config of the flood process. TestFlood starts the test binary again with it.
	floodEnv = "PSP_FLOOD_SENDER"
	// floodTime is the time that the real session sends in TestFlood.
	floodTime = time.Second
	// realSize is the size of the inner packets of the real session. The flood packets have the
	// size of its PSP packets.
	realSize = 1200
	// floodSenders is the sockets of the flood process. Each one sends a part of the flood.
	floodSenders = 4
	// pingEvery is the time between two QUIC datagrams on the agent socket.
	pingEvery = 5 * time.Millisecond
	// maxLoss is the most packets of the real session that a flood can drop, in percent.
	maxLoss = 1
	// maxDelay is the most p99 delay of the real session and of the QUIC datagrams.
	maxDelay = 50 * time.Millisecond
)

// The kinds of flood.
const (
	floodNone       = "none"
	floodUnknownSPI = "unknown SPI" // PSP packets with random SPIs.
	// floodBadTag is PSP packets with the SPI of the real session and a random ICV, from 127.0.0.2:
	// a loopback address that the peer does not send from.
	floodBadTag = "bad tag"
	// floodPeerTag is floodBadTag from the IP address of the peer: the binding opens each one.
	floodPeerTag = "bad tag from the peer IP"
)

// floodConfig is the config of the flood process.
type floodConfig struct {
	Kind     string
	Target   netip.AddrPort // The agent socket.
	Rate     int            // Packets each second.
	Time     time.Duration  // The send time.
	Template []byte         // A PSP packet of the real session.
}

// TestFlood floods an agent socket from another process while a real session and a QUIC connection
// use it. They must keep their packets and a low delay.
func TestFlood(t *testing.T) {
	if testing.Short() {
		t.Skip("the flood test sends for some seconds")
	}
	modes := []struct {
		name  string
		opens int
	}{
		{name: "pipe", opens: openWorkers(runtime.GOMAXPROCS(0))},
		{name: "no pipe", opens: noPipe},
	}
	for _, m := range modes {
		for _, kind := range []string{floodNone, floodUnknownSPI, floodBadTag, floodPeerTag} {
			t.Run(m.name+"/"+kind, func(t *testing.T) { runFlood(t, m.opens, kind) })
		}
	}
}

// runFlood runs one case of TestFlood.
func runFlood(t *testing.T, opens int, kind string) {
	if kind == floodBadTag && !otherLoopback() {
		t.Skip("the flood needs a loopback address other than 127.0.0.1, as Linux has")
	}
	a, b := newPair(t)
	offer(t, time.Now(), a, b)
	start := time.Now()
	total := realRate*int(floodTime/time.Millisecond)/1000 + 1
	rec := &floodRecorder{start: start, delays: make([]time.Duration, total), seen: make([]bool, total)}
	ep := channel.New(16, DefaultMTU, "")
	ep.Attach(rec)
	t.Cleanup(ep.Close)
	useNetstack(t, b, ep, min(runtime.GOMAXPROCS(0), maxInjectWorkers), opens)
	qb, qr := quicPair(t, b.tr, newTransport(t, nil))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go echoDatagrams(ctx, qr)

	pkts := make([][]byte, 64)
	for i := range pkts {
		pkts[i] = packet(a.v4, b.v4, 17, 1, 2, realSize)
	}
	// The first packet starts the session before the flood.
	putSeq(pkts[0], 0, start)
	template := seal(a, pkts[0])[addrLen:]
	_, err := a.b.Send(pkts[:1])
	require.NoError(t, err)
	require.Eventually(t, func() bool { return rec.count() == 1 }, 5*time.Second, time.Millisecond)

	var flooded func() float64
	if kind != floodNone {
		flooded = startFlood(t, floodConfig{Kind: kind, Target: addrOf(b.tr), Rate: *floodRate, Time: floodTime + time.Second, Template: template})
	}
	before, cpu0, t0 := b.b.Stats(), cpuTime(), time.Now()
	pings := ping(ctx, qb)
	sent := 1
	tick := time.NewTicker(time.Millisecond)
	for time.Since(t0) < floodTime && sent < total {
		<-tick.C
		due := min(total, 1+realRate*int(time.Since(t0)/time.Microsecond)/1_000_000)
		for sent < due {
			n := min(due-sent, len(pkts))
			for i := range n {
				putSeq(pkts[i], uint32(sent+i), start)
			}
			m, err := a.b.Send(pkts[:n])
			require.NoError(t, err)
			sent += n
			require.Equal(t, n, m, "the real session sends each packet")
		}
	}
	tick.Stop()
	got := settle(t, func() uint64 { return uint64(rec.count()) })
	cpu, elapsed, after := cpuTime()-cpu0, time.Since(t0), b.b.Stats()
	rtts, pinged, failed := pings()
	cancel()
	rate := 0.0
	if flooded != nil {
		rate = flooded()
	}
	require.Positive(t, pinged, "QUIC datagrams to send")

	delays := rec.sorted()
	unknown, limited, auth := floodDrops(sub(after, before))
	lost := uint64(sent) - got
	t.Logf("flood %.0f/s; real session: %d sent, %d lost, delay p50 %v p99 %v max %v; CPU %.2f cores; drops: unknown_spi %d, open_limit %d, auth %d; QUIC datagrams: %d/%d, %d failed sends, RTT p50 %v p99 %v max %v",
		rate, sent, lost, percentile(delays, 50), percentile(delays, 99), percentile(delays, 100),
		cpu.Seconds()/elapsed.Seconds(), unknown, limited, auth,
		len(rtts), pinged, failed, percentile(rtts, 50), percentile(rtts, 99), percentile(rtts, 100))
	assert.LessOrEqual(t, lost*100, uint64(sent)*maxLoss, "packets of the real session that the flood dropped")
	assert.Less(t, percentile(delays, 99), maxDelay, "the p99 delay of the real session")
	assert.GreaterOrEqual(t, len(rtts)*100, pinged*(100-maxLoss), "QUIC datagrams that came back")
	assert.Less(t, percentile(rtts, 99), maxDelay, "the p99 RTT of the QUIC connection")
	checkFloodDrops(t, kind, unknown, limited, auth, elapsed)
	if kind != floodNone {
		// The kernel can drop flood packets, but at least a tenth of them reach the binding.
		assert.GreaterOrEqual(t, float64(unknown+limited+auth), rate*elapsed.Seconds()/10, "flood packets that the binding read")
	}
}

// floodDrops returns the drops of the stats st: unknown SPI, open limit and failed opens.
func floodDrops(st Stats) (unknown, limited, auth uint64) {
	return st.RxUnknownSPI, st.RxOpenLimit, st.RxAuth
}

// checkFloodDrops checks the drops of a flood of kind over the time elapsed. A binding opens at most
// openBurst packets from other addresses than their peer at one time, and openRate each second.
func checkFloodDrops(t *testing.T, kind string, unknown, limited, auth uint64, elapsed time.Duration) {
	maxAuth := uint64(openBurst) + uint64(openRate)*uint64(elapsed/time.Second+1)
	switch kind {
	case floodNone:
		assert.Zero(t, unknown+limited+auth, "drops with no flood")
	case floodUnknownSPI:
		assert.Positive(t, unknown, "unknown_spi drops")
		assert.Zero(t, limited+auth, "open_limit and auth drops")
	case floodBadTag:
		assert.Positive(t, limited, "open_limit drops")
		assert.LessOrEqual(t, auth, maxAuth, "flood packets that the agent opened")
	case floodPeerTag:
		assert.Positive(t, auth, "auth drops")
		assert.Zero(t, unknown+limited, "unknown_spi and open_limit drops")
	}
}

// otherLoopback reports whether this host can send from 127.0.0.2, as Linux can.
func otherLoopback() bool {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// putSeq writes the sequence number seq and the time since start into the inner packet pkt.
func putSeq(pkt []byte, seq uint32, start time.Time) {
	binary.BigEndian.PutUint32(pkt[28:], seq)
	binary.BigEndian.PutUint64(pkt[32:], uint64(time.Since(start)))
}

// floodRecorder keeps the delay of each inner packet of the real session that the netstack gets.
type floodRecorder struct {
	start  time.Time
	mu     sync.Mutex
	delays []time.Duration
	seen   []bool
	n      int
}

func (r *floodRecorder) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkb *stack.PacketBuffer) {
	now := time.Since(r.start)
	v := pkb.ToView()
	defer v.Release()
	b := v.AsSlice()
	if len(b) < 40 {
		return
	}
	seq := int(binary.BigEndian.Uint32(b[28:]))
	r.mu.Lock()
	defer r.mu.Unlock()
	if seq < len(r.seen) && !r.seen[seq] {
		r.seen[seq] = true
		r.delays[seq] = now - time.Duration(binary.BigEndian.Uint64(b[32:]))
		r.n++
	}
}

func (*floodRecorder) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

func (r *floodRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n
}

// sorted returns the delays of the packets after the first one, in order.
func (r *floodRecorder) sorted() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	var d []time.Duration
	for i := 1; i < len(r.seen); i++ {
		if r.seen[i] {
			d = append(d, r.delays[i])
		}
	}
	slices.Sort(d)
	return d
}

// percentile returns a percentile of the sorted durations, or zero.
func percentile(sorted []time.Duration, percent int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[min(len(sorted)-1, len(sorted)*percent/100)]
}

// cpuTime returns the user and system CPU time of the process.
func cpuTime() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// echoDatagrams sends each QUIC datagram of the connection back, until ctx ends.
func echoDatagrams(ctx context.Context, conn *quic.Conn) {
	for {
		d, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		_ = conn.SendDatagram(d)
	}
}

// ping sends a datagram each pingEvery until the returned function runs. That function returns the
// sorted RTTs of the datagrams that came back, the datagrams that it tried, and the failed sends.
func ping(ctx context.Context, conn *quic.Conn) func() ([]time.Duration, int, int) {
	ctx, cancel := context.WithCancel(ctx)
	sendCtx, stopSend := context.WithCancel(ctx)
	var (
		mu           sync.Mutex
		rtts         []time.Duration
		tried        int
		failed       int
		recvs, sends sync.WaitGroup
	)
	start := time.Now()
	recvs.Go(func() {
		for {
			d, err := conn.ReceiveDatagram(ctx)
			if err != nil || len(d) < 8 {
				return
			}
			rtt := time.Since(start) - time.Duration(binary.BigEndian.Uint64(d))
			mu.Lock()
			rtts = append(rtts, rtt)
			mu.Unlock()
		}
	})
	sends.Go(func() {
		tick := time.NewTicker(pingEvery)
		defer tick.Stop()
		for {
			select {
			case <-sendCtx.Done():
				return
			case <-tick.C:
			}
			// A full send queue does not wait: it is a failed send at the time of its tick.
			err := conn.TrySendDatagram(binary.BigEndian.AppendUint64(nil, uint64(time.Since(start))))
			mu.Lock()
			tried++
			if err != nil {
				failed++
			}
			mu.Unlock()
		}
	})
	return func() ([]time.Duration, int, int) {
		// The sender stops first, so that each datagram has this time to come back.
		stopSend()
		sends.Wait()
		time.Sleep(maxDelay)
		cancel()
		recvs.Wait()
		slices.Sort(rtts)
		return rtts, tried, failed
	}
}

// startFlood starts the flood process with its config, and returns when it sends. The returned
// function waits for the process to end, and returns the packets that it sent each second.
func startFlood(t *testing.T, config floodConfig) func() float64 {
	t.Helper()
	cfg, err := json.Marshal(config)
	require.NoError(t, err)
	cmd := exec.Command(os.Args[0], "-test.run=^TestFloodSender$", "-test.count=1")
	cmd.Env = append(os.Environ(), floodEnv+"="+string(cfg))
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	lines := make(chan string)
	go func() {
		defer close(lines)
		s := bufio.NewScanner(out)
		for s.Scan() {
			lines <- s.Text()
		}
	}()
	// wait reads the lines that are left, so that the reader ends, and then waits for the process.
	var once sync.Once
	var waitErr error
	wait := func() error {
		once.Do(func() {
			for range lines {
			}
			waitErr = cmd.Wait()
		})
		return waitErr
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = wait()
	})
	require.Equal(t, "ready", <-lines, "the flood process starts")
	return func() float64 {
		var sent, ns int64
		for l := range lines {
			if _, err := fmt.Sscanf(l, "sent %d %d", &sent, &ns); err == nil {
				break
			}
		}
		require.NoError(t, wait(), "the flood process")
		require.Positive(t, ns, "the send time of the flood process")
		return float64(sent) / time.Duration(ns).Seconds()
	}
}

// TestFloodSender is the flood process of TestFlood, and does work only in the process that
// TestFlood starts. It does not skip, because the VPC test jobs fail on a skipped test.
func TestFloodSender(t *testing.T) {
	env := os.Getenv(floodEnv)
	if env == "" {
		return
	}
	var c floodConfig
	require.NoError(t, json.NewDecoder(strings.NewReader(env)).Decode(&c))
	conns := make([]*net.UDPConn, floodSenders)
	ip := net.IPv4(127, 0, 0, 1)
	if c.Kind == floodBadTag {
		ip = net.IPv4(127, 0, 0, 2)
	}
	for i := range conns {
		var err error
		conns[i], err = net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		require.NoError(t, err)
		defer conns[i].Close()
	}
	fmt.Println("ready")
	start := time.Now()
	var sent atomic.Int64
	var wg sync.WaitGroup
	for _, conn := range conns {
		wg.Go(func() { sent.Add(int64(floodFrom(conn, c, start))) })
	}
	wg.Wait()
	fmt.Printf("sent %d %d\n", sent.Load(), time.Since(start).Nanoseconds())
}

// floodFrom sends the flood of config from conn, at a part of the rate of the flood from start, and
// returns the packets sent.
func floodFrom(conn *net.UDPConn, config floodConfig, start time.Time) int {
	pkt := slices.Clone(config.Template)
	icv := len(pkt) - 16
	rate := int64(config.Rate / floodSenders)
	tried, sent := 0, 0
	for elapsed := time.Duration(0); elapsed < config.Time; elapsed = time.Since(start) {
		due := int(rate * int64(elapsed) / int64(time.Second))
		if tried >= due {
			time.Sleep(50 * time.Microsecond)
			continue
		}
		for range min(due-tried, 64) {
			switch config.Kind {
			case floodUnknownSPI:
				binary.BigEndian.PutUint32(pkt[4:], rand.Uint32())
			case floodBadTag, floodPeerTag:
				binary.BigEndian.PutUint64(pkt[icv:], rand.Uint64())
				binary.BigEndian.PutUint64(pkt[icv+8:], rand.Uint64())
			}
			tried++
			if _, err := conn.WriteToUDPAddrPort(pkt, config.Target); err == nil {
				sent++
			}
		}
	}
	return sent
}

// TestFloodHandle gives the demux of a binding the packets of a real session from its peer, each
// with many bad packets from other addresses. Each real packet arrives, and few bad packets open.
func TestFloodHandle(t *testing.T) {
	const (
		packets = 2000
		badEach = 50
	)
	x, y := newPair(t)
	offer(t, time.Now(), x, y)
	var got atomic.Int64
	y.b.drv.Store(fakeDriver(y.b, func([]byte, int) bool { got.Add(1); return true }))
	realFrom := net.UDPAddrFromAddrPort(addrOf(x.tr))
	bad := seal(x, packet(x.v4, y.v4, 17, 1, 2, 200))[addrLen:]
	buf := make([]byte, len(bad))
	r := rand.New(rand.NewPCG(1, 2))
	began := time.Now()
	for range packets {
		y.b.demux.Handle(seal(x, packet(x.v4, y.v4, 17, 1, 2, 200))[addrLen:], realFrom)
		for range badEach {
			copy(buf, bad)
			binary.BigEndian.PutUint64(buf[len(buf)-8:], r.Uint64())
			y.b.demux.Handle(buf, &net.UDPAddr{IP: net.IPv4(198, 51, 100, byte(r.Uint32())), Port: 1024 + r.IntN(60000)})
		}
	}
	elapsed := time.Since(began)
	st := y.b.Stats()
	limit := uint64(openBurst) + uint64(elapsed.Seconds()*openRate) + 1
	t.Logf("%d bad packets in %v: open_limit %d, auth %d (at most %d)", packets*badEach, elapsed, st.RxOpenLimit, st.RxAuth, limit)
	assert.Equal(t, int64(packets), got.Load(), "packets of the session that arrived")
	assert.Equal(t, uint64(packets*badEach), st.RxOpenLimit+st.RxAuth, "bad packets that dropped")
	assert.GreaterOrEqual(t, st.RxAuth, uint64(openBurst), "bad packets that the binding opened")
	assert.LessOrEqual(t, st.RxAuth, limit, "bad packets that the binding opened")
}

// BenchmarkFlood gives flood packets to the demux of a binding with no pipe: a bad ICV from another
// address or from the peer IP, or a random SPI. One op is one packet.
func BenchmarkFlood(b *testing.B) {
	for _, kind := range []string{floodBadTag, floodPeerTag, floodUnknownSPI} {
		b.Run(kind, func(b *testing.B) {
			x, y := newPair(b)
			offer(b, time.Now(), x, y)
			y.b.drv.Store(fakeDriver(y.b, func([]byte, int) bool { return true }))
			pkt := seal(x, packet(x.v4, y.v4, 17, 1, 2, realSize))[addrLen:]
			if kind == floodUnknownSPI {
				binary.BigEndian.PutUint32(pkt[4:], 0x8000_0000|rand.Uint32())
			} else {
				pkt[len(pkt)-1] ^= 0xff
			}
			from := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 1000}
			if kind == floodPeerTag {
				from = net.UDPAddrFromAddrPort(netip.AddrPortFrom(addrOf(x.tr).Addr(), 1000))
			}
			buf := make([]byte, len(pkt))
			b.SetBytes(int64(len(pkt)))
			b.ReportAllocs()
			for b.Loop() {
				copy(buf, pkt)
				y.b.demux.Handle(buf, from)
			}
		})
	}
}
