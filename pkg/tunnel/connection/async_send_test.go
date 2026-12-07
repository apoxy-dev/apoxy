package connection

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/tunnel/metrics"
)

// sendHarness is the inner connection, the onICMP callback and the buffer
// release of an asyncSendConn under test. It records each buffer it sees.
type sendHarness struct {
	a *asyncSendConn
	// icmp tells which packets get an ICMP reply from the inner write.
	icmp func(seq uint16) bool

	hold        chan struct{} // When hold is not nil, the first write waits for it.
	entered     chan struct{} // entered closes when the first write starts.
	icmpHold    chan struct{} // When icmpHold is not nil, the first onICMP waits for it.
	icmpEntered chan struct{} // icmpEntered closes when the first onICMP starts.
	holdOnce    sync.Once
	icmpOnce    sync.Once
	// closeLetsWriteGo makes the inner close let the held write go, as a real connection does.
	closeLetsWriteGo bool
	closes           atomic.Int32 // closes counts the inner closes.
	closeErr         error        // closeErr is the result of the inner close.

	mu        sync.Mutex
	sent      map[uint16][]byte // The bytes of each packet that the test wrote.
	bufOf     map[uint16]*byte  // The backing array that the inner write got for each packet.
	written   map[*byte]uint16
	writeDone map[*byte]bool
	icmpCalls map[uint16]int
	released  map[*byte]int
	writes    int
	icmps     int
	errs      []string
}

func newSendHarness(t *testing.T, holdWrite, holdICMP bool, icmp func(uint16) bool) *sendHarness {
	h := &sendHarness{
		icmp:        icmp,
		entered:     make(chan struct{}),
		icmpEntered: make(chan struct{}),
		sent:        make(map[uint16][]byte),
		bufOf:       make(map[uint16]*byte),
		written:     make(map[*byte]uint16),
		writeDone:   make(map[*byte]bool),
		icmpCalls:   make(map[uint16]int),
		released:    make(map[*byte]int),
	}
	if h.icmp == nil {
		h.icmp = func(uint16) bool { return false }
	}
	if holdWrite {
		h.hold = make(chan struct{})
	}
	if holdICMP {
		h.icmpHold = make(chan struct{})
	}
	h.a = newAsyncSendConn(h, "send-test", h.onICMP)
	// The sender reads release only after it receives a packet, so this write comes first.
	h.a.release = h.release
	t.Cleanup(func() {
		h.letWriteGo()
		h.letICMPGo()
		_ = h.close(t)
	})
	return h
}

// close calls Close, and fails the test when Close does not return in 5s.
func (h *sendHarness) close(t *testing.T) error {
	closed := make(chan error, 1)
	go func() { closed <- h.a.Close() }()
	select {
	case err := <-closed:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("no return from Close after 5s")
		return nil
	}
}

func (h *sendHarness) String() string { return "send-test" }

func (h *sendHarness) ReadPacket([]byte) (int, error) { return 0, net.ErrClosed }

func (h *sendHarness) Close() error {
	h.closes.Add(1)
	if h.closeLetsWriteGo {
		h.letWriteGo()
	}
	return h.closeErr
}

func (h *sendHarness) errorf(format string, args ...any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.errs = append(h.errs, fmt.Sprintf(format, args...))
}

// WritePacket checks p when it starts and again just before it returns.
func (h *sendHarness) WritePacket(p []byte) ([]byte, error) {
	seq := binary.BigEndian.Uint16(p)
	id := &p[:1][0]
	h.mu.Lock()
	if cap(p) != len(p) {
		h.errs = append(h.errs, fmt.Sprintf("packet %d: the inner write can see %d bytes after the packet", seq, cap(p)-len(p)))
	}
	if h.released[id] > 0 {
		h.errs = append(h.errs, fmt.Sprintf("packet %d: the inner write got a released buffer", seq))
	}
	h.written[id] = seq
	h.bufOf[seq] = id
	h.writes++
	first := h.writes == 1
	h.mu.Unlock()

	h.checkIntact(seq, p, "at the start of the write")
	if first {
		close(h.entered)
		if h.hold != nil {
			<-h.hold
		}
	}
	h.checkIntact(seq, p, "at the end of the write")

	h.mu.Lock()
	h.writeDone[id] = true
	h.mu.Unlock()
	if h.icmp(seq) {
		reply := make([]byte, 2)
		binary.BigEndian.PutUint16(reply, seq)
		return reply, nil
	}
	return nil, nil
}

func (h *sendHarness) checkIntact(seq uint16, p []byte, when string) {
	h.mu.Lock()
	want := h.sent[seq]
	h.mu.Unlock()
	if !bytes.Equal(p, want) {
		h.errorf("packet %d is not intact %s", seq, when)
	}
}

func (h *sendHarness) onICMP(icmp []byte) {
	seq := binary.BigEndian.Uint16(icmp)
	h.mu.Lock()
	h.icmps++
	first := h.icmps == 1
	h.mu.Unlock()
	if first {
		close(h.icmpEntered)
		if h.icmpHold != nil {
			<-h.icmpHold
		}
	}
	h.mu.Lock()
	h.icmpCalls[seq]++
	h.mu.Unlock()
}

// release records b and then overwrites it, as the next user of a pool buffer does.
func (h *sendHarness) release(b *[]byte) {
	id := &(*b)[:1][0]
	h.mu.Lock()
	defer h.mu.Unlock()
	h.released[id]++
	if seq, ok := h.written[id]; ok {
		if !h.writeDone[id] {
			h.errs = append(h.errs, fmt.Sprintf("packet %d: release before the inner write returned", seq))
		}
		if h.icmp(seq) && h.icmpCalls[seq] == 0 {
			h.errs = append(h.errs, fmt.Sprintf("packet %d: release before onICMP returned", seq))
		}
	}
	full := (*b)[:cap(*b)]
	for i := range full {
		full[i] = 0xee
	}
}

// packet makes packet seq with size bytes and records it.
func (h *sendHarness) packet(seq uint16, size int) []byte {
	pkt := make([]byte, size)
	binary.BigEndian.PutUint16(pkt, seq)
	for i := 2; i < size; i++ {
		pkt[i] = byte(int(seq) + i)
	}
	h.mu.Lock()
	h.sent[seq] = bytes.Clone(pkt)
	h.mu.Unlock()
	return pkt
}

// write makes packet seq with size bytes, records it and writes it.
func (h *sendHarness) write(t *testing.T, seq uint16, size int) []byte {
	pkt := h.packet(seq, size)
	_, err := h.a.WritePacket(pkt)
	require.NoError(t, err)
	return pkt
}

func (h *sendHarness) letWriteGo() {
	h.holdOnce.Do(func() {
		if h.hold != nil {
			close(h.hold)
		}
	})
}

func (h *sendHarness) letICMPGo() {
	h.icmpOnce.Do(func() {
		if h.icmpHold != nil {
			close(h.icmpHold)
		}
	})
}

// releases returns how many times the buffer of packet seq was released.
func (h *sendHarness) releases(seq uint16) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, ok := h.bufOf[seq]
	if !ok {
		return 0
	}
	return h.released[id]
}

func (h *sendHarness) allReleases() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, c := range h.released {
		n += c
	}
	return n
}

// check closes the sender and checks that each written or dropped buffer was released one
// time. drops and rejected count the packets that WritePacket dropped with and without a buffer.
func (h *sendHarness) check(t *testing.T, drops, rejected int) {
	require.ErrorIs(t, h.close(t), h.closeErr)
	h.mu.Lock()
	defer h.mu.Unlock()
	require.Empty(t, h.errs)
	require.Len(t, h.written, len(h.sent)-drops-rejected, "packets that the inner connection got")
	dropped := 0
	for id, n := range h.released {
		require.Equal(t, 1, n, "releases of one buffer")
		if _, ok := h.written[id]; !ok {
			dropped++
		}
	}
	require.Equal(t, drops, dropped, "released buffers of dropped packets")
	for id, seq := range h.written {
		require.Equal(t, 1, h.released[id], "releases of the buffer of packet %d", seq)
		if h.icmp(seq) {
			require.Equal(t, 1, h.icmpCalls[seq], "onICMP calls for packet %d", seq)
		}
	}
}

func queueFullDrops() float64 {
	return testutil.ToFloat64(metrics.TunnelPacketsDropped.WithLabelValues("async_send_queue_full"))
}

func closedDrops() float64 {
	return testutil.ToFloat64(metrics.TunnelPacketsDropped.WithLabelValues("async_send_closed"))
}

// Each buffer that the sender sends or that WritePacket drops is released one
// time: after the inner write and onICMP return, or at once at the drop.
func TestAsyncSendBuffers(t *testing.T) {
	cases := []struct {
		name      string
		holdWrite bool
		holdICMP  bool
		icmp      func(seq uint16) bool
		drops     int // Drops because the queue is full.
		rejected  int // Drops because Close ran before WritePacket.
		run       func(t *testing.T, h *sendHarness)
	}{
		{
			name:      "caller changes its packet after WritePacket returns",
			holdWrite: true,
			run: func(t *testing.T, h *sendHarness) {
				small := h.write(t, 1, 100)
				large := h.write(t, 2, defaultMTU+500)
				waitFor(t, h.entered, "write")
				for _, pkt := range [][]byte{small, large} {
					for i := range pkt {
						pkt[i] = 0xff
					}
				}
				h.letWriteGo()
			},
		},
		{
			name:      "inner write blocks while more packets fill the queue",
			holdWrite: true,
			drops:     300 - asyncSendQueueSize,
			run: func(t *testing.T, h *sendHarness) {
				h.write(t, 1, 1400)
				waitFor(t, h.entered, "write")
				for seq := uint16(2); seq <= 301; seq++ {
					h.write(t, seq, 1400)
				}
				require.Zero(t, h.releases(1), "release while the inner write is in progress")
				h.letWriteGo()
			},
		},
		{
			name:     "onICMP blocks",
			holdICMP: true,
			icmp:     func(seq uint16) bool { return seq == 1 },
			run: func(t *testing.T, h *sendHarness) {
				h.write(t, 1, 100)
				waitFor(t, h.icmpEntered, "onICMP")
				require.Zero(t, h.releases(1), "release while onICMP is in progress")
				h.letICMPGo()
			},
		},
		{
			name:      "close sends the packets in the queue",
			holdWrite: true,
			icmp:      func(seq uint16) bool { return seq%2 == 0 },
			run: func(t *testing.T, h *sendHarness) {
				h.write(t, 1, 1400)
				waitFor(t, h.entered, "write")
				for seq := uint16(2); seq <= 51; seq++ {
					h.write(t, seq, 1400)
				}
				closed := make(chan error, 1)
				go func() { closed <- h.a.Close() }()
				// The sender can select stop while packets wait; then the drain loop sends them.
				// The chance that it sends all 50 before it selects stop is 2 to the power -50.
				waitFor(t, h.a.stop, "stop")
				h.letWriteGo()
				select {
				case err := <-closed:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("no return from Close after 5s")
				}
			},
		},
		{
			name:      "full queue drops the packet",
			holdWrite: true,
			drops:     1,
			run: func(t *testing.T, h *sendHarness) {
				h.write(t, 1, 1400)
				waitFor(t, h.entered, "write")
				before := queueFullDrops()
				for seq := uint16(2); seq <= asyncSendQueueSize+1; seq++ {
					h.write(t, seq, 1400)
				}
				require.Equal(t, before, queueFullDrops(), "drops before the queue is full")
				h.write(t, asyncSendQueueSize+2, 1400)
				require.Equal(t, before+1, queueFullDrops(), "drops after the queue is full")
				require.Equal(t, 1, h.allReleases(), "release of the dropped buffer")
				h.letWriteGo()
			},
		},
		{
			name: "close while a writer is after the closed check",
			run: func(t *testing.T, h *sendHarness) {
				paused := make(chan struct{})
				resume := make(chan struct{})
				letWriterGo := sync.OnceFunc(func() { close(resume) })
				defer letWriterGo()
				h.a.afterClosedCheck = func() {
					close(paused)
					<-resume
				}
				waiting := make(chan struct{})
				h.a.closeWaits = func() { close(waiting) }
				pkt := h.packet(1, 1400)
				wrote := make(chan struct{})
				go func() {
					defer close(wrote)
					_, _ = h.a.WritePacket(pkt)
				}()
				waitFor(t, paused, "closed check")
				closed := make(chan error, 1)
				go func() { closed <- h.a.Close() }()
				// The old code stops the sender here, before the writer can send its packet.
				select {
				case <-h.a.done:
				case <-waiting:
				case <-time.After(5 * time.Second):
					t.Fatal("Close did not stop the sender or wait for the writer after 5s")
				}
				letWriterGo()
				waitFor(t, wrote, "WritePacket")
				select {
				case err := <-closed:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("no return from Close after 5s")
				}
			},
		},
		{
			name:      "inner write returns only after the inner close",
			holdWrite: true,
			run: func(t *testing.T, h *sendHarness) {
				h.closeLetsWriteGo = true
				h.write(t, 1, 1400)
				waitFor(t, h.entered, "write")
				h.write(t, 2, 1400)
				require.NoError(t, h.close(t))
			},
		},
		{
			name: "two Close calls at the same time",
			run: func(t *testing.T, h *sendHarness) {
				h.closeErr = errors.New("inner close failed")
				h.write(t, 1, 1400)
				start := make(chan struct{})
				closed := make(chan error, 2)
				for range 2 {
					go func() {
						<-start
						closed <- h.a.Close()
					}()
				}
				close(start)
				for range 2 {
					select {
					case err := <-closed:
						require.ErrorIs(t, err, h.closeErr)
					case <-time.After(5 * time.Second):
						t.Fatal("no return from Close after 5s")
					}
				}
				require.Equal(t, int32(1), h.closes.Load(), "inner closes")
			},
		},
		{
			name:     "write after Close",
			rejected: 1,
			run: func(t *testing.T, h *sendHarness) {
				require.NoError(t, h.close(t))
				h.write(t, 1, 1400)
			},
		},
		{
			name: "packets of the MTU and larger",
			run: func(t *testing.T, h *sendHarness) {
				h.write(t, 1, defaultMTU)
				h.write(t, 2, defaultMTU+500)
				h.write(t, 3, 64)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newSendHarness(t, tc.holdWrite, tc.holdICMP, tc.icmp)
			before, beforeClosed := queueFullDrops(), closedDrops()
			tc.run(t, h)
			h.check(t, tc.drops, tc.rejected)
			require.Equal(t, before+float64(tc.drops), queueFullDrops(), "queue full drops")
			require.Equal(t, beforeClosed+float64(tc.rejected), closedDrops(), "drops after Close")
		})
	}
}
