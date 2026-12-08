package connection

import (
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/apoxy-dev/apoxy/pkg/tunnel/metrics"
)

// asyncSendQueueSize is the per-connection send-queue depth. 256 packets at
// 1500 bytes each ≈ 384KB per connection — enough to absorb short QUIC
// flow-control stalls without unbounded memory growth.
const asyncSendQueueSize = 256

// sendBufPool holds the copy buffers of the send queues. Each buffer has a
// capacity of defaultMTU bytes.
var sendBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, defaultMTU)
		return &b
	},
}

// putSendBuf puts b back in sendBufPool. A buffer for a packet larger than
// defaultMTU does not go back.
func putSendBuf(b *[]byte) {
	if cap(*b) == defaultMTU {
		sendBufPool.Put(b)
	}
}

// asyncSendConn wraps a Connection with a bounded send queue and a sender goroutine, so a
// slow connection cannot block the one goroutine that writes to all connections.
type asyncSendConn struct {
	Connection

	sendQ  chan *[]byte
	onICMP func([]byte)
	// release takes back a buffer after its send or its drop.
	release func(*[]byte)
	addr    string // for logs/metrics
	// state has closedBit after Close. Its other bits count the writers in WritePacket.
	state atomic.Uint64
	// stop closes when the shutdown started and each writer that joined has left.
	stop chan struct{}
	done chan struct{}
	// closeOnce closes the inner connection one time, and closeErr keeps its result.
	closeOnce sync.Once
	closeErr  error
	// Only tests set these hooks. afterClosedCheck runs in WritePacket after the closed
	// check, and closeWaits runs in stopSender when writers are in WritePacket.
	afterClosedCheck func()
	closeWaits       func()
}

// closedBit is the bit of asyncSendConn.state that Close sets.
const closedBit = uint64(1) << 63

// newAsyncSendConn wraps c with a bounded send queue. The sender goroutine calls onICMP,
// if it is not nil, with each ICMP reply that the inner WritePacket returns.
func newAsyncSendConn(c Connection, addr string, onICMP func([]byte)) *asyncSendConn {
	a := &asyncSendConn{
		Connection: c,
		sendQ:      make(chan *[]byte, asyncSendQueueSize),
		onICMP:     onICMP,
		release:    putSendBuf,
		addr:       addr,
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
	go a.run()
	return a
}

func (a *asyncSendConn) run() {
	defer close(a.done)
	for {
		select {
		case pkt := <-a.sendQ:
			a.send(pkt)
		case <-a.stop:
			// Send the packets that are still in the queue, then stop.
			for {
				select {
				case pkt := <-a.sendQ:
					a.send(pkt)
				default:
					return
				}
			}
		}
	}
}

func (a *asyncSendConn) send(buf *[]byte) {
	// Cap the slice at its length, so the inner write cannot see bytes of an earlier packet.
	pkt := *buf
	icmp, err := a.Connection.WritePacket(pkt[:len(pkt):len(pkt)])
	if err != nil {
		slog.Debug("async send: WritePacket failed",
			append([]any{slog.String("addr", a.addr)}, QUICCloseAttrs(err)...)...)
		metrics.TunnelPacketsSentErrors.WithLabelValues("async_write").Inc()
	}
	if len(icmp) > 0 && a.onICMP != nil {
		a.onICMP(icmp)
	}
	// The buffer goes back to the pool only after the inner write returns.
	a.release(buf)
}

// WritePacket enqueues a copy of pkt, so the caller can reuse pkt. It drops the
// packet when the queue is full, so a slow connection cannot stop the splice.
func (a *asyncSendConn) WritePacket(pkt []byte) ([]byte, error) {
	// A writer joins only before Close, and the last writer out after Close closes stop.
	// Thus the final drain of the sender sees each packet that a writer put in sendQ.
	for {
		state := a.state.Load()
		if state&closedBit != 0 {
			metrics.TunnelPacketsDropped.WithLabelValues("async_send_closed").Inc()
			return nil, nil
		}
		if a.state.CompareAndSwap(state, state+1) {
			break
		}
	}
	defer a.leave()
	if a.afterClosedCheck != nil {
		a.afterClosedCheck()
	}
	var buf *[]byte
	if len(pkt) <= defaultMTU {
		buf = sendBufPool.Get().(*[]byte)
		*buf = (*buf)[:len(pkt)]
	} else {
		b := make([]byte, len(pkt))
		buf = &b
	}
	copy(*buf, pkt)
	select {
	case a.sendQ <- buf:
		return nil, nil
	default:
		metrics.TunnelPacketsDropped.WithLabelValues("async_send_queue_full").Inc()
		a.release(buf)
		return nil, nil
	}
}

// Close stops the sender and closes the inner connection one time before it waits for the
// sender, so a blocked inner write can return. It is safe to call Close more than one time.
func (a *asyncSendConn) Close() error {
	a.stopSender()
	a.closeOnce.Do(func() { a.closeErr = a.Connection.Close() })
	<-a.done
	return a.closeErr
}

// leave removes a writer from the count. The last writer out after Close closes stop.
func (a *asyncSendConn) leave() {
	if a.state.Add(^uint64(0)) == closedBit {
		close(a.stop)
	}
}

// shutdownSender stops the sender goroutine but does not close the inner connection.
// readFromConn uses it when the inner connection closes by itself.
func (a *asyncSendConn) shutdownSender() {
	a.stopSender()
	<-a.done
}

// stopSender tells the sender to send the packets in the queue and then stop.
func (a *asyncSendConn) stopSender() {
	old := a.state.Or(closedBit)
	if old&closedBit == 0 {
		if old == 0 {
			close(a.stop)
		} else if a.closeWaits != nil {
			a.closeWaits()
		}
	}
}
