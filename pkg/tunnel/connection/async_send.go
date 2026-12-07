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

// asyncSendConn wraps a Connection with a bounded send queue drained by a
// dedicated writer goroutine. WritePacket enqueues a copy and returns
// immediately; a stalled or backpressured underlying connection cannot block
// the caller. This eliminates head-of-line blocking in the splice path, where
// the single TUN→muxer goroutine previously serialized WritePacket across
// every connection.
//
// ReadPacket and the io.Closer are inherited from the embedded Connection
// without interception.
type asyncSendConn struct {
	Connection

	sendQ  chan *[]byte
	onICMP func([]byte)
	// release takes back a buffer after its send or its drop.
	release func(*[]byte)
	addr    string // for logs/metrics
	closed  atomic.Bool
	// stop closes at Close or shutdownSender. sendQ stays open, because
	// WritePacket can still send on it.
	stop chan struct{}
	done chan struct{}
}

// newAsyncSendConn wraps c with a bounded send queue. onICMP, if non-nil, is
// invoked synchronously from the sender goroutine with any ICMP reply that
// the underlying WritePacket returns (e.g. DatagramTooLarge); callers can use
// it to forward the reply back up the stack.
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
	icmp, err := a.Connection.WritePacket(*buf)
	if err != nil {
		slog.Debug("async send: WritePacket failed",
			slog.String("addr", a.addr), slog.Any("error", err))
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
	if a.closed.Load() {
		return nil, nil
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
	case <-a.stop:
		a.release(buf)
		return nil, nil
	default:
		metrics.TunnelPacketsDropped.WithLabelValues("async_send_queue_full").Inc()
		a.release(buf)
		return nil, nil
	}
}

// Close stops the sender goroutine (draining any queued packets) and then
// closes the underlying connection. Safe to call multiple times.
func (a *asyncSendConn) Close() error {
	a.shutdownSender()
	return a.Connection.Close()
}

// shutdownSender stops the sender goroutine without closing the underlying
// connection. Used when the underlying is being closed out-of-band (e.g. by
// readFromConn detecting QUIC closure) — we still need to reclaim the
// goroutine but must not double-close the underlying.
func (a *asyncSendConn) shutdownSender() {
	if !a.closed.Swap(true) {
		close(a.stop)
	}
	<-a.done
}
