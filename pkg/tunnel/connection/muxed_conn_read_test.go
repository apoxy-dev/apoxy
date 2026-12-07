package connection

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/tunnel/metrics"
)

// readTestConn returns pkt for the first count reads. The next read closes
// again and then waits for Close.
type readTestConn struct {
	pkt       []byte
	count     int32
	reads     atomic.Int32
	again     chan struct{}
	closed    chan struct{}
	againOnce sync.Once
	closeOnce sync.Once
}

func (conn *readTestConn) String() string { return "read-test-conn" }

func (conn *readTestConn) ReadPacket(buf []byte) (int, error) {
	if conn.reads.Add(1) <= conn.count {
		return copy(buf, conn.pkt), nil
	}
	conn.againOnce.Do(func() { close(conn.again) })
	<-conn.closed
	return 0, net.ErrClosed
}

func (conn *readTestConn) WritePacket([]byte) ([]byte, error) { return nil, nil }

func (conn *readTestConn) Close() error {
	conn.closeOnce.Do(func() { close(conn.closed) })
	return nil
}

func rxPacketsByProtocol() map[string]float64 {
	counts := make(map[string]float64)
	for _, proto := range []string{"tcp", "udp", "icmp", "other"} {
		counts[proto] = testutil.ToFloat64(metrics.TunnelPacketsByProtocol.WithLabelValues(proto, "rx"))
	}
	return counts
}

// The reader counts each packet under the protocol that it had at the read,
// also when the receiver changes the buffer at once.
func TestMuxedConnReadProtocol(t *testing.T) {
	const packets = 200
	cases := []struct {
		name  string
		dst   netip.Addr
		proto byte
		label string
	}{
		{name: "IPv6 UDP", dst: netip.MustParseAddr("2001:db8::1"), proto: 17, label: "udp"},
		{name: "IPv4 TCP", dst: netip.MustParseAddr("198.51.100.1"), proto: 6, label: "tcp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := packetTo(tc.dst)
			if tc.dst.Is4() {
				pkt[9] = tc.proto
			} else {
				pkt[6] = tc.proto
			}
			conn := &readTestConn{pkt: pkt, count: packets, again: make(chan struct{}), closed: make(chan struct{})}
			mux := newMuxedConn()
			t.Cleanup(func() {
				_ = mux.Close()
				_ = conn.Close()
			})
			before := rxPacketsByProtocol()
			require.NoError(t, mux.Add(netip.PrefixFrom(tc.dst, tc.dst.BitLen()), conn))

			timeout := time.After(5 * time.Second)
			for i := 0; i < packets; i++ {
				var buf *[]byte
				select {
				case buf = <-mux.incomingPackets:
				case <-timeout:
					t.Fatalf("got %d of %d packets after 5s", i, packets)
				}
				// Change the buffer at once, as its next user does.
				full := (*buf)[:cap(*buf)]
				for j := range full {
					full[j] = 0xee
				}
				mux.putPacketBuffer(buf)
			}
			// The reader counts a packet before its next read.
			waitFor(t, conn.again, "read after the last packet")

			after := rxPacketsByProtocol()
			for proto, count := range after {
				want := 0.0
				if proto == tc.label {
					want = packets
				}
				require.Equal(t, want, count-before[proto], "rx packets of protocol %s", proto)
			}
		})
	}
}
