package socksproxy_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"github.com/things-go/go-socks5/statute"

	"github.com/apoxy-dev/apoxy/pkg/socksproxy"
)

// fakeNet records dials and resolves names from a table. Each dial goes to a
// local UDP socket that answers with the name of the network.
type fakeNet struct {
	name   string
	names  map[string]string
	echo   string
	fault  fault
	closes atomic.Int32
	// writeStarted and release control a slowSecondWrite.
	writeStarted, release chan struct{}
	// lookupWait is the time that each name lookup waits.
	lookupWait time.Duration
	// blockDial holds the dials to an address until its channel closes or the
	// dial is canceled. It does not change after the proxy starts.
	blockDial map[string]chan struct{}
	// dialsCanceled counts the blocked dials that ended with their context.
	dialsCanceled atomic.Int32

	mu    sync.Mutex
	dials []string
}

func newFakeNet(t *testing.T, name string, names map[string]string) *fakeNet {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo([]byte(name), from)
		}
	}()
	return &fakeNet{name: name, names: names, echo: pc.LocalAddr().String()}
}

func (f *fakeNet) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, network+" "+addr)
	f.mu.Unlock()
	if ch, ok := f.blockDial[addr]; ok {
		select {
		case <-ch:
		case <-ctx.Done():
			f.dialsCanceled.Add(1)
			return nil, ctx.Err()
		}
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, network, f.echo)
	if err != nil {
		return nil, err
	}
	fc := &fakeConn{Conn: c, net: f, closed: make(chan struct{})}
	if f.fault == closedAtDial {
		fc.closeOnce.Do(func() { close(fc.closed) })
		_ = c.Close()
	}
	return fc, nil
}

func (f *fakeNet) LookupHost(_ context.Context, host string) ([]string, error) {
	time.Sleep(f.lookupWait)
	if a, ok := f.names[host]; ok {
		return []string{a}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (f *fakeNet) Listen(string, string) (net.Listener, error) {
	return nil, errors.New("not supported")
}

func (f *fakeNet) ListenPacket(string, string) (net.PacketConn, error) {
	return nil, errors.New("not supported")
}

func (f *fakeNet) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.dials)
}

func (f *fakeNet) takeDials() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.dials
	f.dials = nil
	return d
}

// fault is a failure of each connection of a fakeNet.
type fault int

const (
	noFault fault = iota
	// writeFails makes each write fail.
	writeFails
	// readFails makes each read fail, and each write waits for the close.
	readFails
	// closedAtDial makes the dial return a closed connection.
	closedAtDial
	// slowSecondWrite makes the second write of each connection signal on
	// writeStarted, and wait for release.
	slowSecondWrite
)

// fakeConn is a connection of a fakeNet. It counts its closes, and after the
// close it has no remote address, as a netstack UDP connection.
type fakeConn struct {
	net.Conn
	net       *fakeNet
	writes    atomic.Int32
	closeOnce sync.Once
	closed    chan struct{}
}

func (c *fakeConn) Read(b []byte) (int, error) {
	if c.net.fault == readFails {
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Read(b)
}

func (c *fakeConn) Write(b []byte) (int, error) {
	switch c.net.fault {
	case writeFails:
		return 0, errors.New("write failed")
	case readFails:
		<-c.closed
		return 0, net.ErrClosed
	case slowSecondWrite:
		if c.writes.Add(1) == 2 {
			close(c.net.writeStarted)
			<-c.net.release
		}
	}
	return c.Conn.Write(b)
}

func (c *fakeConn) RemoteAddr() net.Addr {
	select {
	case <-c.closed:
		return nil
	default:
		return c.Conn.RemoteAddr()
	}
}

func (c *fakeConn) Close() error {
	c.net.closes.Add(1)
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// startServer starts a proxy with the upstream and fallback networks, and
// returns its address.
func startServer(t *testing.T, upstream, fallback *fakeNet, opts ...socksproxy.Option) string {
	t.Helper()
	addr := freePort(t)
	srv := socksproxy.NewServer(addr, upstream, fallback, opts...)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.ListenAndServe(ctx) }()
	t.Cleanup(func() {
		_ = srv.Close()
		cancel()
	})
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}, 5*time.Second, 20*time.Millisecond, "socks proxy never started listening")
	return addr
}

// TestUDPAssociate checks that a datagram of a UDP ASSOCIATE goes through the
// network of its destination, and that the network gets the resolved address.
func TestUDPAssociate(t *testing.T) {
	const vpcAddr = "fd61:706f:7879:12::9"
	names := map[string]string{"web.vpc.test": vpcAddr, "local.vpc.test": "127.0.0.1"}
	upstream := newFakeNet(t, "upstream", names)
	fallback := newFakeNet(t, "fallback", nil)
	addr := startServer(t, upstream, fallback)

	cases := []struct {
		name     string
		dst      string
		wantNet  *fakeNet
		wantDial string
	}{
		{name: "VPC address", dst: "[" + vpcAddr + "]:7", wantNet: upstream, wantDial: "udp [" + vpcAddr + "]:7"},
		{name: "VPC name", dst: "web.vpc.test:7", wantNet: upstream, wantDial: "udp [" + vpcAddr + "]:7"},
		{name: "VPC name of a host address", dst: "local.vpc.test:7", wantNet: fallback, wantDial: "udp 127.0.0.1:7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// A destination of a UDP ASSOCIATE is not a SOCKS command.
			commands := commandCount()
			u := openAssociate(t, addr)
			send(t, u, tc.dst)
			require.Equal(t, tc.wantNet.name, answer(t, u), "network that answered")
			require.Equal(t, []string{tc.wantDial}, tc.wantNet.takeDials())
			require.Empty(t, upstream.takeDials())
			require.Empty(t, fallback.takeDials())
			require.Equal(t, commands, commandCount())
		})
	}
}

// TestUDPAssociateFaults checks that the proxy closes a failed UDP connection
// one time, and that it continues to serve after the failure.
func TestUDPAssociateFaults(t *testing.T) {
	cases := []struct {
		name  string
		fault fault
	}{
		{name: "write fails", fault: writeFails},
		{name: "read fails while a write waits", fault: readFails},
		{name: "dial returns a closed connection", fault: closedAtDial},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newFakeNet(t, "upstream", nil)
			upstream.fault = tc.fault
			addr := startServer(t, upstream, newFakeNet(t, "fallback", nil))

			send(t, openAssociate(t, addr), "[fd61:706f:7879:12::9]:7")
			require.Eventually(t, func() bool { return upstream.closes.Load() > 0 }, 5*time.Second, 10*time.Millisecond)
			require.Never(t, func() bool { return upstream.closes.Load() > 1 }, 500*time.Millisecond, 10*time.Millisecond)
			require.Len(t, upstream.takeDials(), 1)

			u := openAssociate(t, addr)
			send(t, u, "127.0.0.1:7")
			require.Equal(t, "fallback", answer(t, u))
		})
	}
}

// TestIdleTimeout checks that datagrams in either direction keep a UDP ASSOCIATE
// open, and that a connection without its own traffic closes at the idle timeout.
func TestIdleTimeout(t *testing.T) {
	const idle = 400 * time.Millisecond
	echo := newFakeNet(t, "target", nil).echo

	// udpPing sends one datagram through the association of u and waits for the answer.
	udpPing := func(u *net.UDPConn) func(t *testing.T) {
		return func(t *testing.T) {
			require.NoError(t, u.SetDeadline(time.Now().Add(2*time.Second)))
			send(t, u, echo)
			require.Equal(t, "target", answer(t, u))
		}
	}

	cases := []struct {
		name string
		// open returns the TCP connection to watch, and one unit of traffic.
		open     func(t *testing.T, addr string) (net.Conn, func(t *testing.T))
		wantOpen bool
	}{
		{
			name: "UDP ASSOCIATE with datagrams in both directions",
			open: func(t *testing.T, addr string) (net.Conn, func(t *testing.T)) {
				ctl, u := associate(t, addr)
				return ctl, udpPing(u)
			},
			wantOpen: true,
		},
		{
			name: "UDP ASSOCIATE with datagrams to the target only",
			open: func(t *testing.T, addr string) (net.Conn, func(t *testing.T)) {
				ctl, u := associate(t, addr)
				silent, received := udpTarget(t, nil)
				return ctl, func(t *testing.T) {
					n := received.Load()
					sendData(t, u, silent, nil)
					require.Eventually(t, func() bool { return received.Load() > n }, time.Second, 5*time.Millisecond,
						"the target did not receive the datagram")
				}
			},
			wantOpen: true,
		},
		{
			name: "UDP ASSOCIATE with datagrams from the target only",
			open: func(t *testing.T, addr string) (net.Conn, func(t *testing.T)) {
				ctl, u := associate(t, addr)
				// After the first datagram, the target sends empty datagrams for the
				// three idle timeouts of the traffic.
				target, _ := udpTarget(t, func(pc net.PacketConn, from net.Addr) {
					for end := time.Now().Add(3 * idle); time.Now().Before(end); {
						if _, err := pc.WriteTo(nil, from); err != nil {
							return
						}
						time.Sleep(idle / 8)
					}
				})
				send(t, u, target)
				return ctl, func(t *testing.T) {
					require.NoError(t, u.SetDeadline(time.Now().Add(2*time.Second)))
					require.Equal(t, "", answer(t, u))
				}
			},
			wantOpen: true,
		},
		{
			name: "UDP ASSOCIATE without traffic",
			open: func(t *testing.T, addr string) (net.Conn, func(t *testing.T)) {
				ctl, _ := associate(t, addr)
				return ctl, func(*testing.T) {}
			},
		},
		{
			name: "UDP ASSOCIATE without traffic while another association has UDP traffic",
			open: func(t *testing.T, addr string) (net.Conn, func(t *testing.T)) {
				ctl, _ := associate(t, addr)
				_, u := associate(t, addr)
				return ctl, udpPing(u)
			},
		},
		{
			name: "CONNECT with TCP traffic",
			open: func(t *testing.T, addr string) (net.Conn, func(t *testing.T)) {
				c := dialThroughProxy(t, addr, echoTarget(t))
				t.Cleanup(func() { _ = c.Close() })
				return c, func(t *testing.T) {
					require.NoError(t, c.SetDeadline(time.Now().Add(2*time.Second)))
					_, err := c.Write([]byte("ping"))
					require.NoError(t, err)
					_, err = io.ReadFull(c, make([]byte, 4))
					require.NoError(t, err)
				}
			},
			wantOpen: true,
		},
		{
			name: "CONNECT without traffic while another association has UDP traffic",
			open: func(t *testing.T, addr string) (net.Conn, func(t *testing.T)) {
				c := dialThroughProxy(t, addr, silentTarget(t))
				t.Cleanup(func() { _ = c.Close() })
				_, u := associate(t, addr)
				return c, udpPing(u)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startProxy(t, socksproxy.WithIdleTimeout(idle), socksproxy.WithKeepAlive(false, 0))
			conn, ping := tc.open(t, addr)

			// Send traffic for three idle timeouts. Each connection is open for half
			// the timeout; one that must close does so while the traffic continues.
			start := time.Now()
			closed := false
			var lastOpen time.Duration
			for time.Since(start) < 3*idle {
				ping(t)
				switch {
				case tc.wantOpen || time.Since(start) < idle/2:
					requireOpen(t, conn)
					lastOpen = time.Since(start)
				case !closed && time.Since(start) >= idle*3/2:
					requireClosed(t, conn, idle/2)
					closed = true
				}
				time.Sleep(idle / 4)
			}
			if !tc.wantOpen {
				require.True(t, closed)
				return
			}
			require.GreaterOrEqual(t, lastOpen, 2*idle, "no open check after two idle timeouts")
			// When the traffic stops, the connection closes at the idle timeout.
			requireClosed(t, conn, 2*idle)
		})
	}
}

// TestIdleTimeoutSlowWrite checks that a datagram is activity when the proxy
// starts to send it, also when the send ends after the old idle deadline.
func TestIdleTimeoutSlowWrite(t *testing.T) {
	const (
		idle = 600 * time.Millisecond
		dst  = "[fd61:706f:7879:12::9]:7"
	)
	upstream := newFakeNet(t, "upstream", nil)
	upstream.fault = slowSecondWrite
	upstream.writeStarted, upstream.release = make(chan struct{}), make(chan struct{})
	addr := startServer(t, upstream, newFakeNet(t, "fallback", nil),
		socksproxy.WithIdleTimeout(idle), socksproxy.WithKeepAlive(false, 0))
	release := sync.OnceFunc(func() { close(upstream.release) })
	t.Cleanup(release)
	ctl, u := associate(t, addr)

	send(t, u, dst)
	require.Equal(t, "upstream", answer(t, u))
	start := time.Now()
	time.Sleep(idle / 2)
	send(t, u, dst)
	select {
	case <-upstream.writeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("the proxy did not send the second datagram")
	}
	// The old deadline is at one idle timeout after start, the new one at one and a half.
	time.Sleep(time.Until(start.Add(idle * 5 / 4)))
	requireOpen(t, ctl)
	release()
	require.Equal(t, "upstream", answer(t, u))
}

// TestIdleTimeoutSlowLookup checks that a datagram is activity when the proxy
// starts to dial its destination, before the name lookup ends.
func TestIdleTimeoutSlowLookup(t *testing.T) {
	const idle = 400 * time.Millisecond
	upstream := newFakeNet(t, "upstream", map[string]string{"slow.vpc.test": "fd61:706f:7879:12::9"})
	upstream.lookupWait = idle * 3 / 4
	addr := startServer(t, upstream, newFakeNet(t, "fallback", nil),
		socksproxy.WithIdleTimeout(idle), socksproxy.WithKeepAlive(false, 0))
	ctl, u := associate(t, addr)
	start := time.Now()

	// The lookup runs from 1/2 to 5/4 of the timeout. The old deadline is at
	// one timeout, the new one at 3/2.
	time.Sleep(idle / 2)
	send(t, u, "slow.vpc.test:7")
	time.Sleep(time.Until(start.Add(idle * 5 / 4)))
	requireOpen(t, ctl)
	require.Equal(t, "upstream", answer(t, u))
}

// udpTarget listens for UDP on 127.0.0.1. It returns its address and the count
// of datagrams it received. If serve is not nil, it runs for the first source.
func udpTarget(t *testing.T, serve func(pc net.PacketConn, from net.Addr)) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	var received atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		_, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		received.Add(1)
		if serve != nil {
			go serve(pc, from)
		}
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			received.Add(1)
		}
	}()
	return pc.LocalAddr().String(), &received
}

// requireOpen checks that the proxy did not close conn.
func requireOpen(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, err := conn.Read(make([]byte, 1))
	var ne net.Error
	require.True(t, errors.As(err, &ne) && ne.Timeout(), "connection closed during traffic: %v", err)
}

// requireClosed checks that the proxy closes conn in the time limit.
func requireClosed(t *testing.T, conn net.Conn, limit time.Duration) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(limit)))
	_, err := conn.Read(make([]byte, 1))
	var ne net.Error
	require.Error(t, err)
	require.False(t, errors.As(err, &ne) && ne.Timeout(), "connection is open after the idle timeout")
}

// commandCount returns the sum of the SOCKS command counts.
func commandCount() float64 {
	var n float64
	for _, cmd := range []string{"connect", "bind", "udp"} {
		for _, result := range []string{"success", "failure"} {
			n += testutil.ToFloat64(socksproxy.SocksCommands.WithLabelValues(cmd, result))
		}
	}
	return n
}

// openAssociate opens a UDP ASSOCIATE on the proxy at addr, and returns a UDP
// socket that is connected to the relay address of the association.
func openAssociate(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	_, u := associate(t, addr)
	return u
}

// associate opens a UDP ASSOCIATE on the proxy at addr. It returns the control
// connection and a UDP socket that is connected to the relay address.
func associate(t *testing.T, addr string) (net.Conn, *net.UDPConn) {
	t.Helper()
	ctl, rep := associateRequest(t, addr, statute.AddrSpec{IP: net.IPv4zero, AddrType: statute.ATYPIPv4})
	require.Equal(t, statute.RepSuccess, rep.Response)

	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: rep.BndAddr.Port})
	require.NoError(t, err)
	t.Cleanup(func() { _ = u.Close() })
	require.NoError(t, u.SetDeadline(time.Now().Add(2*time.Second)))
	return ctl, u
}

// associateRequest sends a UDP ASSOCIATE with the client address src to the
// proxy at addr. It returns the control connection and the reply.
func associateRequest(t *testing.T, addr string, src statute.AddrSpec) (net.Conn, statute.Reply) {
	t.Helper()
	ctl, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ctl.Close() })
	require.NoError(t, ctl.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = ctl.Write(statute.NewMethodRequest(statute.VersionSocks5, []byte{statute.MethodNoAuth}).Bytes())
	require.NoError(t, err)
	_, err = statute.ParseMethodReply(ctl)
	require.NoError(t, err)
	req := statute.Request{Version: statute.VersionSocks5, Command: statute.CommandAssociate, DstAddr: src}
	_, err = ctl.Write(req.Bytes())
	require.NoError(t, err)
	rep, err := statute.ParseReply(ctl)
	require.NoError(t, err)
	return ctl, rep
}

// send sends one datagram to dst through the association of u.
func send(t *testing.T, u *net.UDPConn, dst string) {
	t.Helper()
	sendData(t, u, dst, []byte("ping"))
}

// sendData sends one datagram with data to dst through the association of u.
func sendData(t *testing.T, u *net.UDPConn, dst string, data []byte) {
	t.Helper()
	dg, err := statute.NewDatagram(dst, data)
	require.NoError(t, err)
	_, err = u.Write(dg.Bytes())
	require.NoError(t, err)
}

// answer returns the data of the next datagram on u.
func answer(t *testing.T, u *net.UDPConn) string {
	t.Helper()
	buf := make([]byte, 1500)
	n, err := u.Read(buf)
	require.NoError(t, err, "no answer to the datagram")
	got, err := statute.ParseDatagram(buf[:n])
	require.NoError(t, err)
	return string(got.Data)
}
