package socksproxy_test

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"github.com/things-go/go-socks5/statute"

	"github.com/apoxy-dev/apoxy/pkg/socksproxy"
)

const (
	vpcDst      = "[fd61:706f:7879:12::9]:7"
	slowVPCDst  = "[fd61:706f:7879:12::a]:7"
	noAnswerFor = 300 * time.Millisecond
)

// udpSender is a UDP socket of a test client and the relay IP that it sends to.
type udpSender struct {
	c       *net.UDPConn
	relayIP net.IP
}

func newUDPSender(t *testing.T, ip net.IP) udpSender {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return udpSender{c: c, relayIP: ip}
}

// addrSpec returns the address of the socket as a SOCKS address.
func (s udpSender) addrSpec() statute.AddrSpec {
	a := s.c.LocalAddr().(*net.UDPAddr)
	typ := statute.ATYPIPv4
	if a.IP.To4() == nil {
		typ = statute.ATYPIPv6
	}
	return statute.AddrSpec{IP: a.IP, Port: a.Port, AddrType: typ}
}

// exchange sends a datagram to dst through the relay at port. It returns the
// answer, or false when no answer comes.
func (s udpSender) exchange(t *testing.T, port int, dst string, data []byte) (string, bool) {
	t.Helper()
	dg, err := statute.NewDatagram(dst, data)
	require.NoError(t, err)
	_, err = s.c.WriteToUDP(dg.Bytes(), &net.UDPAddr{IP: s.relayIP, Port: port})
	require.NoError(t, err)
	require.NoError(t, s.c.SetReadDeadline(time.Now().Add(noAnswerFor)))
	buf := make([]byte, 1500)
	n, _, err := s.c.ReadFromUDP(buf)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "", false
	}
	require.NoError(t, err)
	got, err := statute.ParseDatagram(buf[:n])
	require.NoError(t, err)
	return string(got.Data), true
}

func dropped(reason string) float64 {
	return testutil.ToFloat64(socksproxy.SocksUDPDatagramsDropped.WithLabelValues(reason))
}

// TestUDPSources checks which sources can send datagrams to an association.
func TestUDPSources(t *testing.T) {
	var (
		loop4    = net.IPv4(127, 0, 0, 1)
		loop6    = net.IPv6loopback
		anyAddr  = statute.AddrSpec{IP: net.IPv4zero, AddrType: statute.ATYPIPv4}
		dualBind = netip.IPv6Unspecified()
	)
	// senders are the sockets of a case: the client socket and a second socket
	// on the IP of the TCP client, and a socket on another IP.
	type senders struct{ client, samePort, otherIP udpSender }

	cases := []struct {
		name string
		udp  socksproxy.UDPConfig
		// req returns the client address of the request.
		req func(s senders) statute.AddrSpec
		// from returns the socket that sends.
		from        func(s senders) udpSender
		wantRep     uint8
		wantPass    bool
		wantDropped string
	}{
		{
			name:     "client IP",
			req:      func(senders) statute.AddrSpec { return anyAddr },
			from:     func(s senders) udpSender { return s.client },
			wantPass: true,
		},
		{
			name:     "client IP from another port",
			req:      func(senders) statute.AddrSpec { return anyAddr },
			from:     func(s senders) udpSender { return s.samePort },
			wantPass: true,
		},
		{
			name:        "another IP",
			udp:         socksproxy.UDPConfig{BindAddr: dualBind},
			req:         func(senders) statute.AddrSpec { return anyAddr },
			from:        func(s senders) udpSender { return s.otherIP },
			wantDropped: "source",
		},
		{
			name:     "another IP in an allowed prefix",
			udp:      socksproxy.UDPConfig{BindAddr: dualBind, AllowedSources: []netip.Prefix{netip.MustParsePrefix("::1/128")}},
			req:      func(senders) statute.AddrSpec { return anyAddr },
			from:     func(s senders) udpSender { return s.otherIP },
			wantPass: true,
		},
		{
			name:        "another IP out of the allowed prefixes",
			udp:         socksproxy.UDPConfig{BindAddr: dualBind, AllowedSources: []netip.Prefix{netip.MustParsePrefix("fd00::/8")}},
			req:         func(senders) statute.AddrSpec { return anyAddr },
			from:        func(s senders) udpSender { return s.otherIP },
			wantDropped: "source",
		},
		{
			name:     "address and port of the request",
			req:      func(s senders) statute.AddrSpec { return s.client.addrSpec() },
			from:     func(s senders) udpSender { return s.client },
			wantPass: true,
		},
		{
			name:        "another port than the request",
			req:         func(s senders) statute.AddrSpec { return s.client.addrSpec() },
			from:        func(s senders) udpSender { return s.samePort },
			wantDropped: "source",
		},
		{
			name: "port of the request with no address",
			req: func(s senders) statute.AddrSpec {
				a := anyAddr
				a.Port = s.client.addrSpec().Port
				return a
			},
			from:        func(s senders) udpSender { return s.samePort },
			wantDropped: "source",
		},
		{
			name:        "client IP when the request names another IP",
			udp:         socksproxy.UDPConfig{BindAddr: dualBind, AllowedSources: []netip.Prefix{netip.MustParsePrefix("::1/128")}},
			req:         func(s senders) statute.AddrSpec { return s.otherIP.addrSpec() },
			from:        func(s senders) udpSender { return s.client },
			wantDropped: "source",
		},
		{
			name:     "allowed IP that the request names",
			udp:      socksproxy.UDPConfig{BindAddr: dualBind, AllowedSources: []netip.Prefix{netip.MustParsePrefix("::1/128")}},
			req:      func(s senders) statute.AddrSpec { return s.otherIP.addrSpec() },
			from:     func(s senders) udpSender { return s.otherIP },
			wantPass: true,
		},
		{
			name: "request names an IP that is not allowed",
			req: func(senders) statute.AddrSpec {
				return statute.AddrSpec{IP: net.IPv4(10, 1, 2, 3), AddrType: statute.ATYPIPv4}
			},
			wantRep: statute.RepRuleFailure,
		},
		{
			name:    "UDP off",
			udp:     socksproxy.UDPConfig{Disabled: true},
			req:     func(senders) statute.AddrSpec { return anyAddr },
			wantRep: statute.RepCommandNotSupported,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upstream := newFakeNet(t, "upstream", nil)
			addr := startServer(t, upstream, newFakeNet(t, "fallback", nil), socksproxy.WithUDP(tc.udp))
			s := senders{client: newUDPSender(t, loop4), samePort: newUDPSender(t, loop4), otherIP: newUDPSender(t, loop6)}

			_, rep := associateRequest(t, addr, tc.req(s))
			require.Equal(t, tc.wantRep, rep.Response, "reply code")
			if tc.wantRep != statute.RepSuccess {
				return
			}
			require.Equal(t, "127.0.0.1", rep.BndAddr.IP.String(), "relay address")

			var before float64
			if tc.wantDropped != "" {
				before = dropped(tc.wantDropped)
			}
			got, ok := tc.from(s).exchange(t, rep.BndAddr.Port, vpcDst, []byte("ping"))
			require.Equal(t, tc.wantPass, ok, "answer")
			if tc.wantPass {
				require.Equal(t, "upstream", got)
				require.Equal(t, []string{"udp " + vpcDst}, upstream.takeDials())
				return
			}
			require.Empty(t, upstream.takeDials())
			require.Equal(t, before+1, dropped(tc.wantDropped))
		})
	}
}

// TestUDPSlowDial checks that a dial that waits does not stop the datagrams
// to the other destinations, and that the datagram that waits for the dial goes out.
func TestUDPSlowDial(t *testing.T) {
	upstream := newFakeNet(t, "upstream", nil)
	release := make(chan struct{})
	upstream.blockDial = map[string]chan struct{}{slowVPCDst: release}
	addr := startServer(t, upstream, newFakeNet(t, "fallback", nil))
	u := openAssociate(t, addr)

	send(t, u, slowVPCDst)
	send(t, u, vpcDst)
	require.Equal(t, vpcDst, answerDst(t, u), "the answer of the destination with no wait")

	close(release)
	require.Equal(t, slowVPCDst, answerDst(t, u), "the answer of the destination after its dial")
}

// TestUDPMaxDestinations checks that the relay drops datagrams to a new
// destination when the association has no free destination.
func TestUDPMaxDestinations(t *testing.T) {
	upstream := newFakeNet(t, "upstream", nil)
	addr := startServer(t, upstream, newFakeNet(t, "fallback", nil), socksproxy.WithUDP(socksproxy.UDPConfig{MaxDestinations: 1}))
	u := openAssociate(t, addr)

	send(t, u, vpcDst)
	require.Equal(t, "upstream", answer(t, u))
	before := dropped("destinations")
	send(t, u, slowVPCDst)
	require.Eventually(t, func() bool { return dropped("destinations") == before+1 }, 2*time.Second, 10*time.Millisecond)
	send(t, u, vpcDst)
	require.Equal(t, "upstream", answer(t, u), "the destination in use continues to work")
	require.Equal(t, []string{"udp " + vpcDst}, upstream.takeDials())
}

// TestUDPAssociationEndsWithControl checks that the close of the control
// connection ends the association: its connections close, a dial that waits
// stops, and the relay sends no more datagrams.
func TestUDPAssociationEndsWithControl(t *testing.T) {
	upstream := newFakeNet(t, "upstream", nil)
	upstream.blockDial = map[string]chan struct{}{slowVPCDst: make(chan struct{})}
	addr := startServer(t, upstream, newFakeNet(t, "fallback", nil))
	ctl, u := associate(t, addr)

	send(t, u, vpcDst)
	require.Equal(t, "upstream", answer(t, u))
	send(t, u, slowVPCDst)
	require.Eventually(t, func() bool { return upstream.dialCount() == 2 }, 2*time.Second, 10*time.Millisecond)
	upstream.takeDials()

	require.NoError(t, ctl.Close())
	require.Eventually(t, func() bool {
		return upstream.closes.Load() == 1 && upstream.dialsCanceled.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)

	require.NoError(t, u.SetReadDeadline(time.Now().Add(noAnswerFor)))
	sendData(t, u, vpcDst, []byte("ping"))
	_, err := u.Read(make([]byte, 1500))
	require.Error(t, err, "answer after the association ended")
	require.Empty(t, upstream.takeDials())
}

// TestUDPEmptyDatagram checks that the relay sends a datagram with no data for
// each address type.
func TestUDPEmptyDatagram(t *testing.T) {
	names := map[string]string{"web.vpc.test": "fd61:706f:7879:12::9"}
	upstream := newFakeNet(t, "upstream", names)
	fallback := newFakeNet(t, "fallback", nil)
	addr := startServer(t, upstream, fallback)

	cases := []struct {
		name    string
		dst     string
		wantNet string
	}{
		{name: "IPv4", dst: "127.0.0.1:7", wantNet: "fallback"},
		{name: "IPv6", dst: vpcDst, wantNet: "upstream"},
		{name: "domain name", dst: "web.vpc.test:7", wantNet: "upstream"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := openAssociate(t, addr)
			sendData(t, u, tc.dst, nil)
			require.Equal(t, tc.wantNet, answer(t, u))
		})
	}
}

// answerDst returns the destination in the header of the next datagram on u.
func answerDst(t *testing.T, u *net.UDPConn) string {
	t.Helper()
	buf := make([]byte, 1500)
	n, err := u.Read(buf)
	require.NoError(t, err, "no answer to the datagram")
	got, err := statute.ParseDatagram(buf[:n])
	require.NoError(t, err)
	return got.DstAddr.String()
}
