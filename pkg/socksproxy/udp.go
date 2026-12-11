package socksproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

const (
	// maxUDPPayload is the largest payload of a UDP datagram.
	maxUDPPayload = 65535
	// maxDatagramHeader is the largest SOCKS UDP header, with a domain name of 255 bytes.
	maxDatagramHeader = 4 + 1 + 255 + 2
	// udpQueueLen is the number of datagrams that can wait for one destination.
	udpQueueLen = 64
)

// datagram is a SOCKS UDP request. The header and the data use the memory of
// the parsed buffer.
type datagram struct {
	frag   byte
	dst    string // Host and port.
	header []byte // RSV, FRAG, ATYP, DST.ADDR and DST.PORT.
	data   []byte
}

var errShortDatagram = errors.New("datagram too short")

// parseDatagram parses a SOCKS UDP request. The parser of the socks5 library
// drops an empty payload to an IPv6 address or a domain name; this one keeps it.
func parseDatagram(b []byte) (datagram, error) {
	if len(b) < 4 {
		return datagram{}, errShortDatagram
	}
	var host string
	n := 4
	switch b[3] {
	case statute.ATYPIPv4:
		n += net.IPv4len
		if len(b) < n+2 {
			return datagram{}, errShortDatagram
		}
		host = netip.AddrFrom4([4]byte(b[4:n])).String()
	case statute.ATYPIPv6:
		n += net.IPv6len
		if len(b) < n+2 {
			return datagram{}, errShortDatagram
		}
		host = netip.AddrFrom16([16]byte(b[4:n])).String()
	case statute.ATYPDomain:
		if len(b) < 5 {
			return datagram{}, errShortDatagram
		}
		l := int(b[4])
		if l == 0 {
			return datagram{}, errors.New("empty domain name")
		}
		n += 1 + l
		if len(b) < n+2 {
			return datagram{}, errShortDatagram
		}
		host = string(b[5:n])
	default:
		return datagram{}, statute.ErrUnrecognizedAddrType
	}
	port := binary.BigEndian.Uint16(b[n:])
	n += 2
	return datagram{
		frag:   b[2],
		dst:    net.JoinHostPort(host, strconv.Itoa(int(port))),
		header: b[:n],
		data:   b[n:],
	}, nil
}

// sourcePolicy tells which sources can send datagrams to an association.
type sourcePolicy struct {
	client   netip.Addr     // The IP address of the TCP client.
	addr     netip.Addr     // From the request. Invalid or unspecified means each allowed address.
	port     uint16         // From the request. Zero means each port.
	prefixes []netip.Prefix // More allowed sources.
}

// allowedAddr reports whether a is the client or in an allowed prefix.
func (p sourcePolicy) allowedAddr(a netip.Addr) bool {
	a = plainAddr(a)
	if a == p.client {
		return true
	}
	for _, pfx := range p.prefixes {
		if pfx.Contains(a) {
			return true
		}
	}
	return false
}

// allowed reports whether a datagram from src belongs to the association.
func (p sourcePolicy) allowed(src netip.AddrPort) bool {
	if p.port != 0 && src.Port() != p.port {
		return false
	}
	a := plainAddr(src.Addr())
	if p.addr.IsValid() && !p.addr.IsUnspecified() {
		return a == p.addr
	}
	return p.allowedAddr(a)
}

// plainAddr removes the IPv4 mapping and the zone, so that the addresses of
// two sockets compare equal and a prefix can contain them.
func plainAddr(a netip.Addr) netip.Addr {
	return a.Unmap().WithZone("")
}

// addrOf returns the IP address of a TCP or UDP address, with its zone.
func addrOf(a net.Addr) netip.Addr {
	var (
		ip   net.IP
		zone string
	)
	switch a := a.(type) {
	case *net.TCPAddr:
		ip, zone = a.IP, a.Zone
	case *net.UDPAddr:
		ip, zone = a.IP, a.Zone
	default:
		return netip.Addr{}
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap().WithZone(zone)
}

// handleAssociate serves a UDP ASSOCIATE. It replaces the relay of the socks5
// library, which listens on all interfaces, takes datagrams from each host when
// the request has no address, and reads no datagram while it dials.
func (s *ProxyServer) handleAssociate(ctx context.Context, w io.Writer, req *socks5.Request) error {
	clientAddr := ""
	if req.RemoteAddr != nil {
		clientAddr = req.RemoteAddr.String()
	}
	if s.cfg.udp.Disabled {
		slog.Info("Refused UDP ASSOCIATE because UDP is off", slog.String("client_addr", clientAddr))
		return sendReply(w, statute.RepCommandNotSupported, nil)
	}

	local, client := addrOf(req.LocalAddr), plainAddr(addrOf(req.RemoteAddr))
	bind := s.cfg.udp.BindAddr
	if !bind.IsValid() {
		bind = local
	}
	if !bind.IsValid() || !client.IsValid() {
		// Without the addresses of the TCP connection, the relay cannot limit its sources.
		slog.Error("Refused UDP ASSOCIATE because the TCP connection has no IP addresses",
			slog.String("client_addr", clientAddr))
		return sendReply(w, statute.RepServerFailure, nil)
	}

	policy := sourcePolicy{client: client, prefixes: s.cfg.udp.AllowedSources}
	if req.DestAddr != nil {
		policy.addr, _ = netip.AddrFromSlice(req.DestAddr.IP)
		policy.addr = plainAddr(policy.addr)
		policy.port = uint16(req.DestAddr.Port)
	}
	if policy.addr.IsValid() && !policy.addr.IsUnspecified() && !policy.allowedAddr(policy.addr) {
		slog.Warn("Refused UDP ASSOCIATE from a source that is not allowed",
			slog.String("client_addr", clientAddr),
			slog.String("source", policy.addr.String()))
		return sendReply(w, statute.RepRuleFailure, nil)
	}

	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(bind, 0)))
	if err != nil {
		slog.Error("Failed to listen for UDP datagrams of the client",
			slog.String("client_addr", clientAddr),
			slog.String("bind_addr", bind.String()),
			slog.Any("error", err))
		if rerr := sendReply(w, statute.RepServerFailure, nil); rerr != nil {
			return rerr
		}
		return fmt.Errorf("failed to listen for UDP: %w", err)
	}
	bound := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	bound = netip.AddrPortFrom(bound.Addr().Unmap(), bound.Port())
	replyAddr := bound
	if bound.Addr().IsUnspecified() {
		// The client cannot send to an unspecified address, so tell it the
		// address that it uses for the TCP connection.
		replyAddr = netip.AddrPortFrom(local, bound.Port())
	}
	if err := sendReply(w, statute.RepSuccess, net.UDPAddrFromAddrPort(replyAddr)); err != nil {
		_ = pc.Close()
		return err
	}

	control, _ := w.(*downstreamConnWrapper)
	if control != nil {
		// The dials give each datagram to the control connection as activity.
		ctx = context.WithValue(ctx, controlConnKey{}, control)
	}
	maxDests := s.cfg.udp.MaxDestinations
	if maxDests <= 0 {
		maxDests = defaultUDPMaxDestinations
	}
	a := &udpAssociation{
		pc:     pc,
		policy: policy,
		dial: func(ctx context.Context, address string) (net.Conn, error) {
			return s.dialer.DialContext(ctx, "udp", address, nil)
		},
		control: control,
		max:     maxDests,
		dests:   make(map[udpDestKey]*udpDest),
	}
	a.ctx, a.cancel = context.WithCancel(ctx)
	slog.Info("UDP association started",
		slog.String("client_addr", clientAddr),
		slog.String("relay_addr", bound.String()))

	a.wg.Add(1)
	go a.readClient()
	err = waitClose(req.Reader)
	a.close()
	slog.Info("UDP association ended", slog.String("client_addr", clientAddr))
	return err
}

// sendReply sends a SOCKS reply to the client.
func sendReply(w io.Writer, rep uint8, addr net.Addr) error {
	if err := socks5.SendReply(w, rep, addr); err != nil {
		return fmt.Errorf("failed to send reply: %w", err)
	}
	return nil
}

// waitClose reads the control connection until it closes. The client sends no
// data on it after the request, so the data has no use.
func waitClose(r io.Reader) error {
	buf := make([]byte, 512)
	for {
		if _, err := r.Read(buf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) {
				return nil
			}
			return err
		}
	}
}

// udpAssociation relays the datagrams of one UDP ASSOCIATE.
type udpAssociation struct {
	pc      *net.UDPConn
	policy  sourcePolicy
	dial    func(ctx context.Context, address string) (net.Conn, error)
	control *downstreamConnWrapper // Nil when the connection has no tracking.
	max     int                    // Destinations.
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	mu    sync.Mutex
	dests map[udpDestKey]*udpDest
}

// udpDestKey identifies a destination. Each source of the client has its own
// destinations, so that the replies go back to the source that sent.
type udpDestKey struct {
	src netip.AddrPort
	dst string
}

// udpDest is a destination of an association with its upstream connection.
type udpDest struct {
	key    udpDestKey
	header []byte // The header of the replies to the client.
	queue  chan []byte
	ctx    context.Context
	cancel context.CancelFunc
}

// close ends the association and waits for its goroutines.
func (a *udpAssociation) close() {
	a.cancel()
	_ = a.pc.Close()
	a.wg.Wait()
}

// readClient reads the datagrams of the client. It does not dial, so a slow
// destination does not stop the datagrams to the other destinations.
func (a *udpAssociation) readClient() {
	defer a.wg.Done()
	buf := make([]byte, maxDatagramHeader+maxUDPPayload)
	for {
		n, src, err := a.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || a.ctx.Err() != nil {
				return
			}
			slog.Debug("Failed to read a UDP datagram of the client", slog.Any("error", err))
			continue
		}
		if !a.policy.allowed(src) {
			drop("source", src)
			continue
		}
		d, err := parseDatagram(buf[:n])
		if err != nil {
			drop("malformed", src)
			continue
		}
		if d.frag != 0 {
			// The relay does not reassemble fragments (RFC 1928, section 7).
			drop("fragment", src)
			continue
		}
		// Only a datagram from an allowed source keeps the association open.
		if a.control != nil {
			a.control.markActive()
		}
		a.dispatch(src, d)
	}
}

// drop counts a datagram that the relay does not send.
func drop(reason string, src netip.AddrPort) {
	SocksUDPDatagramsDropped.WithLabelValues(reason).Inc()
	slog.Debug("Dropped a SOCKS UDP datagram", slog.String("reason", reason), slog.String("source", src.String()))
}

// dispatch puts the datagram in the queue of its destination. It starts the
// destination when it is new.
func (a *udpAssociation) dispatch(src netip.AddrPort, d datagram) {
	key := udpDestKey{src: src, dst: d.dst}
	a.mu.Lock()
	e, ok := a.dests[key]
	if !ok {
		if len(a.dests) >= a.max {
			a.mu.Unlock()
			drop("destinations", src)
			return
		}
		header := bytes.Clone(d.header)
		header[0], header[1] = 0, 0 // RSV.
		e = &udpDest{key: key, header: header, queue: make(chan []byte, udpQueueLen)}
		e.ctx, e.cancel = context.WithCancel(a.ctx)
		a.dests[key] = e
		a.wg.Add(1)
		go a.runDest(e)
	}
	a.mu.Unlock()
	select {
	case e.queue <- bytes.Clone(d.data):
	default:
		drop("queue", src)
	}
}

// runDest dials the destination and sends its datagrams. The destination ends
// when the association ends, or when a send or a receive fails.
func (a *udpAssociation) runDest(e *udpDest) {
	defer a.wg.Done()
	defer a.remove(e)
	defer e.cancel()
	conn, err := a.dial(e.ctx, e.key.dst)
	if err != nil {
		// The dialer logs the cause. The next datagram dials again.
		return
	}
	defer conn.Close()
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer e.cancel()
		// A send can wait for the connection, so the close here stops it.
		defer conn.Close()
		a.relayReplies(e, conn)
	}()
	for {
		select {
		case <-e.ctx.Done():
			return
		case b := <-e.queue:
			if _, err := conn.Write(b); err != nil {
				slog.Debug("Failed to send a UDP datagram", slog.String("destination", e.key.dst), slog.Any("error", err))
				return
			}
		}
	}
}

// relayReplies sends the datagrams of the destination to the client source.
func (a *udpAssociation) relayReplies(e *udpDest, conn net.Conn) {
	buf := make([]byte, len(e.header)+maxUDPPayload)
	h := copy(buf, e.header)
	for {
		n, err := conn.Read(buf[h:])
		if err != nil {
			if e.ctx.Err() == nil {
				slog.Debug("Failed to receive a UDP datagram", slog.String("destination", e.key.dst), slog.Any("error", err))
			}
			return
		}
		if _, err := a.pc.WriteToUDPAddrPort(buf[:h+n], e.key.src); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Debug("Failed to send a UDP datagram to the client", slog.String("source", e.key.src.String()), slog.Any("error", err))
		}
	}
}

// remove forgets the destination, so that the next datagram to it dials again.
func (a *udpAssociation) remove(e *udpDest) {
	a.mu.Lock()
	if a.dests[e.key] == e {
		delete(a.dests, e.key)
	}
	a.mu.Unlock()
}
