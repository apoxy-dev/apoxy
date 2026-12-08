// SPDX-License-Identifier: AGPL-3.0-only

// Package psp is the agent data path: SoftPSP packets, or QUIC data frames on the relay
// session. PSP (0x04, 0x29), path probes (0x02) and QUIC (0x40 and up) share the agent
// socket. Lane sockets send PSP packets and lane keepalives (0x03), and read PSP packets.
package psp

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/keys"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/quic-go/quic-go"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/vpc/p2p"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/mss"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/peerconn"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/udpbatch"
)

const (
	// DefaultMTU is the inner MTU when Config sets none.
	DefaultMTU = vpcv1alpha1.DefaultMTU
	// MaxMTU is the largest inner MTU.
	MaxMTU = vpcv1alpha1.MaxMTU
	// QUICMTU is the largest inner packet in a data frame on a relay session with
	// InitialPacketSize 1350: quic-go takes 1350 - 37 B, and the frame header is 5 B.
	QUICMTU = 1308
	// sockBuf is the send and receive buffer size of the agent socket, and of a
	// lane socket that reads.
	sockBuf = 16 << 20
	// laneRcvBuf is the receive buffer size of a lane socket that only sends.
	// Packets to it stay in this buffer.
	laneRcvBuf = 4 << 10
)

// laneKeepalive is the packet that keeps the path from the relay to a lane socket open.
var laneKeepalive = []byte{p2p.TypeKeepalive}

var (
	// ErrClosed is the error of calls on a closed binding or a removed peer.
	ErrClosed = errors.New("psp: binding or peer is closed")
	// ErrNoRoute is the error of a packet that no peer routes, or whose peer has no
	// transmit SA.
	ErrNoRoute = errors.New("psp: no route or no transmit SA")

	errDrop    = errors.New("psp: packet is not IP or is too large")
	errNoRelay = errors.New("psp: no relay session for data frames")
	errLimit   = errors.New("psp: breaker limit drops the packet")
)

// Demux gives the non-QUIC packets of an agent socket to its binding, and path probes to Probe.
// Set Handle, BatchEnd and Probe on the transport before it starts.
type Demux struct {
	// Probe gets the path probes on the QUIC read loop. It must not block or keep pkt.
	Probe func(pkt []byte, from net.Addr)

	b atomic.Pointer[Binding]
	// rx is the state of the read loop of the agent socket in the receive pipe. Only that read
	// loop uses it.
	rx rxReader
}

// Handle runs on the read loop of the agent socket. It waits as Binding.read does.
func (m *Demux) Handle(pkt []byte, from net.Addr) {
	if len(pkt) > 0 && pkt[0] == p2p.TypeProbe && m.Probe != nil {
		m.Probe(pkt, from)
		return
	}
	if b := m.b.Load(); b != nil {
		b.receive(&m.rx, pkt, addrPortOf(from))
		return
	}
	// No binding: the set of a read for the old binding counts in its stats.
	m.rx.retire(nil)
}

// BatchEnd is the NonQUICBatchEnd of the transport. It gives the packets of one read to
// the TUN device or the netstack.
func (m *Demux) BatchEnd() {
	if b := m.b.Load(); b != nil {
		b.readEnd(&m.rx)
		return
	}
	m.rx.retire(nil)
}

// Config configures a Binding.
type Config struct {
	// Transport is the agent socket. The caller owns it.
	Transport *quic.Transport
	// Demux has the NonQUICPacketHandler and the NonQUICBatchEnd of Transport.
	Demux *Demux
	// VNI is the network ID of the VPC.
	VNI uint32
	// MTU is the inner MTU, at most MaxMTU. Zero means DefaultMTU.
	MTU int
	// DeviceMTU is the MTU of the device on the binding, at most MTU. Zero means MTU.
	DeviceMTU int
	// OnTrip gets each change of a breaker limit. The peer is nil for the QUIC
	// data path. It must not block.
	OnTrip func(*Peer, Trip)
	// MasterKeyLifetime is the age at which Tick changes the master key of the receive SAs. Zero
	// means keys.DefaultMasterLifetime. It must be longer than the SA lifetime.
	MasterKeyLifetime time.Duration
}

// Binding is the data path of one VPC on one agent socket.
type Binding struct {
	tr     *quic.Transport
	demux  *Demux
	vni    uint32
	mtu    int
	devMTU int
	clamp  atomic.Int32 // MTU for the MSS of TCP SYN packets. Zero means off.
	ptb    limiter      // Limits the packet too big errors.
	table  *engine.RxTable
	rxq    *engine.RxQueue
	opens  openLimit // The opens of admit for packets from another address than their peer.
	recv   *keys.Receiver
	send   *keys.Sender
	seed   maphash.Seed
	quic   breaker // Breaker of the QUIC data path.
	onTrip func(*Peer, Trip)
	heads  heads // The first packets to destinations on the relay routes, for ICMP errors.

	// sources has the link of each source prefix, and def is the link of the other
	// sources. only is the link of a binding with one link, which sends each packet.
	sources engine.Routes[*Link]
	def     atomic.Pointer[Link]
	only    atomic.Pointer[Link]

	// direct is the direct table, and directN is its route count, so that an empty table costs one
	// load. Writers hold mu.
	direct  engine.Routes[*Peer]
	directN atomic.Int32
	own     atomic.Pointer[prefixSet] // The own list. Nil is an empty list.
	// exported has the networks that the agent advertises, for Accepts. Nil is an empty list.
	exported atomic.Pointer[prefixSet]
	takeOut  atomic.Pointer[TakeOut]
	// spis has the peer of each receive SA. A writer copies it under mu, and readers use no lock.
	spis atomic.Pointer[map[uint32]*Peer]

	// slots has the relay sessions of Peer.UseQUIC; a free place is nil. UseQUIC
	// replaces the slice under mu, and the data path reads it. inUse counts them.
	slots atomic.Pointer[[]*peerconn.Conn]
	inUse atomic.Int32

	ctx    context.Context // Ends at Close.
	cancel context.CancelFunc
	drv    atomic.Pointer[driver]
	// workers has the inject workers of the netstack driver. Close waits for them.
	workers sync.WaitGroup
	// laneConns are the sockets of send lanes 1 and up. Lane 0 sends on the
	// agent socket. Set under mu, closed at Close.
	laneConns [keys.MaxLanes]atomic.Pointer[net.UDPConn]
	// laneSends are the send sockets of the lanes in laneConns. A lane with none
	// sends on its laneConns socket. Set under mu before laneConns, closed at Close.
	laneSends [keys.MaxLanes]atomic.Pointer[udpbatch.SendSocket]
	// sendWarn logs one time that a lane has no send socket.
	sendWarn sync.Once
	// rxMu guards the receive queue and the read batch of a driver with no receive
	// pipe, because lane sockets and relay sessions read too.
	rxMu sync.Mutex
	// lanes is the state of the read loop of each lane socket in the receive pipe. Index 0 is not
	// used: the demux has the reader of the agent socket.
	lanes [keys.MaxLanes]rxReader

	mu      sync.Mutex
	links   []*Link
	peers   map[*keys.Peer]*Peer
	readers [keys.MaxLanes]*quic.Transport // The read loops of lane sockets 1 and up.
	keySeen keys.ReceiverStats             // The counts of recv that the metrics have.

	stats counters
	load  laneLoad

	directPeers atomic.Int32
}

// SetSocketOptions sets the buffers of the agent socket uc and makes it accept
// a zero UDP checksum. New does this for a Transport.Conn that is a *net.UDPConn.
func SetSocketOptions(uc *net.UDPConn) {
	if err := setSockBufs(uc, sockBuf, sockBuf); err != nil {
		slog.Debug("Failed to set the agent socket buffers", "bytes", sockBuf, "error", err)
	}
	if err := acceptZeroSum(uc); err != nil {
		slog.Debug("Failed to make the agent socket accept a zero UDP checksum", "error", err)
	}
}

// New returns a binding with a new master key and no peers.
func New(cfg Config) (*Binding, error) {
	if cfg.Transport == nil || cfg.Demux == nil || cfg.Transport.NonQUICPacketHandler == nil ||
		cfg.Transport.NonQUICBatchEnd == nil {
		return nil, errors.New("psp: no transport, or no demux as its NonQUICPacketHandler and NonQUICBatchEnd")
	}
	if cfg.VNI > pspwire.MaxVNI {
		return nil, pspwire.ErrVNI
	}
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.MTU < 0 || cfg.MTU > MaxMTU {
		return nil, fmt.Errorf("psp: MTU must be 1 to %d, got %d", MaxMTU, cfg.MTU)
	}
	if cfg.DeviceMTU == 0 {
		cfg.DeviceMTU = cfg.MTU
	}
	if cfg.DeviceMTU < 0 || cfg.DeviceMTU > cfg.MTU {
		return nil, fmt.Errorf("psp: device MTU must be 1 to %d, got %d", cfg.MTU, cfg.DeviceMTU)
	}
	// One receive queue. Many goroutines can open packets on it, and one checks the
	// replay window.
	table, err := engine.NewRxTable(engine.RxConfig{Queues: 1})
	if err != nil {
		return nil, err
	}
	recv, err := keys.NewReceiver(table, keys.ReceiverConfig{Version: pspwire.AESGCM128, MasterLifetime: cfg.MasterKeyLifetime})
	if err != nil {
		return nil, err
	}
	send, err := keys.NewSender(cfg.MTU)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &Binding{
		tr:     cfg.Transport,
		demux:  cfg.Demux,
		vni:    cfg.VNI,
		mtu:    cfg.MTU,
		devMTU: cfg.DeviceMTU,
		table:  table,
		rxq:    table.Queue(0),
		recv:   recv,
		send:   send,
		seed:   maphash.MakeSeed(),
		onTrip: cfg.OnTrip,
		ctx:    ctx,
		cancel: cancel,
		peers:  map[*keys.Peer]*Peer{},
	}
	b.ptb.rate.Store(tooBigRate)
	b.slots.Store(new([]*peerconn.Conn))
	b.spis.Store(&map[uint32]*Peer{})
	for i := range b.lanes {
		b.lanes[i].lane = i
	}
	if b.onTrip == nil {
		b.onTrip = func(*Peer, Trip) {}
	}
	if !cfg.Demux.b.CompareAndSwap(nil, b) {
		cancel()
		return nil, errors.New("psp: demux already has a binding")
	}
	if uc, ok := cfg.Transport.Conn.(*net.UDPConn); ok {
		SetSocketOptions(uc)
	}
	if err := cfg.Transport.Start(); err != nil {
		_ = b.Close()
		return nil, fmt.Errorf("psp: start transport: %w", err)
	}
	return b, nil
}

// Close stops the driver and the receive SAs, ends the read batch of a driver with no pipe, and
// waits for the inject workers. It does not close the transport.
func (b *Binding) Close() error {
	b.demux.b.CompareAndSwap(b, nil)
	b.cancel()
	// The read batch of a driver without a pipe has no other end after the cancel.
	if d := b.drv.Load(); d != nil && d.pipe == nil {
		d.endBatch()
	}
	b.mu.Lock()
	for _, p := range b.peers {
		b.removeLocked(p)
	}
	readers := b.readers
	b.readers = [keys.MaxLanes]*quic.Transport{}
	b.mu.Unlock()
	// A lane sender that waits in a send returns when its send socket closes.
	for i := range b.laneSends {
		if s := b.laneSends[i].Load(); s != nil {
			_ = s.Close()
		}
	}
	// Close waits for the read loop, so b.mu is not held.
	for _, tr := range readers {
		if tr != nil {
			_ = tr.Close()
		}
	}
	for i := range b.laneConns {
		if c := b.laneConns[i].Load(); c != nil {
			_ = c.Close()
		}
	}
	b.workers.Wait()
	return nil
}

// DeviceMTU returns the MTU for the device on the binding.
func (b *Binding) DeviceMTU() int { return b.devMTU }

// SetClampMTU clamps the TCP MSS to mtu and answers a larger packet with packet
// too big. Zero, or DeviceMTU or more, is off. It returns the old MTU.
func (b *Binding) SetClampMTU(mtu int) (old int) {
	if mtu >= b.devMTU {
		mtu = 0
	} else if mtu != 0 {
		mtu = max(mtu, DefaultMTU)
	}
	return int(b.clamp.Swap(int32(mtu)))
}

// ClampMTU returns the MTU of the MSS clamp, or 0 when the clamp is off.
func (b *Binding) ClampMTU() int { return int(b.clamp.Load()) }

// clampMSS lowers the MSS of a TCP SYN in pkt to fit the clamp, and to fit QUICMTU on the
// QUIC path.
func (b *Binding) clampMSS(pkt []byte, quic bool) {
	m := int(b.clamp.Load())
	if quic && b.devMTU > QUICMTU && (m == 0 || m > QUICMTU) {
		m = QUICMTU
	}
	if m != 0 {
		mss.Clamp(pkt, m)
	}
}

// pathMTU returns the largest inner packet that the data path of a peer carries now:
// QUICMTU in a data frame, and the clamp, when it is on, in a PSP packet.
func (b *Binding) pathMTU(quic bool) int {
	if quic {
		return QUICMTU
	}
	if m := int(b.clamp.Load()); m != 0 {
		return m
	}
	return b.mtu
}

// Update is a key change that Tick made for one peer.
type Update struct {
	Peer *Peer
	keys.Request
}

// Tick rekeys the due receive SAs and removes expired SAs, breaker limits and
// packet heads. Call it each second, and send each Update to its peer.
// It also returns the heads that the binding kept since the last Tick.
func (b *Binding) Tick(now time.Time) ([]Update, []Head, error) {
	b.heads.sweep(now)
	heads := b.heads.takeFresh()
	ups, err := b.recv.Tick(now)
	b.send.Expire(now)
	b.load.advance(now, &b.stats.txLanes)
	b.mu.Lock()
	b.countKeys()
	var opened []*Peer
	for _, p := range b.peers {
		p.updateLanes()
		if _, ok := p.br.expire(now); ok {
			opened = append(opened, p)
		}
	}
	out := make([]Update, 0, len(ups))
	for _, u := range ups {
		if p := b.peers[u.Peer]; p != nil {
			p.addRxSAs(u.SAs)
			out = append(out, Update{Peer: p, Request: u.Request})
		}
	}
	b.mu.Unlock()
	for _, p := range opened {
		b.onTrip(p, Trip{})
	}
	if _, ok := b.quic.expire(now); ok {
		b.onTrip(nil, Trip{})
	}
	return out, heads, err
}

// Rotate changes the master key at now, as Tick does at MasterKeyLifetime. The SAs of the old key
// stay until they expire.
func (b *Binding) Rotate(now time.Time) error {
	err := b.recv.Rotate(now)
	b.mu.Lock()
	b.countKeys()
	b.mu.Unlock()
	return err
}

var (
	keyRotations = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "apoxy_vpc_agent_master_key_rotations_total",
		Help: "Changes of the master key of the receive SAs of the agent.",
	})
	keyForced = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "apoxy_vpc_agent_master_key_forced_deletes_total",
		Help: "Receive SAs that a master key change deleted at once, because the SAs of the master key before it did not end yet.",
	})
)

func init() {
	metrics.Registry.MustRegister(keyRotations, keyForced)
}

// countKeys adds the master key changes and their forced deletes since the last call to the
// metrics. b.mu must be held.
func (b *Binding) countKeys() {
	st := b.recv.Stats()
	keyRotations.Add(float64(st.Rotations - b.keySeen.Rotations))
	keyForced.Add(float64(st.Forced - b.keySeen.Forced))
	b.keySeen = st
}

// RemovePeer deletes the routes and then the SAs of p. Send the returned revoke to the peer.
func (b *Binding) RemovePeer(p *Peer) keys.Request {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.removeLocked(p)
}

func (b *Binding) removeLocked(p *Peer) keys.Request {
	if p.removed {
		return keys.Request{Op: keys.OpRevoke}
	}
	// The routes go first, so that a lookup after this finds the next route and not a peer
	// with no SA.
	if p.l != nil {
		for _, pfx := range p.routes {
			p.l.routes.Remove(pfx, p)
		}
	} else {
		b.setDirectRoutes(p, nil)
		b.directPeers.Add(-1)
	}
	p.freeSlot()
	req := p.rx.Revoke()
	clear(p.rxSPIs)
	b.editSPIs(func(m map[uint32]*Peer) {
		for spi, q := range m {
			if q == p {
				delete(m, spi)
			}
		}
	})
	var spis []uint32
	for i := range keys.MaxLanes {
		if sa := p.tx.SA(i); sa != nil {
			spis = append(spis, sa.SPI())
		}
	}
	_, _ = p.tx.Apply(keys.Request{Op: keys.OpRevoke, SPIs: spis}, time.Time{})
	p.updateLanes()
	p.routes, p.removed = nil, true
	delete(b.peers, p.rx)
	return req
}

// openLanes opens the sockets of send lanes 1 to n-1. A lane with no socket
// sends on the agent socket. b.mu must be held.
func (b *Binding) openLanes(n int) {
	uc, ok := b.tr.Conn.(*net.UDPConn)
	if !ok || b.ctx.Err() != nil {
		return
	}
	for i := 1; i < min(n, len(b.laneConns)); i++ {
		if b.laneConns[i].Load() != nil {
			continue
		}
		c, s, err := b.listenLane(uc)
		if err != nil {
			slog.Warn("Failed to open a send lane socket", "lane", i, "error", err)
			return
		}
		// A driver that finds the socket of a lane must find its send socket too.
		b.laneSends[i].Store(s)
		b.laneConns[i].Store(c)
	}
}

// listenLane opens a UDP socket on the address of uc, with a new port, and its
// send socket. The send socket is nil when the system cannot open one.
func (b *Binding) listenLane(uc *net.UDPConn) (*net.UDPConn, *udpbatch.SendSocket, error) {
	la, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, nil, errors.New("agent socket has no UDP address")
	}
	network, ip := "udp", la.IP
	if ip4 := ip.To4(); ip4 != nil {
		network, ip = "udp4", ip4
	}
	laddr := &net.UDPAddr{IP: ip, Zone: la.Zone}
	c, s, err := udpbatch.Listen(network, laddr)
	if err != nil {
		cause := err
		if c, err = net.ListenUDP(network, laddr); err != nil {
			return nil, nil, err
		}
		b.sendWarn.Do(func() {
			slog.Warn("Failed to open a send socket for a lane, so the lane sends on its read socket", "error", cause)
		})
	}
	if err := setSockBufs(c, laneRcvBuf, sockBuf); err != nil {
		slog.Debug("Failed to set the lane socket buffers", "rcvBytes", laneRcvBuf, "sndBytes", sockBuf, "error", err)
	}
	if err := acceptZeroSum(c); err != nil {
		slog.Debug("Failed to make the lane socket accept a zero UDP checksum", "error", err)
	}
	syncSend(s)
	return c, s, nil
}

// syncSend copies the options of a lane socket to its send socket s. It does
// nothing for a lane with no send socket.
func syncSend(s *udpbatch.SendSocket) {
	if s == nil {
		return
	}
	if err := s.Sync(); err != nil {
		slog.Debug("Failed to copy the lane socket options to the send socket", "error", err)
	}
}

// OpenLanes opens the sockets of send lanes 1 to n-1 and returns their ports
// in lane order. It stops at the first lane with no socket.
func (b *Binding) OpenLanes(n int) []uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return nil
	}
	b.openLanes(n)
	var ports []uint16
	for i := 1; i < min(n, len(b.laneConns)); i++ {
		c := b.laneConns[i].Load()
		if c == nil {
			break
		}
		ports = append(ports, uint16(c.LocalAddr().(*net.UDPAddr).Port))
	}
	return ports
}

// ReadLanes starts a read loop on each open lane socket, which gives its PSP
// packets to the driver as the agent socket does.
func (b *Binding) ReadLanes() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return ErrClosed
	}
	for i := 1; i < len(b.laneConns); i++ {
		c := b.laneConns[i].Load()
		if c == nil || b.readers[i] != nil {
			continue
		}
		if err := setSockBufs(c, sockBuf, sockBuf); err != nil {
			slog.Debug("Failed to set the lane socket buffers", "bytes", sockBuf, "error", err)
		}
		tr := &quic.Transport{
			Conn:                 c,
			EnableGRO:            b.tr.EnableGRO,
			NonQUICPacketHandler: func(pkt []byte, from net.Addr) { b.receive(&b.lanes[i], pkt, addrPortOf(from)) },
			NonQUICBatchEnd:      func() { b.readEnd(&b.lanes[i]) },
		}
		if err := tr.Start(); err != nil {
			return fmt.Errorf("psp: start the read loop of lane %d: %w", i, err)
		}
		// The transport set options on the socket, for example UDP GRO.
		syncSend(b.laneSends[i].Load())
		b.readers[i] = tr
	}
	return nil
}

// KeepLanes sends a lane keepalive from each lane socket to dst, so that the
// path back from dst stays open.
func (b *Binding) KeepLanes(dst netip.AddrPort) {
	ua := net.UDPAddrFromAddrPort(dst)
	for i := range b.laneConns {
		if c := b.laneConns[i].Load(); c != nil {
			_, _ = c.WriteToUDP(laneKeepalive, ua)
		}
	}
}

// LaneConns returns the open sockets of send lanes 1 and up.
func (b *Binding) LaneConns() []*net.UDPConn {
	var out []*net.UDPConn
	for i := range b.laneConns {
		if c := b.laneConns[i].Load(); c != nil {
			out = append(out, c)
		}
	}
	return out
}

// LaneSendQueue returns the bytes that the lane send sockets sent and the NIC
// did not complete. The sockets of LaneConns do not have these bytes.
func (b *Binding) LaneSendQueue() int {
	var n int
	for i := range b.laneSends {
		if s := b.laneSends[i].Load(); s != nil {
			n += s.Queued()
		}
	}
	return n
}

// laneConn returns the socket of a send lane, or nil for lane 0 and for a
// lane with no socket.
func (b *Binding) laneConn(lane byte) *net.UDPConn {
	if lane == 0 || int(lane) >= len(b.laneConns) {
		return nil
	}
	return b.laneConns[lane].Load()
}

// AddRoute sends the inner packets of the link of p for pfx to p, and lets p send
// from pfx. A prefix has one relay on a link.
func (b *Binding) AddRoute(pfx netip.Prefix, p *Peer) error {
	pfx = pfx.Masked()
	b.mu.Lock()
	defer b.mu.Unlock()
	if p.removed {
		return ErrClosed
	}
	if p.l == nil {
		return errDirect
	}
	if slices.Contains(p.routes, pfx) {
		return nil
	}
	if err := p.l.routes.Add(pfx, p); err != nil {
		return err
	}
	p.routes = append(p.routes, pfx)
	return nil
}

// RemoveRoute removes the route of pfx to p and reports whether it did.
func (b *Binding) RemoveRoute(pfx netip.Prefix, p *Peer) bool {
	pfx = pfx.Masked()
	b.mu.Lock()
	defer b.mu.Unlock()
	i := slices.Index(p.routes, pfx)
	if i < 0 || p.l == nil {
		return false
	}
	p.routes = slices.Delete(p.routes, i, i+1)
	p.l.routes.Remove(pfx, p)
	return true
}

// Stats are the packet counters of a binding. They count PSP packets and QUIC data frames
// together.
type Stats struct {
	RxPackets    uint64 // Packets that passed the checks and went to the driver.
	RxDrops      uint64 // Packets that failed a check or the delivery, for example no SA.
	RxDenied     uint64 // Packets to a destination that Accepts refuses. RxDrops has them.
	RxNoDriver   uint64 // Packets dropped because no driver runs.
	RxOther      uint64 // Non-QUIC packets that are not PSP, for example probes.
	TxPackets    uint64 // Packets sent.
	TxNoRoute    uint64 // Inner packets with no route or no transmit SA.
	TxDrops      uint64 // Inner packets that a size check, a seal or a write dropped.
	TxLimitDrops uint64 // Inner packets that the limiter of a tripped breaker dropped.
	TxTooBig     uint64 // Packet too big errors given to the driver. TxDrops has their packets.
	// The PSP packets that Admit or the open dropped, by reason. RxDrops has them.
	RxMalformed  uint64 // A bad PSP header or length.
	RxUnknownSPI uint64 // No receive SA with the SPI and the PSP version of the packet.
	RxOpenLimit  uint64 // Not from the peer of the SA, with no open or no room in the read path.
	RxAuth       uint64 // The packet did not authenticate.
}

type counters struct {
	rxPackets, rxDrops, rxNoDriver, rxOther     atomic.Uint64
	rxDenied                                    atomic.Uint64 // Not in rxDrops: Stats adds it.
	rxMalformed, rxUnknownSPI, rxOpenLimit      atomic.Uint64 // In rxDrops too.
	rxAuth                                      atomic.Uint64 // In rxDrops too.
	txPackets, txNoRoute, txDrops, txLimitDrops atomic.Uint64
	txFrames                                    atomic.Uint64 // Data frames sent.
	txTooBig                                    atomic.Uint64
	txLanes                                     [keys.MaxLanes]atomic.Uint64
	rxLanes                                     [keys.MaxLanes]atomic.Uint64 // PSP packets read on each socket.
}

// Stats returns the packet counters.
func (b *Binding) Stats() Stats {
	c := &b.stats
	denied := c.rxDenied.Load()
	return Stats{
		RxPackets:    c.rxPackets.Load(),
		RxDrops:      c.rxDrops.Load() + denied,
		RxDenied:     denied,
		RxNoDriver:   c.rxNoDriver.Load(),
		RxOther:      c.rxOther.Load(),
		TxPackets:    c.txPackets.Load(),
		TxNoRoute:    c.txNoRoute.Load(),
		TxDrops:      c.txDrops.Load(),
		TxLimitDrops: c.txLimitDrops.Load(),
		TxTooBig:     c.txTooBig.Load(),
		RxMalformed:  c.rxMalformed.Load(),
		RxUnknownSPI: c.rxUnknownSPI.Load(),
		RxOpenLimit:  c.rxOpenLimit.Load(),
		RxAuth:       c.rxAuth.Load(),
	}
}

// LanePackets returns the PSP packets sent on each send lane, up to the last
// lane that sent a packet.
func (b *Binding) LanePackets() []uint64 { return lanePackets(&b.stats.txLanes) }

// RxLanePackets returns the PSP packets read on the agent socket and on each
// lane socket, up to the last socket that read a packet.
func (b *Binding) RxLanePackets() []uint64 { return lanePackets(&b.stats.rxLanes) }

func lanePackets(c *[keys.MaxLanes]atomic.Uint64) []uint64 {
	out := make([]uint64, len(c))
	n := 0
	for i := range out {
		if out[i] = c[i].Load(); out[i] > 0 {
			n = i + 1
		}
	}
	return out[:n]
}

// quicPath reports whether a relay session carries data frames of the binding.
func (b *Binding) quicPath() bool { return b.inUse.Load() > 0 }

// UseQUIC sends the packets with a route to p as data frames on the relay session of
// pc, not as PSP packets. Nil sends PSP packets again. Both paths always receive.
func (p *Peer) UseQUIC(pc *peerconn.Conn) error {
	b := p.b
	b.mu.Lock()
	defer b.mu.Unlock()
	p.freeSlot()
	if pc == nil {
		return nil
	}
	if p.removed {
		return ErrClosed
	}
	if p.l == nil {
		return errDirect
	}
	slots := slices.Clone(*b.slots.Load())
	i := slices.Index(slots, nil)
	if i < 0 {
		i, slots = len(slots), append(slots, nil)
	}
	slots[i] = pc
	b.slots.Store(&slots)
	b.inUse.Add(1)
	p.slot.Store(int32(i + 1))
	return nil
}

// freeSlot ends UseQUIC of p. b.mu must be held.
func (p *Peer) freeSlot() {
	i := p.slot.Swap(0)
	if i == 0 {
		return
	}
	b := p.b
	slots := slices.Clone(*b.slots.Load())
	slots[i-1] = nil
	b.slots.Store(&slots)
	b.inUse.Add(-1)
}

// dataConn returns the relay session of a data frame from its slot, or nil.
func (b *Binding) dataConn(slot int) *peerconn.Conn {
	slots := *b.slots.Load()
	if slot < 1 || slot > len(slots) {
		return nil
	}
	return slots[slot-1]
}

// ReportQUIC gives the QUIC packets lost on the relay connections, in total, to the
// breaker of the data frames. Call it every 500 ms.
func (b *Binding) ReportQUIC(now time.Time, lost uint64) {
	if t, ok := b.quic.addQUIC(now, b.stats.txFrames.Load(), lost); ok {
		b.onTrip(nil, t)
	}
}

// QUICLimit returns the send limit of the data frames in bytes per second, or 0
// when there is none.
func (b *Binding) QUICLimit() int64 { return b.quic.limit() }

// receive gives a PSP packet from the address from to the socket of reader r to the driver, on
// the read loop of that socket, after admit (admit.go), and counts the other packets.
func (b *Binding) receive(r *rxReader, pkt []byte, from netip.AddrPort) {
	if len(pkt) == 0 || (pkt[0] != pspwire.NextHdrV4 && pkt[0] != pspwire.NextHdrV6) {
		b.stats.rxOther.Add(1)
		return
	}
	took, err := b.admit(pkt, from)
	if err != nil {
		b.rejectRead(r, err)
		return
	}
	// A packet that took an open does not wait for a free set or rxMu, so the QUIC reads continue.
	b.read(r, pkt, from, !took)
}

// addrPortOf returns the address of a UDP source, or the zero address.
func addrPortOf(a net.Addr) netip.AddrPort {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := ua.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// pipeOf returns the receive pipe of the driver d, or nil.
func pipeOf(d *driver) *rxPipe {
	if d == nil {
		return nil
	}
	return d.pipe
}

// read gives a packet of reader r from the outer address from to the driver on the read loop of r:
// a copy into the receive pipe, or an open. It waits for rxMu or a free set only if wait is true.
func (b *Binding) read(r *rxReader, pkt []byte, from netip.AddrPort, wait bool) {
	d := b.drv.Load()
	r.retire(pipeOf(d))
	if d == nil {
		b.stats.rxNoDriver.Add(1)
		return
	}
	if d.pipe != nil {
		d.pipe.add(r, pkt, from, wait)
		return
	}
	if wait {
		b.rxMu.Lock()
	} else if !b.rxMu.TryLock() {
		b.rejectRead(r, errOpenLimit)
		return
	}
	defer b.rxMu.Unlock()
	if d.closed() {
		// Close ended the read batch of d, so a packet after that has no batch.
		b.stats.rxDrops.Add(1)
		return
	}
	if r.lane >= 0 {
		b.stats.rxLanes[r.lane].Add(1)
	}
	b.open(d, r, pkt, from)
	// A packet that took an open goes to the driver now, so that readEnd does not wait for rxMu.
	if !wait && r.queued.Swap(false) {
		d.batch.flush()
	}
}

// readEnd gives the packets of one read of reader r to the driver.
func (b *Binding) readEnd(r *rxReader) {
	d := b.drv.Load()
	r.retire(pipeOf(d))
	// The flag ends here also when the driver closed after the read: its close flushed the batch.
	queued := r.queued.Swap(false)
	switch {
	case d == nil:
	case d.pipe != nil:
		d.pipe.flush(r)
	case queued:
		// A read that gave no packet to the batch does not wait for the read loop that holds rxMu.
		b.rxMu.Lock()
		d.batch.flush()
		b.rxMu.Unlock()
	}
}

// open opens a PSP packet or a data frame of reader r in place, and gives it to the driver or the
// take-out. A driver with no pipe uses it, with b.rxMu held.
func (b *Binding) open(d *driver, r *rxReader, pkt []byte, from netip.AddrPort) {
	var inner []byte
	var o engine.Opened
	var err error
	if r.link != nil {
		inner, err = peerconn.OpenData(pkt, b.vni, r.link.routed)
	} else {
		inner, o, err = b.rxq.Open(pkt)
		if err != nil {
			b.failedOpen(err)
		}
	}
	if err != nil {
		b.stats.rxDrops.Add(1)
		return
	}
	// The destination check goes before the replay window, so a refused packet does not move it.
	if b.denied(inner, o, r.link) {
		return
	}
	if r.link == nil && b.rxq.Accept(o) != nil {
		b.stats.rxDrops.Add(1)
		return
	}
	if b.takeOut.Load() != nil && b.takes(inner) {
		if !b.give(inner, o, r.link, from) {
			b.stats.rxDrops.Add(1)
		}
		return
	}
	if r.link == nil && b.directPeers.Load() != 0 {
		b.countDirectRx(inner, o)
	}
	r.queued.Store(true)
	b.deliver(d, inner)
}

// deliver gives an inner packet of the PSP path or the QUIC path to the read batch of d, after
// the MSS clamp, with b.rxMu held. The receive pipe is the other place where both paths deliver.
func (b *Binding) deliver(d *driver, inner []byte) {
	b.clampMSS(inner, b.quicPath())
	d.batch.add(inner)
}
