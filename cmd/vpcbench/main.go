// SPDX-License-Identifier: AGPL-3.0-only

// Command vpcbench measures TCP flows between two VPC agents, through a v2
// relay or directly. The relay makes a CA and serves relay sessions with test
// fakes, with no apiserver. Its data plane and QUIC run on the relay device of
// a link (-iface, or -imds on EC2), which takes all packets of the link with
// -mode Dedicated (the default), so its control port is on another link. The server and the client get the CA and the QUIC address
// of the relay on the control port. The client prints one JSON line that
// "perfrig run -workload exec" reads. The relay is the sidecar of the server.
// perfrig stops it after the server exits:
//
//	perfrig run -workload exec -name vpc-netstack-psp -relay-netns -ready tcp:4433 -streams 4 -omit 5s -duration 30s \
//	  -sidecar-argv '["vpcbench","relay","-iface","perf-r","-listen","$RELAY_CTL_IP:4443"]' \
//	  -server-argv '["vpcbench","server","-relay","$RELAY_CTL_IP:4443","-listen","$SERVER_IP:4433"]' \
//	  -client-argv '["vpcbench","client","-relay","$RELAY_CTL_IP:4443","-server","$SERVER_IP:4433","-cc","bbr","-streams","$STREAMS","-omit","${OMIT_S}s","-duration","${DURATION_S}s"]'
//
// With -stop-relay, the client stops the relay at the end. "perfrig node" uses
// it when the relay runs on its own host.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"google.golang.org/protobuf/proto"

	configv1alpha1 "github.com/apoxy-dev/apoxy/api/config/v1alpha1"
	"github.com/apoxy-dev/apoxy/cmd/internal/bench"
	tunnet "github.com/apoxy-dev/apoxy/pkg/tunnel/net"
	"github.com/apoxy-dev/apoxy/pkg/vpc/agent"
	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp/keyproto"
	"github.com/apoxy-dev/apoxy/pkg/vpc/vpctest"
	dp "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

const (
	relayID  = "vpcbench-relay"
	project  = "vpcbench"
	vpcName  = "bench"
	vni      = 0x7662
	sinkPort = 5201
	echoPort = 7
	// callTimeout limits each control call.
	callTimeout = 30 * time.Second
	// echoWait is how long the client waits for the last probe echoes.
	echoWait = time.Second
)

// Overlay addresses of -via direct.
var (
	directClient = netip.MustParseAddr("fd61:706f:7879:12:3400:1::1")
	directServer = netip.MustParseAddr("fd61:706f:7879:12:3400:2::1")
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if len(os.Args) >= 2 && isFloodCmd(os.Args[1]) {
		os.Exit(floodMain(os.Args[1], os.Args[2:]))
	}
	if len(os.Args) < 2 || (os.Args[1] != "relay" && os.Args[1] != "server" && os.Args[1] != "client") {
		fmt.Fprintln(os.Stderr, "usage: vpcbench relay -iface LINK -listen HOST:PORT [flags]\n"+
			"       vpcbench server -listen HOST:PORT -relay HOST:PORT [flags]\n"+
			"       vpcbench client -server HOST:PORT -relay HOST:PORT [flags]\n"+
			"       vpcbench flood-relay -id ROW -listen HOST:PORT -xdp LINK [flags]\n"+
			"       vpcbench flood-counter -id ROW -listen HOST:PORT -xdp LINK [flags]\n"+
			"       vpcbench flood-source -id ROW -server HOST:PORT [-relay HOST:PORT] [flags]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	o, err := parseFlags(cmd, os.Args[2:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	o.prof, err = o.Profiles.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch cmd {
	case "relay":
		err = runRelay(ctx, o, nil)
	case "server":
		err = runServer(ctx, o, nil)
	default:
		err = runClient(ctx, o, os.Stdout)
	}
	if perr := o.prof.Stop(); perr != nil {
		slog.Warn("Failed to write the profiles", "error", perr)
	}
	if err != nil {
		slog.Error("Benchmark failed", "error", err)
		stop()
		os.Exit(1)
	}
}

// options are the flags of all commands.
type options struct {
	Listen, Iface, Relay, Server, WorkDir string
	Driver, Transport, Via, CC            string
	MTU, Streams, Lanes                   int
	Omit, Duration                        time.Duration
	Idle, ProbeInterval                   time.Duration
	// StartTimeout limits each wait for the relay, an attach or PSP mode.
	StartTimeout time.Duration
	// StopRelay makes the client stop the relay at the end.
	StopRelay bool
	// IMDS makes the relay find its interface in IMDSv2, as the product relay does.
	IMDS bool
	// Mode is the mode of the relay interface: Dedicated or Shared.
	Mode string
	// ZeroCopy makes the relay interface demand zero-copy. False: copy mode.
	ZeroCopy bool
	Profiles bench.Profiles
	// prof are the profiles that main started. Nil: the run has no profiles.
	prof *bench.Running
}

// marked tells the profiles that the run took mark i of a measured window with the length window.
func (o options) marked(i int, window time.Duration) {
	if err := o.prof.Mark(i, window); err != nil {
		slog.Warn("Failed to start or write a part of the profiles", "mark", i, "error", err)
	}
}

// parseFlags reads the flags of cmd and checks them.
func parseFlags(cmd string, args []string, out io.Writer) (options, error) {
	o := options{WorkDir: os.Getenv("WORK_DIR")}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&o.WorkDir, "work-dir", o.WorkDir, "directory of the CA file and the agent certs (default $WORK_DIR)")
	fs.IntVar(&o.MTU, "mtu", 0, "relay: VPC MTU; agents: device MTU (0 means the default)")
	o.Profiles.AddFlags(fs)
	if cmd != "client" {
		fs.StringVar(&o.Listen, "listen", "", "TCP control address; server: also UDP with -via direct")
	}
	if cmd == "relay" {
		fs.StringVar(&o.Iface, "iface", "", "link of the relay device (AF_XDP, Linux only); the relay uses the addresses that the kernel has on it")
		fs.BoolVar(&o.IMDS, "imds", false, "find the relay link and its address in IMDSv2 of the EC2 instance, as the product relay does: the ENI with device number 1 with -mode Dedicated, the primary ENI with -mode Shared")
		fs.StringVar(&o.Mode, "mode", string(configv1alpha1.RelayInterfaceModeDedicated), "mode of the relay link: Dedicated, where the relay takes all packets, or Shared, where it takes only UDP 443 and 1000 to its addresses and the kernel gets the others")
		fs.BoolVar(&o.ZeroCopy, "zero-copy", false, "the relay link must open AF_XDP in zero-copy (default: copy mode)")
		fs.IntVar(&o.Lanes, "lanes", relay.MaxLaneSources, "most lane ports that the relay takes from a session; 0 makes agents send on one port")
	}
	if cmd != "relay" {
		fs.StringVar(&o.Relay, "relay", "", "control address host:port of the relay")
		fs.StringVar(&o.Driver, "driver", "netstack", "data path driver: netstack or tun")
		fs.StringVar(&o.Transport, "transport", "psp", "data transport through the relay: psp or quic")
		fs.StringVar(&o.Via, "via", "relay", "data path: relay, or direct with no relay and no agent")
		fs.DurationVar(&o.StartTimeout, "start-timeout", 30*time.Second, "time limit of each wait for the relay, the server, an attach or PSP mode")
	}
	if cmd == "client" {
		fs.StringVar(&o.Server, "server", "", "server control address host:port")
		fs.StringVar(&o.CC, "cc", "", "TCP congestion control, for example bbr or cubic (default: the stack default)")
		fs.IntVar(&o.Streams, "streams", 4, "parallel TCP flows")
		fs.DurationVar(&o.Omit, "omit", 5*time.Second, "warm-up of the flows before the measurement")
		fs.DurationVar(&o.Duration, "duration", 30*time.Second, "measured time")
		fs.DurationVar(&o.Idle, "idle", time.Second, "RTT probe time before the flows start")
		fs.DurationVar(&o.ProbeInterval, "probe-interval", 10*time.Millisecond, "RTT probe interval")
		fs.BoolVar(&o.StopRelay, "stop-relay", false, "stop the relay at the end of the run")
	}
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return o, o.check(cmd)
}

func (o options) check(cmd string) error {
	agentCmd := cmd != "relay"
	switch {
	case agentCmd && o.Driver != "netstack" && o.Driver != "tun":
		return fmt.Errorf("unknown -driver %q: want netstack or tun", o.Driver)
	case agentCmd && o.Transport != "psp" && o.Transport != "quic":
		return fmt.Errorf("unknown -transport %q: want psp or quic", o.Transport)
	case agentCmd && o.Via != "relay" && o.Via != "direct":
		return fmt.Errorf("unknown -via %q: want relay or direct", o.Via)
	case o.Via == "direct" && o.Transport == "quic":
		return errors.New("-via direct sends only PSP")
	case cmd != "client" && o.Listen == "":
		return errors.New("-listen is required")
	case cmd == "relay" && (o.Iface == "") == !o.IMDS:
		return errors.New("set one of -iface and -imds")
	case cmd == "relay" && o.Mode != string(configv1alpha1.RelayInterfaceModeDedicated) && o.Mode != string(configv1alpha1.RelayInterfaceModeShared):
		return errors.New("-mode must be Shared or Dedicated")
	case cmd == "client" && o.Server == "":
		return errors.New("-server is required")
	case o.Via == "relay" && o.Relay == "":
		return errors.New("-relay is required with -via relay")
	case agentCmd && o.Via == "relay" && o.WorkDir == "":
		return errors.New("set -work-dir or WORK_DIR")
	case agentCmd && o.StartTimeout <= 0:
		return errors.New("-start-timeout must be positive")
	case o.MTU < 0:
		return errors.New("-mtu must not be negative")
	case o.Lanes < 0 || o.Lanes > relay.MaxLaneSources:
		return fmt.Errorf("-lanes must be 0 to %d", relay.MaxLaneSources)
	case cmd == "client" && (o.Streams < 1 || o.Duration <= 0 || o.Omit < 0 || o.Idle < 0 || o.ProbeInterval <= 0):
		return errors.New("-streams and -duration must be positive, -omit and -idle must not be negative, and -probe-interval must be positive")
	}
	return nil
}

// overlay is the network of the TCP flows: a netstack, or the kernel through
// a TUN device.
type overlay interface {
	Listen(a netip.AddrPort) (net.Listener, error)
	ListenUDP(a netip.AddrPort) (net.PacketConn, error)
	Dial(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
	DialUDP(dst netip.AddrPort) (net.Conn, error)
	// TCPCounters returns the TCP segments sent and retransmitted.
	TCPCounters() (sent, retrans uint64)
	// LinkDrops returns the packets that the overlay dropped before the
	// driver got them, or -1.
	LinkDrops() int64
	CC() string
	Close()
}

// side is one agent: its binding and the overlay on it.
type side struct {
	a    *agent.Agent // Nil with -via direct.
	uc   *net.UDPConn // The agent socket.
	b    *psp.Binding
	addr netip.Addr // Overlay address.
	net  overlay
	q    *queueSampler // Nil when it cannot read the socket queues.
	stop []func()      // close runs them in reverse order.
}

func (s *side) close() {
	for i := len(s.stop) - 1; i >= 0; i-- {
		s.stop[i]()
	}
	s.stop = nil
}

// startNet runs the driver of o on the binding, with a route to dst.
func (s *side) startNet(ctx context.Context, fail context.CancelCauseFunc, o options, dst netip.Prefix) error {
	slog.Info("Agent socket is ready", "address", s.uc.LocalAddr().String(), "rcvbuf", sockRcvbuf(s.uc))
	ctx, cancel := context.WithCancel(ctx)
	s.q = sampleQueues(ctx, s.uc, s.b.LaneConns, s.b.LaneSendQueue)
	var err error
	if o.Driver == "tun" {
		s.net, err = startTun(ctx, fail, s.b, s.addr, dst, o.CC)
	} else {
		s.net, err = startNetstack(ctx, fail, s.b, s.addr, o.CC)
	}
	if err != nil {
		cancel()
		return err
	}
	s.stop = append(s.stop, func() {
		cancel()
		s.net.Close()
	})
	return nil
}

// startAgent runs an agent that attaches at the relay with the QUIC address
// relayAddr with a cert from ca, and starts its driver.
func startAgent(ctx context.Context, fail context.CancelCauseFunc, o options, name string, ca *vpctest.CA, relayAddr string) (*side, error) {
	cred := filepath.Join(o.WorkDir, name+"-cred.json")
	// A cert from the CA of an earlier run does not work.
	if err := os.Remove(cred); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	uc, err := listenUDPFor(relayAddr)
	if err != nil {
		return nil, err
	}
	var conn net.PacketConn = uc
	if o.Transport == "quic" {
		// The binding sets these options only on a *net.UDPConn, so the QUIC run sets them here.
		psp.SetSocketOptions(uc)
		conn = vpctest.NoProbeConn{UDPConn: uc}
	}
	tr := &quic.Transport{Conn: conn}
	s := &side{uc: uc, stop: []func(){func() {
		_ = tr.Close()
		_ = uc.Close()
	}}}
	var mu sync.Mutex
	attached := make(chan struct{})
	s.a = agent.New(agent.Config{
		Identity: identity.NewManager(cred, func(context.Context) (*identity.Credential, error) {
			return ca.Credential(project, vpcName, name, 24*time.Hour)
		}),
		Relays:     []identity.Relay{{ID: relayID, Addresses: []string{relayAddr}}},
		RelayRoots: ca.Pool(),
		Sessions:   1,
		Transport:  tr,
		Name:       name,
		MTU:        o.MTU,
		Addresses:  hostAddrs{},
		OnAttach: func(b *psp.Binding, addr netip.Addr, _ []netip.Prefix) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case !s.addr.IsValid():
				s.b, s.addr = b, addr
				close(attached)
			case addr != s.addr:
				fail(fmt.Errorf("agent %s attached again with the new address %s", name, addr))
			}
		},
	})
	actx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.a.Run(actx); err != nil && actx.Err() == nil {
			fail(fmt.Errorf("agent %s: %w", name, err))
		}
	}()
	s.stop = append(s.stop, func() {
		cancel()
		<-done
	})
	select {
	case <-attached:
	case <-ctx.Done():
		s.close()
		return nil, context.Cause(ctx)
	case <-time.After(o.StartTimeout):
		s.close()
		return nil, fmt.Errorf("agent %s did not attach in %s", name, o.StartTimeout)
	}
	if err := waitMode(ctx, s.a, name, o.Transport, o.StartTimeout); err != nil {
		s.close()
		return nil, err
	}
	if err := s.startNet(ctx, fail, o, tunnet.NetworkPrefixOf(s.addr)); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// waitMode waits until the relay session of a is in the mode of transport: PSP mode
// after a probe passed, or QUIC mode after the probe failed.
func waitMode(ctx context.Context, a *agent.Agent, name, transport string, limit time.Duration) error {
	want, reason := dp.Mode_MODE_PSP, dp.FallbackReason_FALLBACK_REASON_UNSPECIFIED
	if transport == "quic" {
		want, reason = dp.Mode_MODE_QUIC, dp.FallbackReason_FALLBACK_REASON_PROBE_TIMEOUT
	}
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	end := time.After(limit)
	for st := a.Status(); st.Mode != want || st.Reason != reason; st = a.Status() {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-end:
			if transport == "quic" {
				return fmt.Errorf("agent %s did not fall back to QUIC mode in %s: mode %s, reason %s", name, limit, st.Mode, st.Reason)
			}
			return fmt.Errorf("agent %s did not change to PSP mode in %s: the path to the PSP port of the relay carries no PSP", name, limit)
		case <-t.C:
		}
	}
	return nil
}

// hostAddrs lists the addresses of the host interfaces. The agent opens lanes
// only when the relay sees one of them.
type hostAddrs struct{}

func (hostAddrs) HostAddrs() ([]netip.Addr, error) {
	ifas, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range ifas {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// listenUDPFor opens an agent socket in the address family of addr.
func listenUDPFor(addr string) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	network := "udp6"
	if ua.IP.To4() != nil {
		network = "udp4"
	}
	return net.ListenUDP(network, nil)
}

// newDirect makes a binding on uc with one peer at peerAddr that routes the
// overlay address peer. It is the -via direct side, with no agent.
func newDirect(o options, uc *net.UDPConn, self, peer netip.Addr, peerAddr netip.AddrPort) (*side, *psp.Peer, error) {
	dm := &psp.Demux{}
	tr := &quic.Transport{Conn: uc, EnableGRO: true, NonQUICPacketHandler: dm.Handle, NonQUICBatchEnd: dm.BatchEnd}
	b, err := psp.New(psp.Config{Transport: tr, Demux: dm, VNI: vni, MTU: o.MTU})
	if err != nil {
		return nil, nil, err
	}
	s := &side{uc: uc, b: b, addr: self, stop: []func(){func() {
		_ = b.Close()
		_ = tr.Close()
	}}}
	slog.Info("Adding the direct peer", "addr", peerAddr)
	l, err := b.AddLink()
	var p *psp.Peer
	if err == nil {
		// The binding takes only the inner packets to its own addresses.
		err = l.AddSource(netip.PrefixFrom(self, self.BitLen()))
	}
	if err == nil {
		p, err = l.AddRelay(peerAddr)
	}
	if err == nil {
		err = b.AddRoute(netip.PrefixFrom(peer, peer.BitLen()), p)
	}
	if err != nil {
		s.close()
		return nil, nil, err
	}
	return s, p, nil
}

func offerKeys(p *psp.Peer) ([]byte, error) {
	req, err := p.Offer(time.Now())
	if err != nil {
		return nil, err
	}
	return proto.Marshal(keyproto.ToProto(req))
}

func applyKeys(p *psp.Peer, b []byte) error {
	var m dp.KeysRequest
	if err := proto.Unmarshal(b, &m); err != nil {
		return err
	}
	req, err := keyproto.FromProto(&m)
	if err != nil {
		return err
	}
	_, err = p.Apply(req, time.Now())
	return err
}

// request is one control message: ca, hello, mark or stop.
type request struct {
	Op string `json:"op"`
	// Port is the UDP port of the client in a hello with -via direct.
	Port int    `json:"port,omitempty"`
	Keys []byte `json:"keys,omitempty"` // Hello with -via direct: a dp.KeysRequest.
	// Index is the number of a mark: 1 at the start of the measured window, 2 at its end.
	// Window is the length of the measured window.
	Index  int           `json:"index,omitempty"`
	Window time.Duration `json:"window,omitempty"`
	// Flood is the row of a flood command, and in a hello its flows.
	Flood *floodHello `json:"flood,omitempty"`
}

// reply answers a request.
type reply struct {
	CA []byte `json:"ca,omitempty"` // Ca: the CA cert and key in PEM.
	// Addr is the QUIC address of the relay in a ca reply, and the overlay address of the server in
	// a hello reply.
	Addr  string `json:"addr,omitempty"`
	Keys  []byte `json:"keys,omitempty"`
	Mark  mark   `json:"mark"`
	Error string `json:"error,omitempty"`
	// Flood is the mark of a flood relay or counter.
	Flood *floodMark `json:"flood,omitempty"`
}

// ctl is a control connection, with one JSON line each way for each call.
type ctl struct {
	c   net.Conn
	enc *json.Encoder
	dec *json.Decoder
}

func newCtl(c net.Conn) *ctl {
	return &ctl{c: c, enc: json.NewEncoder(c), dec: json.NewDecoder(bufio.NewReader(c))}
}

// dialCtl connects to the control port at addr. It tries again until the
// port opens or timeout ends.
func dialCtl(ctx context.Context, addr string, timeout time.Duration) (*ctl, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	for {
		c, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			return newCtl(c), nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("connect to the control port %s: %w", addr, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (c *ctl) call(req request) (reply, error) {
	var rep reply
	_ = c.c.SetDeadline(time.Now().Add(callTimeout))
	if err := c.enc.Encode(req); err != nil {
		return rep, fmt.Errorf("send %s to %s: %w", req.Op, c.c.RemoteAddr(), err)
	}
	if err := c.dec.Decode(&rep); err != nil {
		return rep, fmt.Errorf("read the %s reply of %s: %w", req.Op, c.c.RemoteAddr(), err)
	}
	if rep.Error != "" {
		return rep, fmt.Errorf("%s at %s: %s", req.Op, c.c.RemoteAddr(), rep.Error)
	}
	return rep, nil
}

// mark gets mark i of the other side. window is the length of the measured window.
func (c *ctl) mark(i int, window time.Duration) (mark, error) {
	rep, err := c.call(request{Op: "mark", Index: i, Window: window})
	return rep.Mark, err
}

// serveCtl answers the requests on c with handle until c closes.
func serveCtl(c net.Conn, handle func(request) (reply, error)) error {
	sc := newCtl(c)
	for {
		var req request
		if err := sc.dec.Decode(&req); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		rep, err := handle(req)
		if err != nil {
			rep.Error = err.Error()
		}
		if err := sc.enc.Encode(rep); err != nil {
			return err
		}
	}
}

// relayCA waits until the relay of o serves its control port, then gets the
// CA and the QUIC address of the relay from it. It tries again while the relay
// of the run before stops.
func relayCA(ctx context.Context, o options) (ca *vpctest.CA, addr string, c *ctl, err error) {
	deadline := time.Now().Add(o.StartTimeout)
	for {
		c, err = dialCtl(ctx, o.Relay, max(time.Until(deadline), time.Second))
		if err != nil {
			return nil, "", nil, err
		}
		var rep reply
		rep, err = c.call(request{Op: "ca"})
		if err == nil {
			ca, err = decodeCA(rep.CA)
		}
		if err == nil && rep.Addr == "" {
			err = errors.New("the relay sent no QUIC address")
		}
		if err == nil {
			return ca, rep.Addr, c, nil
		}
		_ = c.c.Close()
		if time.Now().After(deadline) {
			return nil, "", nil, err
		}
		select {
		case <-ctx.Done():
			return nil, "", nil, ctx.Err()
		case <-time.After(ctlRetry):
		}
	}
}

// runErr returns the cause of a failed part of the run, else err.
func runErr(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}

// serverErr is runErr, but nil after a signal: perfrig stops the server with one.
func serverErr(parent, ctx context.Context, err error) error {
	if parent.Err() != nil {
		return nil
	}
	return runErr(ctx, err)
}

// runServer serves the sink and the echo on its overlay, and answers the
// client on the control port. It returns when the client disconnects.
func runServer(parent context.Context, o options, ready func(netip.AddrPort)) error {
	ctx, fail := context.WithCancelCause(parent)
	defer fail(nil)
	start := time.Now()
	var got atomic.Uint64
	var s *side
	defer func() {
		if s != nil {
			s.close()
		}
	}()
	if o.Via == "relay" {
		ca, addr, c, err := relayCA(ctx, o)
		if err != nil {
			return err
		}
		_ = c.c.Close()
		if s, err = startAgent(ctx, fail, o, "server", ca, addr); err != nil {
			return serverErr(parent, ctx, err)
		}
		if err := serveSinks(s, &got); err != nil {
			return err
		}
	}
	// The control port opens after the attach, so that a client finds the server ready.
	ln, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	lnAddr := ln.Addr().(*net.TCPAddr).AddrPort()
	var uc *net.UDPConn
	if o.Via == "direct" {
		if uc, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(lnAddr)); err != nil {
			return err
		}
		defer uc.Close()
	}
	if ready != nil {
		ready(lnAddr)
	}
	defer context.AfterFunc(ctx, func() { _ = ln.Close() })()
	c, err := ln.Accept()
	if err != nil {
		return serverErr(parent, ctx, err)
	}
	defer c.Close()
	_ = ln.Close()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()

	err = serveCtl(c, func(req request) (reply, error) {
		switch req.Op {
		case "hello":
			if s == nil {
				ds, keys, err := serverDirect(ctx, fail, o, uc, c.RemoteAddr(), req)
				if err != nil {
					return reply{}, err
				}
				s = ds
				if err := serveSinks(s, &got); err != nil {
					return reply{}, err
				}
				return reply{Addr: s.addr.String(), Keys: keys}, nil
			}
			return reply{Addr: s.addr.String()}, nil
		case "mark":
			if s == nil {
				return reply{}, errors.New("mark before hello")
			}
			st := s.b.Stats()
			_, retrans := s.net.TCPCounters()
			m := mark{
				Nanos: time.Since(start).Nanoseconds(), CPU: bench.CPUSeconds(), HostCPU: bench.HostCPUSeconds(), Retrans: retrans,
				Bytes: got.Load(), RxPackets: st.RxPackets, Drops: st.RxDrops + st.RxNoDriver,
				RcvbufErrors: snmpCounter("Udp:", "RcvbufErrors"), SockDrops: sockDrops(s.uc), LinkDrops: s.net.LinkDrops(),
				CPUs: bench.PerCPU(), Queue: s.q.take(), Lanes: s.b.LanePackets(), RxLanes: s.b.RxLanePackets(),
				TCP: tcpDetail(s.net),
			}
			o.marked(req.Index, req.Window)
			return reply{Mark: m}, nil
		}
		return reply{}, fmt.Errorf("unknown op %q", req.Op)
	})
	return serverErr(parent, ctx, err)
}

// serverDirect makes the -via direct side of the server for the hello of the
// client at remote, and returns its keys for the client.
func serverDirect(ctx context.Context, fail context.CancelCauseFunc, o options, uc *net.UDPConn, remote net.Addr, req request) (*side, []byte, error) {
	ta, ok := remote.(*net.TCPAddr)
	if !ok || req.Port <= 0 || req.Port > 0xffff {
		return nil, nil, errors.New("hello has no client UDP port")
	}
	s, p, err := newDirect(o, uc, directServer, directClient, netip.AddrPortFrom(ta.AddrPort().Addr().Unmap(), uint16(req.Port)))
	if err != nil {
		return nil, nil, err
	}
	keys, err := offerKeys(p)
	if err == nil {
		err = applyKeys(p, req.Keys)
	}
	if err == nil {
		err = s.startNet(ctx, fail, o, netip.PrefixFrom(directClient, directClient.BitLen()))
	}
	if err != nil {
		s.close()
		return nil, nil, err
	}
	return s, keys, nil
}

// serveSinks counts the bytes of the TCP connections to the sink port, and
// echoes the UDP probes on the echo port.
func serveSinks(s *side, got *atomic.Uint64) error {
	data, err := s.net.Listen(netip.AddrPortFrom(s.addr, sinkPort))
	if err != nil {
		return fmt.Errorf("listen on the sink port: %w", err)
	}
	pc, err := s.net.ListenUDP(netip.AddrPortFrom(s.addr, echoPort))
	if err != nil {
		_ = data.Close()
		return fmt.Errorf("listen on the echo port: %w", err)
	}
	s.stop = append(s.stop, func() {
		_ = data.Close()
		_ = pc.Close()
	})
	go sink(data, got)
	go echo(pc)
	return nil
}

// sink counts the bytes of each connection of ln.
func sink(ln net.Listener, got *atomic.Uint64) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			buf := make([]byte, 256<<10)
			for {
				n, err := c.Read(buf)
				got.Add(uint64(n))
				if err != nil {
					return
				}
			}
		}()
	}
}

// runClient runs the flows and the RTT probes to the server, and prints the
// JSON line to out.
func runClient(parent context.Context, o options, out io.Writer) error {
	ctx, fail := context.WithCancelCause(parent)
	defer fail(nil)
	start := time.Now()
	var relay *ctl
	var s *side
	defer func() {
		if s != nil {
			s.close()
		}
		if relay == nil {
			return
		}
		if o.StopRelay {
			if _, err := relay.call(request{Op: "stop"}); err != nil {
				slog.Warn("Failed to stop the relay", "relay", relay.c.RemoteAddr(), "error", err)
			}
		}
		_ = relay.c.Close()
	}()
	if o.Via == "relay" {
		var ca *vpctest.CA
		var addr string
		var err error
		if ca, addr, relay, err = relayCA(ctx, o); err != nil {
			return err
		}
		if s, err = startAgent(ctx, fail, o, "client", ca, addr); err != nil {
			return runErr(ctx, err)
		}
	}
	srv, err := dialCtl(ctx, o.Server, o.StartTimeout)
	if err != nil {
		return err
	}
	defer srv.c.Close()
	var peer netip.Addr
	if o.Via == "relay" {
		rep, err := srv.call(request{Op: "hello"})
		if err != nil {
			return err
		}
		if peer, err = netip.ParseAddr(rep.Addr); err != nil {
			return fmt.Errorf("server overlay address: %w", err)
		}
	} else {
		if s, err = clientDirect(ctx, fail, o, srv); err != nil {
			return runErr(ctx, err)
		}
		peer = directServer
	}
	res, err := measure(ctx, o, s, peer, srv, relay, start)
	if err := runErr(ctx, err); err != nil {
		return err
	}
	slog.Info("Run done", "via", res.Via, "driver", res.Driver, "transport", res.Transport, "cc", res.CC,
		"gbps", res.BitsPerSecond/1e9, "retrans_percent", res.RetransPercent,
		"load_rtt_p50_ms", res.LoadRTT.P50, "load_rtt_p99_ms", res.LoadRTT.P99)
	return json.NewEncoder(out).Encode(res)
}

// clientDirect makes the -via direct side of the client and exchanges keys
// with the server on srv.
func clientDirect(ctx context.Context, fail context.CancelCauseFunc, o options, srv *ctl) (*side, error) {
	sa, err := netip.ParseAddrPort(o.Server)
	if err != nil {
		return nil, fmt.Errorf("-server with -via direct must be IP:port: %w", err)
	}
	network := "udp6"
	if sa.Addr().Unmap().Is4() {
		network = "udp4"
	}
	uc, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	s, p, err := newDirect(o, uc, directClient, directServer, sa)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	s.stop = append([]func(){func() { _ = uc.Close() }}, s.stop...)
	keys, err := offerKeys(p)
	if err == nil {
		var rep reply
		rep, err = srv.call(request{Op: "hello", Port: uc.LocalAddr().(*net.UDPAddr).Port, Keys: keys})
		if err == nil {
			err = applyKeys(p, rep.Keys)
		}
	}
	if err == nil {
		err = s.startNet(ctx, fail, o, netip.PrefixFrom(directServer, directServer.BitLen()))
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// measure runs the probes and the flows, and takes the marks of all sides at
// the flow start, at the window start and at the window end.
func measure(ctx context.Context, o options, s *side, peer netip.Addr, srv, relay *ctl, start time.Time) (result, error) {
	echoConn, err := s.net.DialUDP(netip.AddrPortFrom(peer, echoPort))
	if err != nil {
		return result{}, err
	}
	defer echoConn.Close()
	// The flows and the probes stop before the driver, so late echoes still arrive.
	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()
	p := bench.NewProber(echoConn, start, o.ProbeInterval, o.Idle+o.Omit+o.Duration)
	go p.Receive()
	go p.Send(runCtx, o.ProbeInterval)
	if err := bench.Sleep(ctx, o.Idle, nil); err != nil {
		return result{}, err
	}
	idleEnd := time.Since(start)

	conns := make([]net.Conn, 0, o.Streams)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for range o.Streams {
		dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		c, err := s.net.Dial(dctx, netip.AddrPortFrom(peer, sinkPort))
		cancel()
		if err != nil {
			return result{}, fmt.Errorf("dial the sink: %w", err)
		}
		conns = append(conns, c)
	}
	done := make(chan error, o.Streams)
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Go(func() { done <- flow(runCtx, c) })
	}
	go func() {
		wg.Wait()
		close(done)
	}()

	// The marks are at the flow start, at the window start and at the window end.
	var client, server, rel [3]mark
	var at [3]time.Duration
	var wall [3]time.Time
	takeMarks := func(i int) error {
		wall[i] = time.Now()
		at[i] = wall[i].Sub(start)
		_, retrans := s.net.TCPCounters()
		st := s.b.Stats()
		// With GSO, the TCP segments sent are not packets, so the packets of the binding
		// are the base of the retransmit percent.
		client[i] = mark{
			Nanos: at[i].Nanoseconds(), CPU: bench.CPUSeconds(), HostCPU: bench.HostCPUSeconds(), Segments: st.TxPackets, Retrans: retrans,
			Drops: st.TxDrops + st.TxLimitDrops, LinkDrops: s.net.LinkDrops(), CPUs: bench.PerCPU(), Queue: s.q.take(),
			Lanes: s.b.LanePackets(), TCP: tcpDetail(s.net),
		}
		var err error
		if server[i], err = srv.mark(i, o.Duration); err != nil {
			return err
		}
		if relay != nil {
			if rel[i], err = relay.mark(i, o.Duration); err != nil {
				return err
			}
		}
		o.marked(i, o.Duration)
		return nil
	}
	if err := takeMarks(0); err != nil {
		return result{}, err
	}
	for i, wait := range []time.Duration{o.Omit, o.Duration} {
		if err := bench.Sleep(ctx, wait, done); err != nil {
			return result{}, err
		}
		if err := takeMarks(i + 1); err != nil {
			return result{}, err
		}
	}
	stopRun()
	for err := range done {
		if err != nil {
			return result{}, err
		}
	}
	if err := bench.Sleep(ctx, echoWait, nil); err != nil {
		return result{}, err
	}

	span := func(m [3]mark, i int) [2]mark { return [2]mark{m[i], m[i+1]} }
	res := newResult(span(client, 1), span(server, 1), span(rel, 1))
	res.IdleRTT = bench.NewRTTStats(p.Window(0, idleEnd))
	res.LoadRTT = bench.NewRTTStats(p.Window(at[1], at[2]))
	res.Omit = newPeriod(span(client, 0), span(server, 0), span(rel, 0))
	res.Omit.RTT = bench.NewRTTStats(p.Window(at[0], at[1]))
	res.FlowStartUnixMS, res.WindowStartUnixMS, res.WindowEndUnixMS = wall[0].UnixMilli(), wall[1].UnixMilli(), wall[2].UnixMilli()
	res.Driver, res.Transport, res.Via, res.CC = o.Driver, o.Transport, o.Via, s.net.CC()
	res.Streams, res.DeviceMTU = o.Streams, s.b.DeviceMTU()
	return res, nil
}

// flow writes to c until ctx ends.
func flow(ctx context.Context, c net.Conn) error {
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	buf := make([]byte, 1<<20)
	for {
		if _, err := c.Write(buf); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("write: %w", err)
		}
	}
}

// tcpDetail returns the loss recovery counters of the TCP stack of o, or nil
// when the stack is not in this process.
func tcpDetail(o overlay) map[string]uint64 {
	if d, ok := o.(interface{ TCPDetail() map[string]uint64 }); ok {
		return d.TCPDetail()
	}
	return nil
}
