package vpc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dpeckett/network"
	"github.com/google/uuid"
	"github.com/quic-go/quic-go"
	"github.com/spf13/cobra"

	configv1alpha1 "github.com/apoxy-dev/apoxy/api/config/v1alpha1"
	"github.com/apoxy-dev/apoxy/build"
	apoxyconfig "github.com/apoxy-dev/apoxy/config"
	"github.com/apoxy-dev/apoxy/pkg/netstack"
	"github.com/apoxy-dev/apoxy/pkg/socksproxy"
	tunnet "github.com/apoxy-dev/apoxy/pkg/tunnel/net"
	"github.com/apoxy-dev/apoxy/pkg/vpc/agent"
	"github.com/apoxy-dev/apoxy/pkg/vpc/hostcheck"
	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
)

const (
	driverNetstack = "netstack"
	driverTun      = "tun"
)

// connectOptions are the flags of vpc connect.
type connectOptions struct {
	name      string
	driver    string
	routes    []string
	labels    map[string]string
	socksAddr string
	tunIfname string
	mtu       int
	relays    int
	adminAddr string
	identity  string

	socksUDP      bool
	socksUDPBind  string
	socksUDPAllow []string
}

// apiClient makes the API client of the CLI config. Tests replace it.
var apiClient = apoxyconfig.DefaultAPIClient

// loadConfig loads the CLI config, which sets up the log of the CLI. Tests
// replace it.
var loadConfig = apoxyconfig.Load

// ConnectCmd returns the connect command.
func ConnectCmd() *cobra.Command {
	var o connectOptions
	cmd := &cobra.Command{
		Use:   "connect [VPC]",
		Short: "Connect this host to a VPC network",
		Long: `Connect this host to a VPC network. The default network is "default".

The tun driver makes a kernel TUN device, so all processes on the host can
reach the VPC. The netstack driver needs no privileges. It gives a SOCKS5
proxy, and it forwards connections from the VPC to localhost.

Data to the relay starts on QUIC, moves to PSP when the PSP probe to the relay
passes, and stays on QUIC when the probe fails.

With --identity, the host connects with the certificate of an identity file
from "apoxy vpc enroll". It makes no API call and needs no API key. The
file names the network, so the command takes no VPC argument. When the file
gets a new certificate, the host uses it with no restart.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			vpc := "default"
			if len(args) == 1 {
				if o.identity != "" {
					return errors.New("the identity file of --identity names the VPC; remove the VPC argument")
				}
				vpc = args[0]
			}
			host, _ := os.Hostname()
			cfg, driver, err := o.agentConfig(host, tunAvailable())
			if err != nil {
				return err
			}
			udp, err := o.socksUDPConfig()
			if err != nil {
				return err
			}
			cmd.SilenceUsage = true
			return runConnect(cmd.Context(), cmd.ErrOrStderr(), vpc, &o, cfg, driver, udp)
		},
	}
	o.addFlags(cmd)
	return cmd
}

func (o *connectOptions) addFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.name, "name", "", "Attachment name, a DNS label (default: the host name).")
	f.StringVar(&o.driver, "driver", "auto", "Data path: auto, netstack or tun. Auto uses tun when the process has NET_ADMIN, else netstack.")
	f.StringArrayVar(&o.routes, "route", nil, "CIDR behind this host. Repeatable. The VPC is IPv6 only: the host advertises each IPv6 CIDR into the VPC and does not send an IPv4 CIDR. "+
		"On a netstack host an IPv4 CIDR names the IPv4 addresses that the host dials for a packet to its VPC /96 with the IPv4 address in the last 32 bits.")
	f.StringToStringVar(&o.labels, "label", nil, "Attachment label (key=value) for VPCService selection. Repeatable.")
	f.StringVar(&o.socksAddr, "socks-addr", "localhost:1080", "SOCKS5 listen address of the netstack driver. Empty disables the proxy.")
	f.BoolVar(&o.socksUDP, "socks-udp", true, "Serve SOCKS5 UDP ASSOCIATE. False refuses it with reply code 7 (command not supported).")
	f.StringVar(&o.socksUDPBind, "socks-udp-bind", "", "IP address of the UDP socket of each SOCKS5 UDP ASSOCIATE. Empty uses the local address of the TCP connection of the client.")
	f.StringArrayVar(&o.socksUDPAllow, "socks-udp-allow", nil, "CIDR of more sources that can send UDP datagrams to a SOCKS5 UDP ASSOCIATE. Repeatable. "+
		"Without it, only the IP address of the TCP client can send. Use it for a client that sends UDP from another address, for example from a container or a VM.")
	f.StringVar(&o.tunIfname, "tun-ifname", "apoxy0", "Name of the TUN device of the tun driver.")
	f.IntVar(&o.relays, "relays", 2, "Relay connections to keep, 1 to 3, each on its own relay. Each connection has its own VPC address.")
	f.IntVar(&o.mtu, "mtu", 0, fmt.Sprintf("Device MTU, %d to %d. 0 uses the VPC MTU when the path to the relay carries it, else %d.", psp.DefaultMTU, psp.MaxMTU, psp.DefaultMTU))
	f.StringVar(&o.adminAddr, "admin-addr", "", "Unix socket path of a local HTTP API that adds and removes attachments and gives the status for \"apoxy vpc status\". Only this user and root can use it. Empty disables the API.")
	f.StringVar(&o.identity, "identity", "", "Path of an identity file from \"apoxy vpc enroll\". The host connects with its certificate and makes no API call. Many hosts can use one file, each with its own --name.")
}

// agentConfig maps the flags to the agent config and the driver. host is the
// host name, and canTun tells if the process can make a TUN device.
func (o *connectOptions) agentConfig(host string, canTun bool) (agent.Config, string, error) {
	var cfg agent.Config
	cfg.Name = o.name
	if cfg.Name == "" {
		cfg.Name = strings.ToLower(strings.SplitN(host, ".", 2)[0])
	}
	if err := identity.ValidateAgentName(cfg.Name); err != nil {
		return cfg, "", fmt.Errorf("%w; set --name", err)
	}
	driver := o.driver
	switch driver {
	case "auto":
		driver = driverNetstack
		if canTun {
			driver = driverTun
		}
	case driverNetstack:
	case driverTun:
		if runtime.GOOS != "linux" {
			return cfg, "", errors.New("the tun driver needs Linux")
		}
	default:
		return cfg, "", fmt.Errorf("invalid --driver %q: use auto, netstack or tun", o.driver)
	}
	if o.mtu != 0 && (o.mtu < psp.DefaultMTU || o.mtu > psp.MaxMTU) {
		return cfg, "", fmt.Errorf("invalid --mtu %d: use 0 or %d to %d", o.mtu, psp.DefaultMTU, psp.MaxMTU)
	}
	cfg.MTU = o.mtu
	for _, r := range o.routes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return cfg, "", fmt.Errorf("invalid --route: %w", err)
		}
		cfg.Routes = append(cfg.Routes, p)
	}
	cfg.Labels = o.labels
	if o.relays < 1 || o.relays > 3 {
		return cfg, "", fmt.Errorf("invalid --relays %d: use 1 to 3", o.relays)
	}
	cfg.Sessions = o.relays
	if o.adminAddr != "" && !isSocketPath(o.adminAddr) {
		return cfg, "", fmt.Errorf("invalid --admin-addr %q: use a unix socket path", o.adminAddr)
	}
	return cfg, driver, nil
}

// socksUDPConfig maps the SOCKS UDP flags to the UDP config of the proxy.
func (o *connectOptions) socksUDPConfig() (socksproxy.UDPConfig, error) {
	c := socksproxy.UDPConfig{Disabled: !o.socksUDP}
	if o.socksUDPBind != "" {
		a, err := netip.ParseAddr(o.socksUDPBind)
		if err != nil {
			return c, fmt.Errorf("invalid --socks-udp-bind: %w", err)
		}
		c.BindAddr = a.Unmap()
	}
	for _, s := range o.socksUDPAllow {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return c, fmt.Errorf("invalid --socks-udp-allow: %w", err)
		}
		c.AllowedSources = append(c.AllowedSources, p.Masked())
	}
	return c, nil
}

// directPaths reports whether the CLI config c lets the agent use direct paths. Omitted means on.
func directPaths(c *configv1alpha1.Config) bool {
	if c == nil || c.VPC == nil || c.VPC.DirectPaths == nil {
		return true
	}
	return *c.VPC.DirectPaths
}

// masterKeyLifetime returns the master key lifetime of the CLI config c. Zero means the default.
func masterKeyLifetime(c *configv1alpha1.Config) time.Duration {
	if c == nil || c.VPC == nil || c.VPC.MasterKeyLifetime == nil {
		return 0
	}
	return c.VPC.MasterKeyLifetime.Duration
}

// isSocketPath reports whether s is a file path, not a network address.
func isSocketPath(s string) bool {
	if strings.Contains(s, "://") {
		return false
	}
	_, _, err := net.SplitHostPort(s)
	return err != nil || strings.Contains(s, "/")
}

// identityManager returns the source of the agent cert: the identity file of
// --identity, or else an enroll with the API client of the CLI config.
func (o *connectOptions) identityManager(vpc, name string) (*identity.Manager, error) {
	if o.identity != "" {
		// The other path sets up the log when it makes the API client.
		if _, err := loadConfig(); err != nil {
			return nil, fmt.Errorf("failed to load the CLI config: %w", err)
		}
		return identity.NewFileManager(o.identity), nil
	}
	c, err := apiClient()
	if err != nil {
		return nil, err
	}
	vc := c.VpcV1alpha1()
	return identity.NewManager(credentialPath(c.ProjectID, vpc, name), func(ctx context.Context) (*identity.Credential, error) {
		return identity.Enroll(ctx, vc.RESTClient(), vpc, name)
	}), nil
}

func runConnect(ctx context.Context, out io.Writer, vpc string, o *connectOptions, cfg agent.Config, driver string, socksUDP socksproxy.UDPConfig) error {
	ids, err := o.identityManager(vpc, cfg.Name)
	if err != nil {
		return err
	}
	cfg.Identity = ids
	c, err := loadConfig()
	if err != nil {
		return fmt.Errorf("failed to load the CLI config: %w", err)
	}
	cfg.DirectPaths = directPaths(c)
	cfg.MasterKeyLifetime = masterKeyLifetime(c)
	// Enroll gives the relays. With a cached cert, the agent starts while the
	// apiserver is down. An identity file has the relays.
	target := fmt.Sprintf("VPC %q", vpc)
	if err := ids.Start(ctx); err != nil {
		if ids.FromFile() {
			return connectError(err)
		}
		return fmt.Errorf("failed to enroll in VPC %q: %w", vpc, err)
	}
	if ids.FromFile() {
		target = "the VPC of identity " + ids.Current().ID.String()
	}
	var addrs []string
	for _, r := range ids.Current().Relays {
		addrs = append(addrs, r.Addresses...)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no ready relay serves %s", target)
	}
	uc, family, err := listenUDP(addrs)
	if err != nil {
		return err
	}
	defer uc.Close()
	tr := &quic.Transport{Conn: uc}
	defer tr.Close()
	cfg.Transport = tr
	cfg.Network = family
	cfg.Addresses = hostAddrs{family: family}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	h := &hostDevice{ctx: ctx, fail: cancel, out: out, conn: uc, driver: driver, tunName: o.tunIfname, socksAddr: o.socksAddr, socksUDP: socksUDP, routes: cfg.Routes}
	cfg.OnAttach = h.attach
	cfg.OnRoutes = h.route
	cfg.OnAttachment = h.attachment
	cfg.OnDeprecated = h.deprecated
	cfg.OnPreferred = h.preferred
	cfg.OnDetach = h.detach
	h.agent = agent.New(cfg)
	fmt.Fprintf(out, "Connecting to %s as %q.\n", target, cfg.Name)
	var admin sync.WaitGroup
	if o.adminAddr != "" {
		admin.Go(func() {
			if err := agent.ServeAdmin(ctx, o.adminAddr, h.agent); err != nil {
				cancel(fmt.Errorf("admin API failed: %w", err))
			}
		})
		fmt.Fprintf(out, "Admin API on unix socket %s.\n", o.adminAddr)
	}
	err = h.agent.Run(ctx)
	cancel(nil)
	admin.Wait()
	if err != nil {
		return connectError(err)
	}
	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// connectError returns the error of the agent for the user, with how to upgrade
// the agent or how to get a new identity file.
func connectError(err error) error {
	if errors.Is(err, agent.ErrUpgrade) {
		return fmt.Errorf("this version of the Apoxy CLI (%s) is too old for the VPC: %w; run \"apoxy upgrade\" and connect again", build.BuildVersion, err)
	}
	if expired := (*identity.ExpiredError)(nil); errors.As(err, &expired) {
		return fmt.Errorf("%w; run \"apoxy vpc enroll\" again and replace the file", err)
	}
	return err
}

// listenUDP opens the agent socket in the address family of the relays, and
// returns the socket and its network.
func listenUDP(relays []string) (*net.UDPConn, string, error) {
	family := socketFamily(relays)
	uc, err := net.ListenUDP(family, nil)
	if err != nil {
		return nil, "", fmt.Errorf("failed to open the agent socket: %w", err)
	}
	return uc, family, nil
}

// socketFamily returns udp4 or udp6 when the relays that resolve use one address family,
// else udp, a dual-stack socket. The agent looks up the relays again at each dial.
func socketFamily(relays []string) string {
	var has4, has6 bool
	var errs []error
	for _, r := range relays {
		ra, err := net.ResolveUDPAddr("udp", r)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if ra.IP.To4() != nil {
			has4 = true
		} else {
			has6 = true
		}
	}
	switch {
	case has4 && has6:
		return "udp"
	case has4:
		return "udp4"
	case has6:
		return "udp6"
	}
	if len(errs) > 0 {
		slog.Warn("Failed to resolve the relays; the agent tries again at each dial", "error", errors.Join(errs...))
	}
	return "udp"
}

// credentialPath is the disk cache of the agent cert.
func credentialPath(project uuid.UUID, vpc, name string) string {
	return filepath.Join(apoxyconfig.ApoxyDir(), "vpc", project.String(), vpc, name+".json")
}

// overlay is a running driver.
type overlay interface {
	// addAddr puts an overlay address on the device.
	addAddr(addr netip.Addr) error
	// deprecate makes an overlay address not preferred: a new connection that binds no source takes a
	// preferred address when one fits, else a deprecated one; open connections keep their address.
	deprecate(addr netip.Addr) error
	// prefer ends deprecate for an overlay address.
	prefer(addr netip.Addr) error
	// delAddr removes an overlay address from the device.
	delAddr(addr netip.Addr) error
	// route changes the routes of the prefixes of the other attachments.
	route(add, remove []netip.Prefix)
	// own sets the routes that this host advertises for all attachments.
	own(routes []netip.Prefix)
}

// hostDevice starts the driver at the first attach and keeps the overlay
// addresses of all relay sessions on the device.
type hostDevice struct {
	ctx       context.Context
	fail      context.CancelCauseFunc
	out       io.Writer
	conn      *net.UDPConn
	driver    string
	tunName   string
	socksAddr string
	socksUDP  socksproxy.UDPConfig
	routes    []netip.Prefix // Advertised by this host.
	agent     *agent.Agent

	dev    overlay
	addrs  map[netip.Addr]bool             // Overlay addresses on the device.
	extras map[netip.Addr]agent.Attachment // Extra attachments on the device, by address.
	fwd    *forwardNetwork                 // Of the netstack driver.
}

// attach puts the address of a relay session on the device.
func (h *hostDevice) attach(b *psp.Binding, addr netip.Addr, _ []netip.Prefix) {
	if h.dev == nil {
		h.start(b, addr)
		return
	}
	if err := h.add(addr); err != nil {
		h.fail(fmt.Errorf("failed to add the overlay address %s: %w", addr, err))
	}
}

// start runs the driver with the address of the first relay session.
func (h *hostDevice) start(b *psp.Binding, addr netip.Addr) {
	servers, search := h.agent.DNS()
	var err error
	if h.driver == driverTun {
		h.dev, err = startTun(h.ctx, h.fail, b, h.tunName, addr, h.ownRoutes())
	} else {
		h.dev, err = h.startNetstack(b, addr, &network.ResolveConfig{Nameservers: servers, SearchDomains: search})
	}
	if err != nil {
		h.fail(err)
		return
	}
	h.addrs = map[netip.Addr]bool{addr: true}
	for _, w := range hostcheck.Check(h.conn, h.driver == driverTun) {
		fmt.Fprintf(h.out, "Warning: %s\n  Fix: %s\n", w.Problem, w.Fix)
	}
	fmt.Fprintf(h.out, "Connected with address %s, %s driver, device MTU %d, relay RTT %s.\n",
		addr, h.driver, b.DeviceMTU(), h.agent.Status().RTT.Round(100*time.Microsecond))
	if h.driver == driverTun && len(servers) > 0 {
		msg := "VPC DNS servers: " + strings.Join(servers, ", ")
		if len(search) > 0 {
			msg += "; search domains: " + strings.Join(search, ", ")
		}
		fmt.Fprintf(h.out, "%s. The tun driver does not change the host resolver.\n", msg)
	}
}

func (h *hostDevice) route(add, remove []netip.Prefix) {
	if h.dev != nil {
		h.dev.route(add, remove)
	}
}

// attachment puts the address of an extra attachment of a relay session on
// the device.
func (h *hostDevice) attachment(at agent.Attachment) {
	if h.dev == nil {
		return
	}
	if err := h.add(at.Address); err != nil {
		slog.Warn("Failed to add the address of an attachment", "name", at.Name, "address", at.Address, "error", err)
		return
	}
	if h.extras == nil {
		h.extras = map[netip.Addr]agent.Attachment{}
	}
	h.extras[at.Address] = at
	h.ownChanged()
}

// deprecated makes the address of an attachment not preferred, because its
// relay drains or it is on a backup relay session.
func (h *hostDevice) deprecated(at agent.Attachment) {
	if !h.addrs[at.Address] {
		return
	}
	if err := h.dev.deprecate(at.Address); err != nil {
		slog.Warn("Failed to make an overlay address not preferred", "address", at.Address, "error", err)
	}
}

// preferred makes the address of an attachment preferred again, because its
// relay session became the attached session with the lowest rank.
func (h *hostDevice) preferred(at agent.Attachment) {
	if !h.addrs[at.Address] {
		return
	}
	if err := h.dev.prefer(at.Address); err != nil {
		slog.Warn("Failed to make an overlay address preferred", "address", at.Address, "error", err)
	}
}

// detach removes the address of an attachment from the device.
func (h *hostDevice) detach(at agent.Attachment) {
	h.remove(at.Address)
	if _, ok := h.extras[at.Address]; ok && !h.addrs[at.Address] {
		delete(h.extras, at.Address)
		h.ownChanged()
	}
}

// add puts an overlay address on the device. The agent gives an address again
// only after its OnDetach, so no other session uses it.
func (h *hostDevice) add(addr netip.Addr) error {
	if err := h.dev.addAddr(addr); err != nil {
		return err
	}
	h.addrs[addr] = true
	return nil
}

// remove takes an overlay address from the device.
func (h *hostDevice) remove(addr netip.Addr) {
	if !h.addrs[addr] {
		return
	}
	delete(h.addrs, addr)
	if err := h.dev.delAddr(addr); err != nil {
		slog.Warn("Failed to remove an overlay address", "address", addr, "error", err)
	}
}

// ownChanged gives the drivers the routes of all attachments.
func (h *hostDevice) ownChanged() {
	routes := h.ownRoutes()
	h.dev.own(routes)
	if h.fwd != nil {
		h.fwd.setRoutes(routes)
	}
}

// ownRoutes returns the routes that this host advertises for all attachments.
func (h *hostDevice) ownRoutes() []netip.Prefix {
	routes := slices.Clone(h.routes)
	for _, at := range h.extras {
		routes = append(routes, at.Routes...)
	}
	return routes
}

// netstackDev is the user-space network of the netstack driver.
type netstackDev struct {
	ns *netstack.Stack
}

// startNetstack runs the binding on a user-space network. It forwards
// connections from the VPC, and serves SOCKS5 with the VPC DNS config.
func (h *hostDevice) startNetstack(b *psp.Binding, addr netip.Addr, dns *network.ResolveConfig) (overlay, error) {
	var denied []uint16
	if h.socksAddr != "" {
		_, port, err := net.SplitHostPort(h.socksAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid --socks-addr: %w", err)
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("invalid --socks-addr port %q", port)
		}
		denied = []uint16{uint16(p)}
	}
	ns, err := netstack.NewStack(b.DeviceMTU(), "", netstack.WithoutIPTables(), netstack.WithGSO())
	if err != nil {
		return nil, err
	}
	n := &netstackDev{ns: ns}
	if err := n.addAddr(addr); err != nil {
		ns.Close()
		return nil, err
	}
	h.fwd = newForwardNetwork(network.Loopback(), network.Host(), h.routes)
	if err := ns.ForwardTo(h.ctx, network.Filtered(&network.FilteredNetworkConfig{DeniedPorts: denied, Upstream: h.fwd})); err != nil {
		ns.Close()
		return nil, err
	}
	d, err := b.Netstack(ns.Endpoint)
	if err != nil {
		ns.Close()
		return nil, err
	}
	go func() {
		if err := d.Run(h.ctx); err != nil && h.ctx.Err() == nil {
			h.fail(fmt.Errorf("netstack driver failed: %w", err))
		}
	}()
	if h.socksAddr != "" {
		if len(dns.Nameservers) == 0 {
			dns = nil
		}
		proxy := socksproxy.NewServer(h.socksAddr, ns.Network(dns), network.Host(), socksproxy.WithUDP(h.socksUDP))
		go func() {
			if err := proxy.ListenAndServe(h.ctx); err != nil && h.ctx.Err() == nil {
				h.fail(fmt.Errorf("SOCKS proxy failed: %w", err))
			}
		}()
	}
	return n, nil
}

// forwardNetwork dials connections from the VPC: to the host network for a
// route that this host advertises, else to the same port on localhost.
type forwardNetwork struct {
	network.Network // Loopback.
	host            network.Network
	routes          atomic.Pointer[[]netip.Prefix]
}

func newForwardNetwork(local, host network.Network, routes []netip.Prefix) *forwardNetwork {
	n := &forwardNetwork{Network: local, host: host}
	n.setRoutes(routes)
	return n
}

// setRoutes sets the routes that this host advertises for all attachments.
func (n *forwardNetwork) setRoutes(routes []netip.Prefix) { n.routes.Store(&routes) }

func (n *forwardNetwork) DialContext(ctx context.Context, nw, addr string) (net.Conn, error) {
	if ap, err := netip.ParseAddrPort(addr); err == nil && n.routed(ap.Addr()) {
		return n.host.DialContext(ctx, nw, addr)
	}
	return n.Network.DialContext(ctx, nw, addr)
}

// routed reports whether a route covers addr. Overlay addresses go to localhost.
func (n *forwardNetwork) routed(addr netip.Addr) bool {
	addr = addr.Unmap()
	if tunnet.ULAPrefix().Contains(addr) {
		return false
	}
	return slices.ContainsFunc(*n.routes.Load(), func(p netip.Prefix) bool { return p.Contains(addr) })
}

// route does nothing. The netstack sends all packets to the binding.
func (n *netstackDev) route(_, _ []netip.Prefix) {}

// own does nothing. The forward network gets the routes from hostDevice.
func (n *netstackDev) own([]netip.Prefix) {}

func (n *netstackDev) addAddr(addr netip.Addr) error {
	return n.ns.AddAddr(netip.PrefixFrom(addr, addr.BitLen()))
}

func (n *netstackDev) deprecate(addr netip.Addr) error {
	return n.ns.DeprecateAddr(netip.PrefixFrom(addr, addr.BitLen()))
}

func (n *netstackDev) prefer(addr netip.Addr) error {
	return n.ns.PreferAddr(netip.PrefixFrom(addr, addr.BitLen()))
}

func (n *netstackDev) delAddr(addr netip.Addr) error {
	return n.ns.DelAddr(netip.PrefixFrom(addr, addr.BitLen()))
}
