// SPDX-License-Identifier: AGPL-3.0-only

package host

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	apoxynetns "github.com/apoxy-dev/apoxy/pkg/netns"
	"github.com/apoxy-dev/apoxy/pkg/sandbox"
	"github.com/apoxy-dev/apoxy/pkg/sandbox/sentrystack/egresswire"
	tunnet "github.com/apoxy-dev/apoxy/pkg/tunnel/net"
)

// egressDialTimeout bounds a single upstream (direct) dial so a black-holed
// destination can't pin a bridge goroutine indefinitely.
const egressDialTimeout = 10 * time.Second

// maxConcurrentEgressFlows caps live bridged flows per resident. Every flow
// past the allow verdict costs a Sentry netstack endpoint plus two host FDs and
// two splice goroutines, so without a cap a single worker opening connections
// in a loop exhausts host FDs / Sentry memory for the whole node. 1024 is far
// above any sane worker's concurrent outbound fan-out while keeping the
// worst-case per-resident cost bounded (~2k FDs). Over-cap flows are answered
// with a deny verdict — the guest sees the same fast connection-refused as a
// policy deny — and are counted from accept to close so the preamble/verdict
// phase is bounded too.
const maxConcurrentEgressFlows = 1024

// egressPreambleTimeout bounds the wait for the forwarder's preamble on a
// freshly accepted bridge conn. The forwarder writes the preamble immediately
// at dial, so a conn that hasn't produced one within this window is wedged or
// hostile and must not pin a goroutine + flow slot.
const egressPreambleTimeout = 10 * time.Second

// egressStateLookup is the read seam the bridge consumes: the egress core's
// per-sandbox recorded state (what the config plane pushed). *egressCore
// satisfies it via LookupEgressState.
type egressStateLookup func(id sandbox.SandboxID) (EgressState, bool)

// egressBridge is the host side of the compute egress data path — the
// per-resident counterpart to the in-Sentry forwarder (egressfwd). The Sentry
// stays policy-dumb: it tunnels every outbound flow here over a loopback TCP
// socket (the resident's EgressHostAddr), carrying the real (src,dst) in the
// preamble. The bridge owns ALL policy: it resolves the resident's recorded
// egress state, merges it resident-wide (MVP), rejects worker-local targets
// (SSRF), enforces the merged allow policy, and either direct-dials the
// destination or (gateway path, follow-up) routes via an EgressGateway. A
// denied or unroutable flow is dropped (the guest sees a connection failure),
// so egress is fail-closed.
//
// One bridge per resident sandbox: it captures its resident's SandboxID, so
// unlike clrk's shared bridge it needs no SandboxID in the wire framing.
type egressBridge struct {
	ln     net.Listener
	id     sandbox.SandboxID
	lookup egressStateLookup
	filter *localDstFilter
	log    *slog.Logger
	// dial opens the upstream (direct) connection; a seam so tests can inject a
	// fake upstream without a reachable non-local destination. Defaults to
	// dialDirect.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// dialOverlay opens upstream connections to the resident's own project
	// VPC-service destinations from inside the project's VPC netns, where the
	// VTEP TUN and its overlay routes live. VPCService bindings are the only
	// ones that grant overlay reachability, so every carve-out-admitted ULA
	// dst is a VPC-service member and routes here. nil when the resident has
	// no overlay netns configured. Also an injectable seam for tests.
	dialOverlay func(ctx context.Context, network, addr string) (net.Conn, error)

	// ctx is cancelled by close() on resident teardown. In-flight splices watch
	// it so a half-closed-idle flow is reaped promptly instead of pinning its
	// goroutine + fds until the guest conn happens to close.
	ctx    context.Context
	cancel context.CancelFunc

	// cache memoizes the merged policy for a state revision so the
	// per-Service planes aren't re-merged on every connection.
	mu       sync.Mutex
	cacheSet bool
	cacheRev uint64
	cachePol *sandbox.Policy
	cacheBk  []sandbox.BackendListener

	// flows counts live bridged flows (accept to close) against maxFlows;
	// maxFlows is a field (defaulting to maxConcurrentEgressFlows) so tests can
	// exercise the cap without opening a thousand sockets.
	flows    atomic.Int64
	maxFlows int64

	// overCapLogAt throttles the over-cap warning to one per second: an
	// attacker at the cap would otherwise turn the log stream itself into the
	// next resource to exhaust.
	overCapLogAt atomic.Int64

	// flowMu guards open and policyEpoch. Each policy change increments
	// policyEpoch, so a flow that read the old state reads it again.
	flowMu      sync.Mutex
	open        map[*egressFlow]struct{}
	policyEpoch uint64
}

// egressFlow is one bridged flow: its target, the cancel that stops its dial,
// and the conns that close closes.
type egressFlow struct {
	dst     netip.AddrPort
	dstName string
	cancel  context.CancelFunc

	mu     sync.Mutex
	closed bool
	conns  []net.Conn
}

// track adds c to the conns of f. If f is already closed, it closes c and
// returns false.
func (f *egressFlow) track(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		_ = c.Close()
		return false
	}
	f.conns = append(f.conns, c)
	return true
}

// close stops f before it returns: it cancels a dial in progress and closes
// the conns, which also stops the splice.
func (f *egressFlow) close() {
	f.cancel()
	f.mu.Lock()
	f.closed = true
	conns := f.conns
	f.conns = nil
	f.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// startEgressBridge binds a loopback TCP listener for a resident's egress and
// starts serving. The returned addr is what the resident's Spec.Egress
// carries as EgressHostAddr; the Sentry (sharing the host net namespace) dials
// it. The listener MUST be up before the resident starts so the forwarder's
// first dial lands.
//
// overlayAllow, when non-nil, reports whether a dst belongs to the resident's
// own project VPCService member endpoints (Apoxy VPC /96s), carving them out
// of the SSRF backstop so a worker can reach its project's VPC services; nil
// when the resident has no overlay, in which case all private/ULA space stays
// denied.
//
// overlayNetnsPath, when non-empty, is the bind-mount path of the project's VPC
// network namespace (where the VTEP TUN and overlay routes live): overlay ULA
// dsts are dialed from inside it. The namespace is opened lazily per dial — it
// may lawfully not exist yet (the VTEP creates it when the project's first
// network session comes up) or never (a cluster that hasn't rolled out netns
// sharing) — and a missing namespace falls back to the direct dialer, which
// fails or succeeds on the pod netns's own routes. This is a routing choice,
// not a policy one: the dst was already admitted by the carve-out either way.
func startEgressBridge(id sandbox.SandboxID, lookup egressStateLookup, overlayAllow func(netip.Addr) bool, overlayNetnsPath string) (*egressBridge, error) {
	if lookup == nil {
		return nil, fmt.Errorf("egress bridge requires a state lookup")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("binding egress bridge listener: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &egressBridge{
		ln:       ln,
		id:       id,
		lookup:   lookup,
		filter:   newLocalDstFilter(overlayAllow),
		log:      slog.With("component", "egress-bridge", "sandbox.id", string(id)),
		dial:     dialDirect,
		ctx:      ctx,
		cancel:   cancel,
		maxFlows: maxConcurrentEgressFlows,
	}
	if overlayNetnsPath != "" {
		b.dialOverlay = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := apoxynetns.DialContext(ctx, overlayNetnsPath, network, addr, egressDialTimeout)
			if err != nil && errors.Is(err, fs.ErrNotExist) {
				// The VPC netns may lawfully not exist (yet): the VTEP creates
				// it with the project's first network session, and clusters
				// that haven't rolled out netns sharing never mount it. Fall
				// back to the pod netns, where legacy overlay routes may still
				// serve the dst; if none do, the dial fails there with the
				// same observable outcome and no policy hole (the dst was
				// admitted by the carve-out before any dialing).
				b.log.Debug("VPC netns absent; dialing overlay dst from the pod netns",
					"netns", overlayNetnsPath, "dst", addr)
				return b.dial(ctx, network, addr)
			}
			return conn, err
		}
	}
	go b.serve()
	return b, nil
}

// dialDirect is the production upstream dialer: a plain TCP dial with a bounded
// connect timeout.
func dialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: egressDialTimeout}).DialContext(ctx, network, addr)
}

// addr is the loopback listen address handed to the resident as EgressHostAddr.
func (b *egressBridge) addr() string { return b.ln.Addr().String() }

// close stops accepting new flows and cancels the bridge context so in-flight
// splices unwind promptly (rather than waiting for each guest conn to close on
// resident teardown).
func (b *egressBridge) close() error {
	if b == nil {
		return nil
	}
	if b.cancel != nil {
		b.cancel()
	}
	return b.ln.Close()
}

// serve accepts bridged flows until the listener is closed. A transient accept
// error (e.g. fd exhaustion, EMFILE/ENFILE) must NOT kill the loop: that would
// silently and permanently wedge the resident's egress until the sandbox is
// recreated. Only a closed listener (teardown) ends serve; everything else
// backs off and retries, mirroring net/http.Server.Serve.
func (b *egressBridge) serve() {
	var backoff time.Duration
	for {
		conn, err := b.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return // listener closed on resident teardown
			}
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff *= 2
			}
			if max := time.Second; backoff > max {
				backoff = max
			}
			b.log.Warn("Transient egress accept error; backing off and retrying",
				"error", err, "backoff", backoff)
			select {
			case <-time.After(backoff):
			case <-b.ctx.Done():
				return
			}
			continue
		}
		backoff = 0
		go b.handleConn(conn)
	}
}

// handleConn mediates one outbound flow: preamble -> SSRF -> policy -> backend
// selection -> verdict -> dial -> splice. Every rejection path answers with a
// deny verdict (or, for a malformed preamble, a bare close — the forwarder
// fails closed on any verdict read error) so the forwarder can refuse the
// guest's SYN with an RST without ever allocating a netstack endpoint.
func (b *egressBridge) handleConn(conn net.Conn) {
	defer conn.Close()

	// Flow cap: counted before any read so the preamble phase is bounded too.
	// The deny verdict is valid without consuming the preamble — the forwarder
	// only ever reads one verdict byte — so over-cap refusal is O(1).
	if b.flows.Add(1) > b.maxFlows {
		b.flows.Add(-1)
		now := time.Now().Unix()
		if last := b.overCapLogAt.Load(); last != now && b.overCapLogAt.CompareAndSwap(last, now) {
			b.log.Warn("Denied egress: resident exceeded the concurrent flow cap", "cap", b.maxFlows)
		}
		_ = egresswire.WriteEgressVerdict(conn, false)
		return
	}
	defer b.flows.Add(-1)

	// The bufio.Reader may buffer guest bytes past the preamble; splice from it
	// (not conn) so nothing the guest already sent is dropped.
	_ = conn.SetReadDeadline(time.Now().Add(egressPreambleTimeout))
	r := bufio.NewReader(conn)
	src, dst, dstName, err := egresswire.ReadEgressPreamble(r)
	if err != nil {
		b.log.Warn("Rejected egress flow with a malformed preamble", "error", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	log := b.log.With("src", src.String(), "dst", dst.String())
	if dstName != "" {
		log = log.With("dst.name", dstName)
	}

	// f.close stops this flow on resident teardown, or when a new policy
	// denies it (closeDeniedFlows). flowCtx stops its dial.
	flowCtx, cancelFlow := context.WithCancel(b.ctx)
	defer cancelFlow()
	f := &egressFlow{dst: dst, dstName: dstName, cancel: cancelFlow}
	f.track(conn)
	if reason := b.admit(f); reason != "" {
		log.Warn("Denied egress flow", "reason", reason)
		_ = egresswire.WriteEgressVerdict(conn, false)
		return
	}
	defer b.removeFlow(f)
	stop := context.AfterFunc(b.ctx, f.close)
	defer stop()

	// The verdict is the policy decision, sent before the upstream dial so the
	// guest's handshake completes without waiting on a (possibly slow) remote
	// connect. An upstream dial failure after an allow verdict surfaces to the
	// guest as an established-then-closed connection, same as any upstream
	// failure mid-flow. A flow closed by a new policy gets no allow verdict.
	if flowCtx.Err() != nil {
		return
	}
	if err := egresswire.WriteEgressVerdict(conn, true); err != nil {
		log.Warn("Failed to write egress allow verdict", "error", err)
		return
	}

	// Direct dial (the default gateway / no selected backend). A dst inside
	// the Apoxy VPC overlay ULA prefix — necessarily admitted via the overlay
	// carve-out to get this far, and only VPCService bindings grant that — is
	// dialed from inside the project's VPC netns when one is configured,
	// since the VTEP overlay routes live there, not in the pod netns.
	dial := b.dial
	if b.dialOverlay != nil && tunnet.ULAPrefix().Contains(dst.Addr().Unmap()) {
		dial = b.dialOverlay
	}
	upstream, err := dial(flowCtx, "tcp", dst.String())
	if err != nil {
		if flowCtx.Err() == nil {
			log.Warn("Egress direct dial failed", "error", err)
		}
		return
	}
	defer upstream.Close()
	if !f.track(upstream) {
		return
	}
	log.Debug("Bridged egress flow (direct)")

	// f.close closes both conns, which stops the splice. The manual half-closing
	// splice (not contextio.SpliceContext) keeps half-duplex responses whole.
	spliceConns(conn, r, upstream)
}

// admit returns "" and records f as open when the egress state allows it, else
// the deny reason. A policy change during the check causes a new check.
func (b *egressBridge) admit(f *egressFlow) string {
	b.flowMu.Lock()
	epoch := b.policyEpoch
	b.flowMu.Unlock()
	for {
		st, ok := b.lookup(b.id)
		reason := b.denyReason(st, ok, f.dst, f.dstName)
		b.flowMu.Lock()
		if b.policyEpoch == epoch {
			if reason == "" {
				if b.open == nil {
					b.open = make(map[*egressFlow]struct{})
				}
				b.open[f] = struct{}{}
			}
			b.flowMu.Unlock()
			return reason
		}
		epoch = b.policyEpoch
		b.flowMu.Unlock()
	}
}

// removeFlow forgets f when its flow ends.
func (b *egressBridge) removeFlow(f *egressFlow) {
	b.flowMu.Lock()
	delete(b.open, f)
	b.flowMu.Unlock()
}

// closeDeniedFlows closes each open flow that the current egress state does
// not allow. Call it after each change to the recorded egress state.
func (b *egressBridge) closeDeniedFlows() {
	if b == nil {
		return
	}
	b.flowMu.Lock()
	defer b.flowMu.Unlock()
	b.policyEpoch++
	st, ok := b.lookup(b.id)
	closed := 0
	for f := range b.open {
		if b.denyReason(st, ok, f.dst, f.dstName) == "" {
			continue
		}
		f.close()
		delete(b.open, f)
		closed++
	}
	if closed > 0 {
		b.log.Info("Closed open egress flows that the new egress policy denies", "flows", closed)
	}
}

// denyReason returns "" when the looked-up state allows a flow to dst, else the
// deny reason. New and open flows both use this check.
func (b *egressBridge) denyReason(st EgressState, ok bool, dst netip.AddrPort, dstName string) string {
	// SSRF: the guest must never reach the worker/host itself through the
	// bridge (loopback, the host's own interface IPs, link-local, etc.).
	if reason := b.filter.deny(dst); reason != "" {
		return "worker-local destination: " + reason
	}
	if !ok {
		return "no recorded egress state for resident"
	}
	policy, backends := b.resolvePolicy(st)
	// dstName is the hostname the worker resolved dst from (bound by the Sentry
	// DNS forwarder), or "" for a literal-IP flow or a DNS-cache miss.
	// Hostname-based rules match on it; CIDR rules and allow-all match regardless.
	if !policy.Allow(dst, "TCP", dstName) {
		return "policy"
	}
	// Routing through an EgressGateway (Envoy MITM) requires the enriched
	// PROXY-v2 identity frame the gateway expects; that path is the next
	// increment. Fail closed rather than dial the gateway without it.
	if backend := sandbox.PickBackend(backends, dst.Port()); backend != nil {
		return "gateway routing not yet implemented (backend " + backend.Name + ")"
	}
	return ""
}

// resolvePolicy returns the merged resident-wide policy and backend set for a
// recorded state, memoized by state revision.
func (b *egressBridge) resolvePolicy(st EgressState) (*sandbox.Policy, []sandbox.BackendListener) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cacheSet && b.cacheRev == st.revision {
		return b.cachePol, b.cacheBk
	}
	pol, bk := mergeResidentEgress(st)
	b.cacheSet, b.cacheRev, b.cachePol, b.cacheBk = true, st.revision, pol, bk
	return pol, bk
}

// mergeResidentEgress collapses a resident's per-Service egress planes into a
// single policy + backend set (the resident-wide MVP). A flow is allowed if
// ANY Service would allow it, so:
//   - a Service with a nil policy (the implicit default gateway = allow-all)
//     or a non-deny default makes the whole resident allow-all (nil policy) and
//     direct: no backends, because the resident's effective posture is
//     allow-direct and the bridge can't attribute a flow to a specific Service
//     (see LIMITATION). Returning a sibling's gateway backend here would force
//     the not-yet-implemented gateway path — which fail-closes — and so break a
//     working direct Service the moment an unrelated gateway-routed Service
//     appears in the same project;
//   - otherwise every Service is deny-default, and the merge is deny-default
//     over the UNION of their rules AND the union of their backends (a
//     deny-default resident routes matching flows through the selected gateway).
//
// Empty state (no config pushed yet) merges to deny-all, so egress stays
// fail-closed until the config plane pushes the resident's Services.
//
// LIMITATION (stated loudly): this is a same-project relaxation. Within one
// resident, a Service that set a deny-all policy can still egress to a
// destination a sibling Service allows, because the bridge sees only the
// resident (SandboxID), not which Service opened the flow. Per-Service
// fidelity (honoring each Service's own policy AND routing its flows through its
// own gateway) is the fast follow-up; it is NOT a cross-tenant hole (residents
// are per project).
func mergeResidentEgress(st EgressState) (*sandbox.Policy, []sandbox.BackendListener) {
	var backends []sandbox.BackendListener
	var rules []sandbox.Rule
	allowAll := false
	for _, se := range st.Services {
		// A nil policy is allow-all; a non-deny default also allows everything
		// (Policy.Allow returns !DefaultDeny when no rule matches).
		if se.Policy == nil || !se.Policy.DefaultDeny {
			allowAll = true
			continue
		}
		rules = append(rules, se.Policy.Rules...)
		backends = append(backends, se.Backends...)
	}
	if allowAll {
		// Allow-direct; suppress backends (see doc) so no sibling gateway forces
		// the gateway path for the whole resident.
		return nil, nil
	}
	return &sandbox.Policy{DefaultDeny: true, Rules: rules}, backends
}

// spliceConns copies bidirectionally between the guest conn (read via
// guestReader, which carries any bytes buffered past the preamble) and the
// upstream, half-closing each write side on EOF so a one-way shutdown
// propagates without truncating the other direction.
func spliceConns(guest net.Conn, guestReader io.Reader, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, guestReader)
		halfCloseWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(guest, upstream)
		halfCloseWrite(guest)
		done <- struct{}{}
	}()
	<-done
	<-done
}

// halfCloseWrite sends a FIN on conn's write side if it supports half-close
// (TCP does), signalling EOF to the peer while leaving reads open.
func halfCloseWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// cgnatPrefix is RFC 6598 carrier-grade-NAT space (100.64.0.0/10). Some
// Kubernetes CNIs (and cloud fabrics) use it for pod/service addressing, so it
// is treated as internal alongside the RFC1918 / ULA ranges IsPrivate covers.
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// localDstFilter rejects sandbox-supplied destinations that point back at the
// worker/host itself OR at cluster-internal / private space. It is the SSRF
// backstop for the allow-all default gateway: a worker with no egress block
// resolves an allow-all policy, so without this a tenant fetch() could reach the
// kube-apiserver ClusterIP, sibling pods, internal databases, or the cloud IMDS
// (169.254.169.254). Ported from clrk's egress bridge and hardened for the
// multi-tenant cluster: private/ULA/CGNAT ranges are denied as a hard backstop
// (an explicitly-configured EgressGateway is the intended path to a private
// endpoint, a follow-up once the gateway data plane exists). The compute
// forwarder has no IMDS bridge yet, so link-local is blanket-denied here.
//
// The backplane tenant-netns egress leg enforces the same property with its
// own prefix lists (apoxy-cloud, backplane/infra/vpc_egress.go). A range
// added or removed here likely needs the same change there.
type localDstFilter struct {
	// overlayAllow, when non-nil, reports whether a dst belongs to the resident's
	// OWN project VPCService members (the Apoxy VPC /96s the project's service
	// endpoints allocate). Such a dst is a legitimate egress target and is
	// allowed BEFORE the blanket private/ULA deny below, so a worker can reach
	// its own project's VPC services while every other private range stays denied.
	//
	// It is a membership predicate rather than a single prefix on purpose: every
	// project's endpoints share the "default" network /72, so a /72-wide carve-out
	// would admit other tenants' endpoints. The predicate (supplied per-tenant by
	// the manager, backed by the project-filtered endpoint index) admits only
	// this project's actual /96s and is checked live, so it is both tenant-scoped
	// and rebinding-safe — a ULA that a malicious upstream AAAA claims but that no
	// endpoint of this project allocates is not admitted. nil when the resident
	// has no overlay: then all ULA/private space is denied as before.
	overlayAllow func(netip.Addr) bool
	localIPs     map[netip.Addr]struct{}
}

// newLocalDstFilter snapshots the host's interface IPs once and records the
// resident's overlay carve-out. Interface enumeration failure degrades to
// categorical-only filtering (loopback, link-local, unspecified, multicast)
// rather than failing the resident: those checks need no enumeration, and losing
// the own-IP set is safer than taking the whole resident down over a transient
// netlink error.
func newLocalDstFilter(overlayAllow func(netip.Addr) bool) *localDstFilter {
	ips := make(map[netip.Addr]struct{})
	ifs, err := net.Interfaces()
	if err != nil {
		slog.Warn("Egress SSRF filter: interface enumeration failed; own-IP denial disabled", "error", err)
		return &localDstFilter{overlayAllow: overlayAllow, localIPs: ips}
	}
	for _, ifi := range ifs {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			default:
				continue
			}
			if na, ok := netip.AddrFromSlice(ip); ok {
				ips[na.Unmap()] = struct{}{}
			}
		}
	}
	return &localDstFilter{overlayAllow: overlayAllow, localIPs: ips}
}

// deny returns a non-empty categorical reason when dst is a destination that
// must not be reachable via the bridge (worker-local, cluster-internal, or
// otherwise private), or "" to allow. It is evaluated on the resolved dst.Addr()
// the forwarder observed the connect() to, so it catches internal IPs whether
// the worker used a literal or (once DNS lands) a name that resolved to one.
func (f *localDstFilter) deny(dst netip.AddrPort) string {
	if f == nil {
		return ""
	}
	addr := dst.Addr().Unmap()
	// First classify the destination. The categorical denies below are
	// absolute — loopback, link-local (IMDS), the pod's own interface IPs, etc.
	// must be refused even under an allow-all policy AND even if a bogus
	// overlay carve-out somehow covered them.
	reason := ""
	switch {
	case addr.IsLoopback():
		reason = "loopback" // 127.0.0.0/8, ::1
	case addr.IsUnspecified():
		reason = "unspecified" // 0.0.0.0, ::
	case addr.IsLinkLocalUnicast():
		reason = "link-local" // 169.254.0.0/16 (incl. IMDS), fe80::/10
	case addr.IsLinkLocalMulticast():
		reason = "link-local-multicast" // 224.0.0.0/24, ff02::/16
	case addr.IsInterfaceLocalMulticast():
		reason = "interface-local-multicast" // ff01::/16
	case addr.IsMulticast():
		reason = "multicast" // 224.0.0.0/4, ff00::/8
	case addr.IsPrivate():
		reason = "private" // RFC1918 (10/8, 172.16/12, 192.168/16) + IPv6 ULA fc00::/7
	case cgnatPrefix.Contains(addr):
		reason = "cgnat" // RFC6598 100.64.0.0/10 (some k8s pod/service CIDRs)
	default:
		if _, ok := f.localIPs[addr]; ok {
			reason = "worker-local-interface"
		}
	}
	if reason == "" {
		return "" // A public destination: allowed regardless of the carve-out.
	}
	// The destination would be denied. Consult the overlay carve-out LAST, and
	// only for addresses inside the Apoxy VPC overlay prefix: the resident's own
	// project VPCService members (VPC /96s) are legitimate targets. overlayAllow
	// admits only this project's actual member /96s (never the shared /72, never
	// another tenant's), checked live and rebinding-safe. Gating on the overlay
	// prefix means the carve-out can only ever relax "private" (ULA) — never
	// loopback, link-local, or the pod's own interfaces — so a malformed
	// (non-overlay) reachable window can't punch a hole in the categorical
	// denies. NOTE: this permits the connect at the policy layer; the dial
	// reaches the member via the VTEP overlay routes in the project's VPC netns
	// (dialOverlay) when one is configured.
	if tunnet.ULAPrefix().Contains(addr) && f.overlayAllow != nil && f.overlayAllow(addr) {
		return ""
	}
	return reason
}
