// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/apoxy-dev/softpsp/engine"

	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
	"github.com/apoxy-dev/apoxy/pkg/vpc/internal/proc"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
	dp "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

var (
	errSessionClosed = errors.New("relay session closed")
	errAgentStopped  = errors.New("agent stopped")
)

// home is the record of a relay session in the root.
type home struct {
	s  *session
	ep endpoint
	// up are the values of the session. unwatch ends the watch of up.
	up      *proc.Values
	unwatch context.CancelFunc
	report  *rxReport // The last report that the peer took.
	// id is the relay ID from the Welcome. The session holds it from the dial
	// result until it ends, so no other connection to that relay attaches.
	id         string
	rank       uint32
	st         sessState
	since      time.Time // The attach.
	draining   bool
	alternates []endpoint
	// routes is the copy of the route table of the session.
	routes map[netip.Prefix]routeInfo
	synced bool // The first table ended.
	// reflexive is the agent socket as the relay saw it at the Welcome.
	reflexive netip.AddrPort
	seen      netip.AddrPort // The newest public address and port of the agent that the relay sees.
	// revoked is the last revocation list of the relay of the session, or nil.
	revoked *revokedList
	// held are the extra attachments of the session, by name. pending are the
	// specs of an attachX with no attachedX yet.
	held       map[string]heldX
	pending    map[string]*AttachmentSpec
	deprecated bool
}

// heldX is an extra attachment on a home session.
type heldX struct {
	spec     *AttachmentSpec
	at       Attachment
	exported []netip.Prefix // The routes of at that the relay accepted.
}

// routeWait is a routes event whose callback a home session waits for.
type routeWait struct {
	s   *session
	rev uint64
	seq uint64
}

// root is the process of Run. It owns the binding, the dial plan, the
// records of the home sessions and the public requests.
type root struct {
	a      *Agent
	mb     *proc.Mailbox
	ctx    context.Context
	cancel context.CancelFunc
	runEnd <-chan struct{} // The end of the context of Run.
	quit   chan struct{}   // Closed at stop: Run ends with an error of the root.
	tasks  int
	ending bool
	err    error

	idRunning  bool
	homes      []*home
	keep       keeper
	expired    *identity.ExpiredError
	renewing   bool
	renewAgain bool

	b        *psp.Binding
	binding  bool
	bindWait []*session

	specs       map[string]*AttachmentSpec
	attaches    map[*AttachmentSpec]*attachReq
	detaches    []*detachReq
	attachRetry *time.Timer
	retryWait   time.Duration

	// reported are the routes of the primary that OnRoutes has. They stay
	// while no session is live.
	routesOf   *home
	reported   map[netip.Prefix]routeInfo
	routeWaits []routeWait
	// welcome is the relay ID of the newest Welcome at each dialed address.
	welcome map[string]string
	// answers are the answers of the last good lookup of each relay name, for
	// a dial when a lookup fails.
	answers map[string][]netip.Addr

	clamps   map[*psp.Peer]int
	pspPeers map[*psp.Peer]bool

	// exported are the networks of the last SetExported on exportedB.
	exported  []netip.Prefix
	exportedB *psp.Binding
	// denied is RxDenied of the binding at the last log of refused packets, at deniedLog.
	denied    uint64
	deniedLog time.Time

	// cands are the own candidates, with the last host list hostAddrs.
	// listing is set while a host list runs.
	cands                          candidates
	hostAddrs                      []netip.Addr
	listing, listAgain, listFailed bool

	pp pairTable
	hs healthState

	cb        *proc.Mailbox
	cbRunning bool
	cbEnding  bool
	seq, done uint64
	events    []eventMsg
	// replies are the answers to the public calls of the step. The root sends them
	// after it publishes the state that all messages of the step made.
	replies []func()
}

// Run keeps Config.Sessions relay sessions, each on its own relay, until ctx
// ends. It returns ErrUpgrade or identity.ExpiredError with no session.
func (a *Agent) Run(ctx context.Context) error {
	if m := a.cfg.MTU; m != 0 && (m < psp.DefaultMTU || m > psp.MaxMTU) {
		return fmt.Errorf("MTU must be %d to %d, got %d", psp.DefaultMTU, psp.MaxMTU, m)
	}
	if n := a.cfg.Sessions; n < 0 || n > maxSessions {
		return fmt.Errorf("sessions must be 1 to %d, got %d", maxSessions, n)
	}
	// The receive SAs of the binding live engine.DefaultLifetime, and the master key must live
	// longer. Refuse a bad value before the agent starts.
	if m := a.cfg.MasterKeyLifetime; m != 0 && m <= engine.DefaultLifetime {
		return fmt.Errorf("master key lifetime must be 0 or longer than the SA lifetime %v, got %v", engine.DefaultLifetime, m)
	}
	if err := a.cfg.Identity.Start(ctx); err != nil {
		return fmt.Errorf("agent cert: %w", err)
	}
	r := &root{
		a: a, mb: proc.NewMailbox(0), retryWait: minBackoff,
		attaches: map[*AttachmentSpec]*attachReq{}, reported: map[netip.Prefix]routeInfo{},
		welcome: map[string]string{}, answers: map[string][]netip.Addr{},
		clamps: map[*psp.Peer]int{}, pspPeers: map[*psp.Peer]bool{},
		pp: newPairTable(a.cfg.DirectPaths), hs: newHealthState(),
	}
	// The root context ends after the pairs, so that the sessions carry the close of each channel.
	r.ctx, r.cancel = context.WithCancel(context.WithoutCancel(ctx))
	r.runEnd = ctx.Done()
	defer r.cancel()
	ref := &runRef{mb: r.mb, stopped: make(chan struct{})}
	if !a.run.CompareAndSwap(nil, ref) {
		return errors.New("agent runs already")
	}
	defer func() {
		a.run.Store(nil)
		close(ref.stopped)
	}()
	// The end of the last Run set a write deadline on the socket.
	if t := a.cfg.Transport; t != nil && t.Conn != nil {
		_ = t.Conn.SetWriteDeadline(time.Time{})
	}
	r.specs = a.setRunning()
	return r.run()
}

// setRunning publishes a snapshot with running set and returns the wanted
// extra attachments.
func (a *Agent) setRunning() map[string]*AttachmentSpec {
	for {
		old := a.snap.Load()
		n := *old
		n.running = true
		if a.snap.CompareAndSwap(old, &n) {
			specs := maps.Clone(old.specs)
			if specs == nil {
				specs = map[string]*AttachmentSpec{}
			}
			return specs
		}
	}
}

func (r *root) run() error {
	r.startIdentity()
	r.cb, r.cbRunning = proc.NewMailbox(0), true
	go runCallbacks(r.cb, r.mb)
	r.keep.backoff = minBackoff
	r.plan()
	tick := time.NewTicker(tickInterval)
	defer tick.Stop()
	report := time.NewTicker(reportInterval)
	defer report.Stop()
	gather := time.NewTicker(gatherInterval)
	defer gather.Stop()
	health := time.NewTicker(healthInterval)
	defer health.Stop()
	for {
		r.syncPairs()
		r.flush()
		if r.ending && r.idle() {
			if !r.cbRunning {
				break
			}
			if !r.cbEnding {
				// The callbacks run each event that the root queued before.
				r.cbEnding = true
				r.cb.Send(endMsg{})
			}
		}
		var stop, quit <-chan struct{}
		if !r.ending {
			stop, quit = r.runEnd, r.quit
		}
		select {
		case <-stop:
			r.shutdown()
		case <-quit:
			r.shutdown()
		case <-r.mb.Wake():
			for _, m := range r.mb.Take() {
				r.handle(m)
			}
		case <-r.pp.chans.initials.Wake():
			for _, m := range r.pp.chans.initials.Take() {
				r.initial(m.(initialMsg))
			}
		case now := <-tick.C:
			r.tick(now)
		case now := <-report.C:
			if r.b != nil {
				r.b.ReportQUIC(now, r.a.quicLost.total())
			}
		case <-gather.C:
			r.gather()
		case <-health.C:
			r.healthTick(time.Now())
		case <-r.a.cfg.Identity.Changed():
			// A pair ends at the renewal of the own cert.
			for _, rec := range r.pp.recs {
				r.endPair(rec, identityMsg{})
			}
			r.plan()
		case <-r.keep.choiceTimer():
			r.closeRound()
		case <-r.keep.waitTimer():
			r.keep.wait = nil
			r.plan()
		case <-timerC(r.keep.wake):
			r.keep.wake = nil
			r.plan()
		case <-timerC(r.attachRetry):
			r.attachRetry = nil
			r.attachMissing()
		}
	}
	// The public calls that come after this go to the wait for the end of Run.
	r.mb.Close()
	if b := r.b; b != nil {
		// The close waits for the lane read loops, which a blocked device write
		// holds. The API user stops the driver after Run returns.
		go func() { _ = b.Close() }()
	}
	r.publish(false)
	return r.err
}

// timerC returns the channel of t, or nil.
func timerC(t *time.Timer) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C
}

// task runs f in a goroutine and gives its result to the root.
func (r *root) task(f func() any) {
	r.tasks++
	mb := r.mb
	go func() { mb.Send(taskDone{f()}) }()
}

// idle reports whether the root has no child and no task.
func (r *root) idle() bool {
	return len(r.homes) == 0 && len(r.pp.recs) == 0 && r.tasks == 0 && !r.idRunning
}

// stop ends Run with err.
func (r *root) stop(err error) {
	if r.err == nil {
		r.err = err
	}
	if r.quit == nil {
		r.quit = make(chan struct{})
		close(r.quit)
	}
}

// shutdown starts the end of Run: the writes on the socket get a deadline, so
// that a blocked write or close ends, and each session ends.
func (r *root) shutdown() {
	r.ending = true
	if t := r.a.cfg.Transport; t != nil && t.Conn != nil {
		_ = t.Conn.SetWriteDeadline(time.Now().Add(closeWrites))
	}
	k := &r.keep
	if rd := k.round; rd != nil {
		rd.cancel()
		if rd.choice != nil {
			rd.choice.Stop()
		}
		k.round = nil
	}
	if k.wait != nil {
		k.wait.Stop()
		k.wait = nil
	}
	if k.wake != nil {
		k.wake.Stop()
		k.wake = nil
	}
	if r.attachRetry != nil {
		r.attachRetry.Stop()
		r.attachRetry = nil
	}
	// The sessions end after the pairs, so that the close of each channel goes out.
	for _, rec := range r.pp.recs {
		r.endPair(rec, endMsg{})
	}
	r.endSessions()
	// The calls that wait get their replies now, so a callback that waits for one does not stop the end.
	for spec, q := range r.attaches {
		// The Attach fails, so the next Run does not attach its spec.
		if r.specs[spec.Name] == spec {
			delete(r.specs, spec.Name)
		}
		r.reply(func() { q.reply <- attachReply{err: errNoRelay} })
		delete(r.attaches, spec)
	}
	for _, q := range r.detaches {
		r.reply(func() { q.reply <- nil })
	}
	r.detaches = nil
}

// startIdentity starts the identity process: it renews the cert, so that the
// next handshake has a valid one.
func (r *root) startIdentity() {
	r.idRunning = true
	id, ctx, mb := r.a.cfg.Identity, r.ctx, r.mb
	go func() { mb.Send(identityEnded{id.Run(ctx)}) }()
}

func (r *root) handle(m any) {
	switch m := m.(type) {
	case taskDone:
		r.tasks--
		r.handle(m.m)
	case dialResult:
		if r.ending {
			if m.d != nil {
				m.d.close("agent stopped")
			}
			return
		}
		r.dialDone(m)
	case relisted:
		r.relistDone(m)
		r.plan()
	case renewed:
		r.renewDone(m)
		r.plan()
	case bound:
		r.bound(m)
	case identityEnded:
		r.idRunning = false
		// After the cert of an identity file expires, the sessions stay, and Run opens none.
		if e := (*identity.ExpiredError)(nil); errors.As(m.err, &e) {
			r.expired = e
			r.plan()
		}
	case sessEnded:
		r.sessEnded(m)
	case doneMsg:
		r.done = m.seq
		r.callbackDone()
	case cbEnded:
		r.cbRunning = false
	case attachReqMsg:
		r.attachRequest(m)
	case cancelReqMsg:
		r.cancelRequest(m)
	case detachReqMsg:
		r.detachRequest(m)
	case attachedX:
		r.attached(m)
	case detachedX:
		r.detached(m)
	case bindMsg:
		r.bind(m)
	case removePeerMsg:
		r.removeDirect(m)
	case lingerDone:
		r.endSessions()
	case pairEnded:
		r.pairEnded(m)
	default:
		if !r.ending {
			r.handleLive(m)
		}
	}
}

// handleLive takes the messages that the root drops after the end started.
func (r *root) handleLive(m any) {
	now := time.Now()
	switch m := m.(type) {
	case sessAttached:
		r.sessAttached(m)
	case upChanged:
		r.upChanged(m, now)
	case clampMsg:
		if r.homeOf(m.s) == nil {
			return
		}
		r.clamps[m.peer] = m.mtu
		r.setClamp()
		m.s.mb.Send(clampedMsg{m.peer, m.attempt})
	case peerMode:
		r.peerMode(m.peer, m.mode)
	case routesMsg:
		r.routes(m)
	case offerMsg:
		req, err := m.peer.Offer(now)
		keyReply(m.s, m.pr, rekeyMsg{peer: m.peer, attempt: m.attempt, req: req, err: err})
	case refusedMsg:
		req, err := m.peer.Refused(m.spis, now)
		keyReply(m.s, m.pr, rekeyMsg{peer: m.peer, attempt: m.attempt, req: req, err: err})
	case applyMsg:
		refused, err := m.peer.Apply(m.req, now)
		keyReply(m.s, m.pr, appliedMsg{peer: m.peer, attempt: m.attempt, refused: refused, err: err})
	case pairOpen:
		r.pairOpen(m)
	case peerList:
		r.peerListMsg(m)
	case peerFrom:
		if rec := r.pp.recs[m.p]; rec != nil && rec.open && rec.peer != nil {
			rec.peer.SetFromAddrs(m.addrs)
		}
	case pairStatus:
		r.pairStatus(m)
	case seenMsg:
		if h := r.homeOf(m.s); h != nil {
			h.seen = m.addr
		}
	case drainedMsg:
		r.drained(m)
	case hostsListed:
		r.hostsListed(m)
	}
}

// keyReply gives the result of a key operation to the session s, or to the pair pr when it is set.
func keyReply(s *session, pr *pair, m any) {
	if pr != nil {
		pr.mb.Send(m)
		return
	}
	s.mb.Send(m)
}

// homeOf returns the record of the home session s, or nil.
func (r *root) homeOf(s *session) *home {
	for _, h := range r.homes {
		if h.s == s {
			return h
		}
	}
	return nil
}

// take starts a session on the connection d, which holds the relay ID of its
// Welcome from now on. When another session holds that ID, d ends before its
// Attach, and take returns false.
func (r *root) take(d *dialed) bool {
	if o := r.holder(d.relayID); o != nil {
		slog.Warn("Closed a second connection to a relay before its attach", "relay", d.relayID, "address", d.ep.addr, "other_address", o.ep.addr)
		d.close("agent has a connection to this relay")
		r.failRelay(d.relayID)
		return false
	}
	k := &r.keep
	up := &proc.Values{}
	s := newSession(r.a, r.ctx, r.mb, up, d, k.rank)
	ctx, unwatch := context.WithCancel(r.ctx)
	r.homes = append(r.homes, &home{
		s: s, ep: d.ep, id: d.relayID, rank: k.rank, up: up, unwatch: unwatch, reflexive: d.reflexive,
		routes: map[netip.Prefix]routeInfo{}, held: map[string]heldX{}, pending: map[string]*AttachmentSpec{},
	})
	k.rank++
	mb := r.mb
	proc.Watch(ctx, up, func(keys []string) { mb.Send(upChanged{s, keys}) })
	go s.run()
	return true
}

// holder returns the session that holds the relay ID id, or nil.
func (r *root) holder(id string) *home {
	for _, h := range r.homes {
		if h.id == id {
			return h
		}
	}
	return nil
}

// live returns the attached and the draining home sessions in rank order.
func (r *root) live() []*home {
	var out []*home
	for _, h := range r.homes {
		if h.st.attached {
			out = append(out, h)
		}
	}
	slices.SortStableFunc(out, func(x, y *home) int { return cmp.Compare(x.rank, y.rank) })
	return out
}

// attachedHomes returns the attached home sessions that do not drain, in rank order.
func (r *root) attachedHomes() []*home {
	return slices.DeleteFunc(r.live(), func(h *home) bool { return h.draining })
}

// primary returns the session with the default address: the attached one with
// the lowest rank, else the draining one with the lowest rank, or nil.
func (r *root) primary() *home {
	live := r.live()
	if len(live) == 0 {
		return nil
	}
	if i := slices.IndexFunc(live, func(h *home) bool { return !h.draining }); i >= 0 {
		return live[i]
	}
	return live[0]
}

// sessAttached makes an attached session one of the agent.
func (r *root) sessAttached(m sessAttached) {
	h := r.homeOf(m.s)
	if h == nil || h.st.attached {
		return
	}
	h.st = m.st
	r.syncExported()
	k := &r.keep
	k.failed, k.refused = 0, nil
	h.since = time.Now()
	st := &h.st
	slog.Info("Attached to the VPC", "relay", h.ep.addr, "relay_id", h.id, "address", st.base.Address, "prefixes", st.base.Prefixes, "rank", h.rank,
		"transport", transportName(st.mode), "fallback", st.reason, "connect", st.connect, "setup", st.setup)
	if f := r.a.cfg.OnAttach; f != nil {
		b, addr, prefixes := r.b, st.base.Address, slices.Clone(st.base.Prefixes)
		r.queue(func() { f(b, addr, prefixes) })
	}
	r.prefer()
	// OnRoutes follows the new session only after its OnAttach.
	r.usePrimary()
	r.attachMissing()
	r.gather()
}

// drained marks a home session draining: its relay drains. The dial plan
// opens a session on another relay.
func (r *root) drained(m drainedMsg) {
	h := r.homeOf(m.s)
	if h == nil || !h.st.attached || h.draining {
		return
	}
	h.draining, h.alternates = true, r.usableAlts(m.alts)
	slog.Info("Relay drains; its session stays until the relay closes it", "relay", h.ep.addr, "address", h.st.base.Address,
		"alternates", len(h.alternates), "alternates_not_configured", len(m.alts)-len(h.alternates))
	r.prefer()
	r.usePrimary()
	r.plan()
}

// sessEnded forgets a home session, queues OnDetach for its attachments and
// counts the sessions again.
func (r *root) sessEnded(m sessEnded) {
	h := r.homeOf(m.s)
	if h == nil {
		return
	}
	r.homes = slices.DeleteFunc(r.homes, func(o *home) bool { return o == h })
	h.unwatch()
	r.endPairsOf(h)
	if !r.ending {
		slog.Info("Relay session ended", "relay", h.ep.addr, "error", m.err)
	}
	if f := r.a.cfg.OnDetach; f != nil && h.st.attached {
		for _, at := range slices.Backward(r.attachmentsOf(h)) {
			r.queue(func() { f(at) })
		}
	}
	if r.b != nil && m.link != nil {
		r.b.RemoveLink(m.link)
	}
	r.syncExported()
	if m.peer != nil {
		r.removePeer(m.peer)
	}
	if r.routesOf == h {
		r.routesOf = nil
	}
	r.routeWaits = slices.DeleteFunc(r.routeWaits, func(w routeWait) bool { return w.s == h.s })
	r.bindWait = slices.DeleteFunc(r.bindWait, func(s *session) bool { return s == h.s })
	for _, q := range r.attaches {
		q.sessEnded(h.s)
	}
	for _, q := range r.detaches {
		delete(q.wait, h.s)
	}
	r.callbackDone()
	if r.ending {
		return
	}
	if certRefused(m.err) {
		r.renew()
	}
	if h.st.attached {
		// After a session of this age, the next failed dial of its relay waits minBackoff.
		if time.Since(h.since) > stableSession {
			delete(r.keep.waits, h.id)
		}
		r.prefer()
		r.usePrimary()
		r.gather()
	} else {
		r.retry([]string{h.id}, fmt.Errorf("relay %s: %w", h.ep.addr, m.err))
	}
	r.plan()
}

// upChanged gives the newest receive report of a session to its relay peer.
// The snapshot loads the mode itself.
func (r *root) upChanged(m upChanged, now time.Time) {
	h := r.homeOf(m.s)
	if h == nil {
		return
	}
	if slices.Contains(m.keys, keyRevoked) {
		h.revoked = proc.Load[*revokedList](h.up, keyRevoked)
	}
	if !slices.Contains(m.keys, keyReport) {
		return
	}
	if rep := proc.Load[*rxReport](h.up, keyReport); rep != nil && rep != h.report {
		h.report = rep
		rep.peer.Report(now, rep.sas)
	}
}

// removePeer removes a relay peer from the binding with its SAs and routes.
func (r *root) removePeer(p *psp.Peer) {
	delete(r.pspPeers, p)
	if _, ok := r.clamps[p]; ok {
		delete(r.clamps, p)
		r.setClamp()
	}
	if r.b != nil {
		r.b.RemovePeer(p)
	}
}

// peerMode takes the mode of a relay peer. A peer in QUIC mode has no path MTU
// for the clamp, and the rekeys of its receive SAs stop after PSP mode.
func (r *root) peerMode(p *psp.Peer, mode dp.Mode) {
	if mode == dp.Mode_MODE_PSP {
		r.pspPeers[p] = true
		return
	}
	if _, ok := r.clamps[p]; ok {
		delete(r.clamps, p)
		r.setClamp()
	}
	if r.pspPeers[p] {
		delete(r.pspPeers, p)
		p.StopRekeys()
	}
}

// setClamp sets the MSS clamp of the binding: the smallest path MTU of the
// sessions below the device MTU, else none.
func (r *root) setClamp() {
	if r.b == nil {
		return
	}
	dev, clamp := r.b.DeviceMTU(), 0
	for _, mtu := range r.clamps {
		if mtu < dev && (clamp == 0 || mtu < clamp) {
			clamp = mtu
		}
	}
	if r.b.SetClampMTU(clamp) == clamp {
		return
	}
	if clamp == 0 {
		slog.Info("Path to the relay carries the device MTU; removed the TCP MSS clamp", "device_mtu", dev)
	} else {
		slog.Info("Path to the relay does not carry the device MTU; clamped the TCP MSS", "mtu", clamp, "device_mtu", dev)
	}
}

// bound is the result of the bind task.
type bound struct {
	b   *psp.Binding
	err error
}

// bind gives a session the binding. The first one starts the bind task.
func (r *root) bind(m bindMsg) {
	switch {
	case r.ending:
		m.s.mb.Send(bindingMsg{err: errAgentStopped})
		return
	case r.b != nil:
		m.s.mb.Send(bindingMsg{b: r.b})
		return
	}
	r.bindWait = append(r.bindWait, m.s)
	if r.binding {
		return
	}
	r.binding = true
	a, cfg := r.a, m.cfg
	r.task(func() any {
		b, err := a.newBinding(cfg)
		return bound{b, err}
	})
}

func (r *root) bound(m bound) {
	r.binding = false
	if m.err == nil {
		r.b = m.b
		r.b.SetTakeOut(r.pp.chans.take)
	}
	for _, s := range r.bindWait {
		s.mb.Send(bindingMsg{m.b, m.err})
	}
	r.bindWait = nil
}

// newBinding makes the PSP binding of the VPC of cfg.
func (a *Agent) newBinding(cfg *dp.Config) (*psp.Binding, error) {
	mtu := int(cfg.GetMtu())
	if mtu == 0 {
		mtu = psp.DefaultMTU
	}
	dev := a.deviceMTU(mtu)
	b, err := psp.New(psp.Config{
		Transport: a.cfg.Transport, Demux: &a.demux, VNI: cfg.GetVpc().GetNetworkId(), MTU: mtu, DeviceMTU: dev,
		OnTrip: onTrip, MasterKeyLifetime: a.cfg.MasterKeyLifetime,
	})
	if err != nil {
		return nil, err
	}
	if dev < mtu {
		slog.Info("Using a device MTU below the VPC MTU", "mtu", mtu, "device_mtu", dev)
	}
	return b, nil
}

// tick runs the timers of the binding and gives each receive SA renewal to
// the session of its relay peer.
func (r *root) tick(now time.Time) {
	if r.b == nil || r.ending {
		return
	}
	ups, heads, err := r.b.Tick(now)
	if err != nil {
		slog.Warn("Failed to rekey receive SAs", "error", err)
	}
	for _, u := range ups {
		if h := r.peerHome(u.Peer); h != nil {
			h.s.mb.Send(rekeyMsg{peer: u.Peer, req: u.Request})
		} else if rec := r.pairOf(u.Peer); rec != nil {
			rec.p.mb.Send(rekeyMsg{peer: u.Peer, req: u.Request})
		}
	}
	for _, hd := range heads {
		r.head(hd, now)
	}
	r.uses(now)
	r.held()
	r.logDenied(time.Now(), r.b.Stats().RxDenied)
}

// logDenied logs the inner packets that the binding refused for their destination since the last
// log, at most once each deniedInterval. n is the RxDenied count of the binding.
func (r *root) logDenied(now time.Time, n uint64) {
	if n == r.denied || now.Sub(r.deniedLog) < deniedInterval {
		return
	}
	slog.Warn("Dropped packets to addresses that this agent does not accept", "packets", n-r.denied)
	r.denied, r.deniedLog = n, now
}

// peerHome returns the home session whose relay peer is p, or nil.
func (r *root) peerHome(p *psp.Peer) *home {
	for _, h := range r.homes {
		if h.st.peer == p {
			return h
		}
	}
	return nil
}

// prefer deprecates the addresses of each session but the lowest-rank one that does not drain, and prefers that
// one's again. A new connection that binds no source takes it when it fits; when all drain, none is preferred.
func (r *root) prefer() {
	live := r.live()
	var best *home
	if i := slices.IndexFunc(live, func(h *home) bool { return !h.draining }); i >= 0 {
		best = live[i]
	}
	for _, h := range live {
		if h.deprecated == (h != best) {
			continue
		}
		h.deprecated = h != best
		f := r.a.cfg.OnPreferred
		if h.deprecated {
			f = r.a.cfg.OnDeprecated
		}
		if f == nil {
			continue
		}
		for _, at := range r.attachmentsOf(h) {
			r.queue(func() { f(at) })
		}
	}
}

// attachmentsOf returns the attachment of Config on h, then its extra
// attachments by name.
func (r *root) attachmentsOf(h *home) []Attachment {
	out := []Attachment{h.st.base}
	for _, x := range h.held {
		out = append(out, x.at)
	}
	slices.SortFunc(out[1:], func(x, y Attachment) int { return cmp.Compare(x.Name, y.Name) })
	return out
}

// usePrimary gives the primary the packets with no session source and its routes
// to OnRoutes. Run it after the change's callbacks.
func (r *root) usePrimary() {
	if p := r.primary(); p != nil && r.routesOf != p {
		r.b.SetDefault(p.st.link)
		r.routesOf = p
		if p.synced {
			r.syncRoutes()
		}
	}
}

// routes takes a route change of a session. The primary's routes go to OnRoutes.
func (r *root) routes(m routesMsg) {
	h := r.homeOf(m.s)
	if h == nil {
		return
	}
	for _, c := range m.changes {
		if c.add {
			h.routes[c.prefix] = c.routeInfo
		} else {
			delete(h.routes, c.prefix)
		}
	}
	if m.first {
		h.synced = true
	}
	queued := false
	switch {
	case r.routesOf != h:
	case m.first:
		queued = r.syncRoutes()
	default:
		queued = r.report(m.changes)
	}
	if !m.delta {
		return
	}
	// The reader reads on after the callbacks of this change, and at once for
	// a change with no callback.
	if queued {
		r.routeWaits = append(r.routeWaits, routeWait{m.s, m.rev, r.seq})
		return
	}
	m.s.mb.Send(routesDone{m.rev})
}

// syncRoutes makes the reported routes the routes of the primary and queues
// the change of their prefixes. It reports whether it queued an event.
func (r *root) syncRoutes() bool {
	want := r.routesOf.routes
	var add, remove []netip.Prefix
	for p, info := range want {
		if _, ok := r.reported[p]; !ok {
			add = append(add, p)
		}
		r.reported[p] = info
	}
	for p := range r.reported {
		if _, ok := want[p]; !ok {
			remove = append(remove, p)
			delete(r.reported, p)
		}
	}
	return r.onRoutes(add, remove)
}

// report applies changes of the routes of the primary to the reported routes
// and queues the change of their prefixes. It reports whether it queued an event.
func (r *root) report(changes []routeChange) bool {
	had := map[netip.Prefix]bool{}
	for _, c := range changes {
		if _, seen := had[c.prefix]; !seen {
			_, had[c.prefix] = r.reported[c.prefix]
		}
		if c.add {
			r.reported[c.prefix] = c.routeInfo
		} else {
			delete(r.reported, c.prefix)
		}
	}
	var add, remove []netip.Prefix
	for p, was := range had {
		switch _, is := r.reported[p]; {
		case is && !was:
			add = append(add, p)
		case was && !is:
			remove = append(remove, p)
		}
	}
	return r.onRoutes(add, remove)
}

// onRoutes queues OnRoutes for a change of the reported prefixes. It reports
// whether it queued an event.
func (r *root) onRoutes(add, remove []netip.Prefix) bool {
	if len(add)+len(remove) == 0 {
		return false
	}
	f := r.a.cfg.OnRoutes
	if f == nil {
		return false
	}
	r.queue(func() { f(add, remove) })
	return true
}

// queue queues a callback for the callbacks process. The root sends it after
// it published the snapshot of the step.
func (r *root) queue(fn func()) {
	r.seq++
	r.events = append(r.events, eventMsg{r.seq, fn})
}

// flush publishes the state after all messages of the step, then sends their replies and gives
// the queued callbacks to the callbacks process.
func (r *root) flush() {
	r.publish(true)
	for _, send := range r.replies {
		send()
	}
	r.replies = nil
	for _, e := range r.events {
		r.cb.Send(e)
	}
	r.events = nil
}

// reply queues send, which answers a public call. flush runs it.
func (r *root) reply(send func()) {
	r.replies = append(r.replies, send)
}

// callbackDone answers the waits for callbacks that returned.
func (r *root) callbackDone() {
	r.routeWaits = slices.DeleteFunc(r.routeWaits, func(w routeWait) bool {
		if w.seq > r.done {
			return false
		}
		w.s.mb.Send(routesDone{w.rev})
		return true
	})
	for _, q := range r.attaches {
		r.attachProgress(q)
	}
	r.detaches = slices.DeleteFunc(r.detaches, r.detachProgress)
}

// publish stores the snapshot of the root state for the public reads.
func (r *root) publish(running bool) {
	s := &snapshot{running: running, specs: maps.Clone(r.specs)}
	if running {
		s.cands = r.cands
		s.pairs = r.pairSnaps()
		s.nat = r.natMapping()
	}
	for _, h := range r.live() {
		mode, reason := h.st.mode, h.st.reason
		if ms := proc.Load[*modeState](h.up, keyMode); ms != nil {
			mode, reason = ms.mode, ms.reason
		}
		c := &connSnap{
			relay: h.ep.addr, name: h.s.d.name, rank: h.rank, draining: h.draining,
			mode: mode, reason: reason, connect: h.st.connect, setup: h.st.setup, stats: h.st.stats,
			base: h.st.base, dnsServers: h.st.dnsServers, dnsSearch: h.st.dnsSearch,
		}
		for _, x := range h.held {
			c.extras = append(c.extras, x.at)
		}
		slices.SortFunc(c.extras, func(x, y Attachment) int { return cmp.Compare(x.Name, y.Name) })
		s.conns = append(s.conns, c)
	}
	r.a.snap.Store(s)
}

// runCallbacks runs the user callbacks in order, one at a time, until end.
// It runs each event that came before end.
func runCallbacks(mb, up *proc.Mailbox) {
	for range mb.Wake() {
		for _, m := range mb.Take() {
			switch m := m.(type) {
			case eventMsg:
				m.fn()
				up.Send(doneMsg{m.seq})
			case endMsg:
				mb.Close()
				up.Send(cbEnded{})
				return
			}
		}
	}
}
