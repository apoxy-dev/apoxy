// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/apoxy-dev/softpsp/keys"

	"github.com/apoxy-dev/apoxy/pkg/vpc/p2p"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp/keyproto"
	dp "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// pspAttempt is one attempt of a session to change from QUIC mode to PSP mode.
// It starts after the connectivity probes passed. Its number is the generation
// of its Rekey calls; the relay copies it into its Offer.
type pspAttempt struct {
	n       uint64
	timer   *time.Timer // keysTimeout over the whole attempt.
	mtu     int         // The path MTU for the clamp.
	rekeys  int         // Rekey calls.
	keysOK  bool        // The relay took the receive SAs.
	offerOK bool        // The Offer of the relay applied.
	lanes   bool        // The lanes step started.
	lanesOK bool
	clamp   bool // The root got clampMsg.
	offered bool // The root gave the SAs of the attempt.
	// held has the renewals that came after the SAs of the attempt. They go to the relay after the
	// commit; the SAs of the attempt replace the renewals before them.
	held []rekeyMsg
}

// probeDone is the result of a probe task. mtu is set for the device-MTU
// probe of an attempt.
type probeDone struct {
	id      uint64
	attempt uint64
	mtu     bool
	res     probeResult
}

// rekeyDone is the result of a Rekey call. Attempt 0 is the renewal call.
type rekeyDone struct {
	attempt uint64
	call    uint64
	spis    []uint32
	err     error
}

// renewal has the receive SAs of the relay peer that the relay did not take yet. The relay can
// send with the SAs that they replace until ends.
type renewal struct {
	ends     time.Time
	wait     time.Duration // The wait before the next try.
	refusals int
	call     uint64         // The Rekey call that runs, or 0.
	next     []keys.Request // SAs for the relay after the call, in the order of the root.
	fresh    bool           // The next try waits for new SAs for all lanes from the root.
	err      error          // The last failure.
}

// lanesDone is the result of the lanes task.
type lanesDone struct {
	attempt uint64
	lanes   int
	receive bool
}

// attTimer returns the channel of the timer of the attempt, or nil.
func (s *session) attTimer() <-chan time.Time {
	if s.att == nil {
		return nil
	}
	return s.att.timer.C
}

// changeMTU returns the inner packet size of the probes before the change to
// PSP mode: the largest packet of QUIC mode, so that each open connection still fits.
func (s *session) changeMTU() int {
	dev := s.a.deviceMTU(int(s.d.config.GetMtu()))
	if s.b != nil {
		dev = s.b.DeviceMTU()
	}
	return min(dev, psp.QUICMTU)
}

// startProbe starts a connectivity probe of the PSP path.
func (s *session) startProbe() {
	s.probeID++
	s.probing = true
	s.runProbe(probeDone{id: s.probeID}, s.changeMTU())
}

// runProbe starts a probe task of mtu bytes that answers m.
func (s *session) runProbe(m probeDone, mtu int) {
	a, ctx, qc, to, counter := s.a, s.ctx, s.d.qc, s.d.relayAddr, s.counter
	s.task(func() any {
		m.res = a.probe(ctx, qc, to, mtu, counter)
		return m
	})
}

// probeAgain starts the next connectivity probe after the retry wait.
func (s *session) probeAgain() {
	if s.mode != dp.Mode_MODE_QUIC || s.att != nil || s.probing {
		return
	}
	s.startProbe()
}

func (s *session) probeDone(m probeDone) {
	s.counter = max(s.counter, m.res.counter)
	if m.res.ok {
		s.seen = m.res.seen
	}
	if m.id != s.probeID {
		return
	}
	if m.mtu {
		if s.att == nil || s.att.n != m.attempt {
			return
		}
		// A path that does not carry the device MTU gets the MSS clamp.
		s.att.mtu = s.b.DeviceMTU()
		if !m.res.ok {
			s.att.mtu = s.changeMTU()
		}
		s.offer()
		return
	}
	s.probing = false
	if !s.attached {
		// The attach makes the relay peer that the attempt needs.
		s.pending = &m.res
		return
	}
	s.probed(m.res)
}

// takePending takes the probe result that came before the attach.
func (s *session) takePending() {
	if r := s.pending; r != nil {
		s.pending = nil
		s.probed(*r)
	}
}

// probed takes the result of a connectivity probe. After pspPasses probes in
// sequence passed, an attempt starts.
func (s *session) probed(r probeResult) {
	switch {
	case !r.ok:
		s.reason = dp.FallbackReason_FALLBACK_REASON_PROBE_TIMEOUT
		s.backoff()
		s.status()
	case s.passes+1 < pspPasses:
		s.passes++
		s.arm(s.a.retryNext)
	case s.draining:
		// A draining session starts no attempt.
	default:
		s.beginAttempt()
	}
}

// beginAttempt starts an attempt: the device-MTU probe when the device MTU is
// above the default, then the receive SAs.
func (s *session) beginAttempt() {
	s.attempt++
	s.att = &pspAttempt{n: s.attempt, timer: time.NewTimer(keysTimeout)}
	if dev := s.b.DeviceMTU(); dev > psp.DefaultMTU {
		s.probeID++
		s.runProbe(probeDone{id: s.probeID, attempt: s.attempt, mtu: true}, dev)
		return
	}
	s.att.mtu = s.b.DeviceMTU()
	s.offer()
}

// offer asks the root for the receive SAs of the attempt.
func (s *session) offer() {
	s.up.Send(offerMsg{s: s, peer: s.peer, attempt: s.att.n})
}

// rekeyMsg takes receive SAs from the root: for the attempt, or a renewal.
func (s *session) rekeyMsg(m rekeyMsg) {
	if m.peer != s.peer {
		return
	}
	if m.attempt == 0 {
		s.renewMsg(m)
		return
	}
	if s.att == nil || m.attempt != s.att.n {
		return
	}
	s.att.offered = true
	switch {
	case m.err != nil:
		s.failAttempt(fmt.Errorf("create receive SAs: %w", m.err))
	case s.draining && s.att.rekeys == 0:
		s.failAttempt(nil)
	default:
		s.rekey(m.attempt, m.req)
	}
}

// rekey starts the Rekey call of the attempt with req.
func (s *session) rekey(attempt uint64, req keys.Request) {
	pm := keyproto.ToProto(req)
	pm.Generation = attempt
	s.att.rekeys++
	c, ctx := s.d.client, s.ctx
	s.task(func() any {
		ctx, cancel := context.WithTimeout(ctx, keysTimeout)
		defer cancel()
		res, err := c.Rekey(ctx, pm)
		return rekeyDone{attempt: attempt, spis: res.GetRefusedSpis(), err: err}
	})
}

// renewMsg takes receive SAs for the relay peer from the root. The root sends them in order, and
// they go to the relay in that order, one Rekey call at a time.
func (s *session) renewMsg(m rekeyMsg) {
	if s.mode != dp.Mode_MODE_PSP {
		// A Rekey call changes a session in QUIC mode, so the SAs after the offer of an attempt wait
		// for its commit.
		if s.att != nil && s.att.offered {
			s.att.held = append(s.att.held, m)
		}
		return
	}
	r := s.renew
	ends := m.ends
	if ends.IsZero() && (r == nil || !m.retry) {
		// A rekey with no end replaces no SA that works, so the relay must take it in keysTimeout.
		ends = time.Now().Add(keysTimeout)
	}
	if r == nil {
		r = &renewal{wait: minBackoff}
		s.renew = r
	}
	s.renewBy(ends)
	switch {
	case m.err != nil:
		s.renewFailed(fmt.Errorf("create receive SAs: %w", m.err))
	case r.fresh && !m.retry:
		// The new SAs of the next try replace all lanes.
	default:
		r.fresh = false
		s.sendRenew(m.req)
	}
}

// renewBy sets the end of the renewal to ends when that is earlier, and arms the timer of the end.
func (s *session) renewBy(ends time.Time) {
	r := s.renew
	if ends.IsZero() || (!r.ends.IsZero() && !ends.Before(r.ends)) {
		return
	}
	r.ends = ends
	if s.renewEnd != nil {
		s.renewEnd.Stop()
	}
	s.renewEnd = time.NewTimer(time.Until(ends))
}

// sendRenew gives req to the relay after the Rekey call that runs.
func (s *session) sendRenew(req keys.Request) {
	r := s.renew
	switch {
	case len(req.SAs) > 0 && r.call != 0:
		r.next = append(r.next, req)
	case len(req.SAs) > 0:
		s.callRenew(req)
	case r.call == 0 && len(r.next) == 0:
		s.stopRenew()
	}
}

// callRenew starts a Rekey call of the renewal with req, with the generation in use.
func (s *session) callRenew(req keys.Request) {
	s.renewCalls++
	s.renew.call = s.renewCalls
	pm := keyproto.ToProto(req)
	pm.Generation = s.attempt
	c, ctx, call := s.d.client, s.ctx, s.renewCalls
	s.task(func() any {
		ctx, cancel := context.WithTimeout(ctx, keysTimeout)
		defer cancel()
		res, err := c.Rekey(ctx, pm)
		return rekeyDone{call: call, spis: res.GetRefusedSpis(), err: err}
	})
}

func (s *session) rekeyDone(m rekeyDone) {
	if m.attempt == 0 {
		s.renewDone(m)
		return
	}
	if s.att == nil || m.attempt != s.att.n {
		return
	}
	switch {
	case m.err != nil:
		s.failAttempt(fmt.Errorf("give receive SAs to the relay: %w", m.err))
	case len(m.spis) > 0 && s.att.rekeys >= maxRefusals:
		s.failAttempt(errors.New("relay refused the SAs too many times"))
	case len(m.spis) > 0:
		s.up.Send(refusedMsg{s: s, peer: s.peer, attempt: m.attempt, spis: m.spis})
	default:
		s.att.keysOK = true
		s.advance()
	}
}

// renewDone is the result of the Rekey call of a renewal. After a failed or refused call, the
// SAs that wait do not go, and the next try has new SAs for all lanes.
func (s *session) renewDone(m rekeyDone) {
	r := s.renew
	if r == nil || m.call != r.call {
		return
	}
	r.call = 0
	switch {
	case m.err != nil:
		s.renewFailed(m.err)
	case len(m.spis) > 0 && r.refusals+1 >= maxRefusals:
		s.renewFailed(errors.New("relay refused the SAs too many times"))
	case len(m.spis) > 0:
		// The relay holds a refused SPI for another agent.
		r.refusals++
		r.next, r.fresh = nil, true
		s.up.Send(offerMsg{s: s, peer: s.peer, retry: true})
	case len(r.next) > 0:
		req := r.next[0]
		r.next = r.next[1:]
		s.callRenew(req)
	default:
		s.stopRenew()
	}
}

// renewFailed takes a failed try of the renewal: new SAs go after a wait. The tries stop when the
// session ends at the end of the renewal.
func (s *session) renewFailed(err error) {
	r := s.renew
	r.err = err
	r.next, r.fresh = nil, true
	slog.Warn("Failed to give receive SAs to the relay; trying again", "relay", s.addr(), "wait", r.wait, "error", err)
	if s.renewT != nil {
		s.renewT.Stop()
	}
	s.renewT = time.NewTimer(r.wait)
	r.wait = min(2*r.wait, maxBackoff)
}

// renewAgain asks the root for new SAs for the next try of the renewal. The relay can hold the SAs
// of a try that timed out, and new SAs keep these for their overlap.
func (s *session) renewAgain() {
	s.renewT = nil
	if s.renew != nil {
		s.up.Send(offerMsg{s: s, peer: s.peer, retry: true})
	}
}

// renewEnded ends the session when the relay did not take the renewal before the SAs that it sends
// with end. The agent then connects again.
func (s *session) renewEnded() {
	err := cmp.Or(s.renew.err, errors.New("no answer from the relay"))
	s.stopRenew()
	s.end(fmt.Errorf("relay did not take the new receive SAs before the old SAs ended: %w", err))
}

// stopRenew drops the renewal: when the relay took it, at the change to QUIC mode and at the end.
func (s *session) stopRenew() {
	s.renew = nil
	if s.renewT != nil {
		s.renewT.Stop()
		s.renewT = nil
	}
	if s.renewEnd != nil {
		s.renewEnd.Stop()
		s.renewEnd = nil
	}
}

// advance asks for the clamp when the attempt has its keys, the Offer of the
// relay and its lanes.
func (s *session) advance() {
	at := s.att
	if !at.keysOK || !at.offerOK {
		return
	}
	if !at.lanes {
		at.lanes = true
		if !s.registerLanes() {
			at.lanesOK = true
		}
	}
	if !at.lanesOK || at.clamp {
		return
	}
	at.clamp = true
	s.up.Send(clampMsg{s: s, peer: s.peer, attempt: at.n, mtu: at.mtu})
}

// registerLanes starts the task that registers the lane ports of the binding
// at the relay. It reports false when the relay takes none or the agent has no
// host list. The task registers no ports when the relay sees no host address.
func (s *session) registerLanes() bool {
	n := min(int(s.d.maxLanes)+1, cmp.Or(s.a.cfg.Lanes, psp.TxLanes(s.d.relayAddr.Addr().Unmap())))
	hosts := s.a.cfg.Addresses
	if n < 2 || !s.seen.IsValid() || hosts == nil {
		return false
	}
	seen := netip.AddrPortFrom(s.seen.Addr().Unmap().WithZone(""), s.seen.Port())
	b, c, ctx, addr, attempt, tr := s.b, s.d.client, s.ctx, s.addr(), s.att.n, s.a.cfg.Transport
	s.task(func() any {
		res := lanesDone{attempt: attempt}
		// A NAT gives the lane sockets other ports, also when it keeps the port of the agent socket.
		ips, err := hosts.HostAddrs()
		if err != nil {
			slog.Warn("Failed to list the host addresses; the agent sends on one port", "relay", addr, "error", err)
			return res
		}
		if !slices.Contains(hostCandidates(tr, ips), seen) {
			slog.Info("Relay sees an address that is not a host address; the agent sends on one port", "relay", addr, "seen", seen)
			return res
		}
		ports := b.OpenLanes(n)
		if len(ports) == 0 {
			return res
		}
		req := &dp.RegisterLanesRequest{Ports: make([]uint32, len(ports)), Receive: true}
		for i, p := range ports {
			req.Ports[i] = uint32(p)
		}
		if err := b.ReadLanes(); err != nil {
			slog.Warn("Failed to read the lane sockets; the relay sends on one port", "relay", addr, "error", err)
			req.Receive = false
		}
		ctx, cancel := context.WithTimeout(ctx, keysTimeout)
		defer cancel()
		if _, err := c.RegisterLanes(ctx, req); err != nil {
			slog.Info("Relay refused the lane ports; the agent sends on one port", "relay", addr, "error", err)
			return res
		}
		slog.Debug("Relay took the lane ports", "relay", addr, "ports", ports, "receive", req.Receive)
		res.lanes, res.receive = len(ports)+1, req.Receive
		return res
	})
	return true
}

func (s *session) lanesDone(m lanesDone) {
	if s.att == nil || m.attempt != s.att.n {
		return
	}
	if m.lanes > 0 {
		s.lanes = m.lanes
		if m.receive && s.laneTk == nil {
			b, to := s.b, s.d.relayAddr
			s.write(func() { b.KeepLanes(to) })
			s.laneTk = time.NewTicker(relayQUIC.KeepAlivePeriod)
		}
	}
	s.att.lanesOK = true
	s.advance()
}

// stopLanes stops the lane keep-alives after the relay dropped the lane ports.
func (s *session) stopLanes() {
	if s.laneTk != nil {
		s.laneTk.Stop()
		s.laneTk = nil
	}
	if s.lanes < 2 {
		return
	}
	s.lanes = 1
	if !s.ending {
		slog.Info("Relay sees a new address of the agent; the lane ports stop", "relay", s.addr())
	}
}

// clamped commits the attempt after the root set the clamp: the check starts,
// and the relay peer sends PSP.
func (s *session) clamped(m clampedMsg) {
	if m.peer != s.peer {
		return
	}
	if s.att == nil || m.attempt != s.att.n {
		return
	}
	keys, err := p2p.NewProbeKeys(s.d.qc.ConnectionState().TLS)
	if err != nil {
		s.failAttempt(err)
		return
	}
	// The relay has the SAs of this agent and sends PSP. Now this agent sends PSP too.
	if err := s.peer.UseQUIC(nil); err != nil {
		s.failAttempt(err)
		return
	}
	c := newCheck(s.mb, newProbeRole(keys, true), probeMTU(s.b), s.seen, s.counter)
	s.checks[c], s.chk = true, c
	go c.run(&s.a.probes)
	s.att.timer.Stop()
	held := s.att.held
	s.att = nil
	s.mode = dp.Mode_MODE_PSP
	s.up.Send(peerMode{s: s, peer: s.peer, mode: dp.Mode_MODE_PSP})
	s.status()
	slog.Info("Changed the relay session from QUIC mode to PSP mode", "relay", s.addr(), "address", s.self)
	for _, m := range held {
		s.renewMsg(m)
	}
}

// failAttempt ends the attempt that runs: data stays on QUIC. A draining
// session starts no new attempt.
func (s *session) failAttempt(err error) {
	at := s.att
	if at == nil {
		return
	}
	at.timer.Stop()
	s.att = nil
	if err != nil {
		slog.Warn("Failed to change the relay session to PSP mode; data stays on QUIC", "relay", s.addr(), "error", err)
	}
	s.up.Send(peerMode{s: s, peer: s.peer, mode: dp.Mode_MODE_QUIC})
	s.status()
	if !s.draining {
		s.backoff()
	}
}

// useQUIC changes the session back to QUIC mode after its PSP path check
// failed. The session and its addresses stay. The relay changes from its own
// end of the check.
func (s *session) useQUIC() {
	if err := s.peer.UseQUIC(s.pc); err != nil {
		// A session with no place for its data frames carries no data.
		slog.Warn("Failed to change the relay session to QUIC mode; closing it", "relay", s.addr(), "error", err)
		s.end(errNoDataPath)
		return
	}
	s.mode = dp.Mode_MODE_QUIC
	s.reason = dp.FallbackReason_FALLBACK_REASON_PROBE_TIMEOUT
	s.stopLanes()
	s.stopRenew()
	s.up.Send(peerMode{s: s, peer: s.peer, mode: dp.Mode_MODE_QUIC})
	s.status()
	s.wait = s.a.retryMin
	s.backoff()
	slog.Warn("PSP path to the relay stopped; changed the relay session from PSP mode to QUIC mode", "relay", s.addr(), "address", s.self)
}

// backoff arms the next probe after a probe or an attempt that failed.
func (s *session) backoff() {
	s.passes = 0
	s.arm(s.wait)
	s.wait = min(2*s.wait, s.a.retryMax)
}

// arm starts the retry timer.
func (s *session) arm(d time.Duration) {
	if s.retry != nil {
		s.retry.Stop()
	}
	s.retry = time.NewTimer(d)
}
