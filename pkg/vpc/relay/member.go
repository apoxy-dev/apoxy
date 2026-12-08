// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/apoxy-dev/softpsp/keys"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	p4 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/quic-go/quic-go"
	"golang.org/x/time/rate"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/connection"
	"github.com/apoxy-dev/apoxy/pkg/vpc/internal/proc"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/rpc"
	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp/keyproto"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

const (
	// trunkLane is the one SA lane of a trunk.
	trunkLane  = 0
	trunkLanes = 1
	// trunkMTU is the largest inner packet between two relays.
	trunkMTU = maxUDP - pspwire.Overhead
	// trunkLimitedMTU is the inner MTU of a trunk with no full-size probe that passed. It is the
	// least MTU of a network.
	trunkLimitedMTU = vpcv1alpha1.DefaultMTU
	// The first byte of a message of the relay itself, with tag 0, is its type.
	trunkMsgProbe = 0x01
	trunkMsgReply = 0x02
	// trunkProbeLen is the type byte and the ID of the probe run.
	trunkProbeLen = 1 + 8
	// A probe run has the numbers of the path probe of an agent: up to 3 packets 300 ms apart,
	// and no answer in 1 s fails it.
	trunkProbeRounds   = 3
	trunkProbeInterval = 300 * time.Millisecond
	trunkProbeWait     = time.Second
	// trunkProbeRetry is the time from a failed run to the next run.
	trunkProbeRetry = 30 * time.Second
	// trunkKeysTimeout limits one TrunkKeys call.
	trunkKeysTimeout = 5 * time.Second
	// maxClashes limits the new offers when the member holds the SPIs from another receiver.
	maxClashes = 4

	// keyValues is the key of the member values in the up map of M.
	keyValues = "values"
	// keyPart is the prefix of the key of the part of a VPC in the up map of M.
	keyPart = "part/"
	// keyMember is the prefix of the key of a member in the down map of V.
	keyMember = "member/"
)

// memberValues is the trunk data of a member that V reads: where its candidates go. It is
// immutable.
type memberValues struct {
	inc  uint64
	ver  uint64
	ref  *dpv1.RelayRef
	port uint64
	cell uint32
	mtu  int
}

// memberView is what V gets of one member: its values and its part of the VPC. It is immutable.
type memberView struct {
	inc    uint64
	values *memberValues
	part   *recordSet
}

// trunkPath is the result of the full-size probe of a trunk.
type trunkPath uint8

const (
	pathUnknown trunkPath = iota
	pathFull
	pathLimited
)

// mSub is the state of M in up.
type mSub uint8

const (
	subKeying mSub = iota
	subProbing
	subFull
	subLimited
)

// kState is the state of the TrunkKeys calls of M.
type kState uint8

const (
	kIdle    kState = iota
	kOffer          // A key job for an offer runs in the root.
	kCalling        // A TrunkKeys call runs.
	kWaiting        // A failed call waits for the next try.
)

// Events of M from its tasks.
type (
	dialed struct {
		qc  *quic.Conn
		err error
	}
	redialEv   struct{}
	keysCalled struct {
		ms      *msProc
		refused []uint32
		err     error
	}
	keysRetry  struct{ ms *msProc }
	probeTick  struct{ run *probeRun }
	probeWait  struct{ run *probeRun }
	probeAgain struct{ run *probeRun }
	fetchDone  struct {
		n    uint64
		data []byte
		err  error
	}
)

// Messages of M to the root.
type (
	mKeys struct {
		op      keyOp
		session uint64
		req     keys.Request
		spis    []uint32
	}
	mChange  struct{ c MeshChange }
	mSession struct{ s *MeshSession }
	mFetched struct {
		n    uint64
		data []byte
		err  error
	}
	// mEnded is the end of M, with the final counts of its trunk port.
	mEnded struct{ final trunkCounts }
	// mTables has the table changes of one event of M. The root answers it with toTablesDone
	// after its write.
	mTables struct{ b batch }
)

// Messages of the root to M.
type (
	toMConn struct {
		c    *meshConn
		open msOpen
		res  chan error
	}
	// toTxExpired tells M that the trunk of session has no TX SA.
	toTxExpired struct{ session uint64 }
	toAsk       struct{ reply chan askAnswer }
	toFetch     struct{ n uint64 }
	toMEnd      struct {
		code dpv1.MeshCloseCode
		msg  string
		down MeshDown
	}
)

type askAnswer struct {
	up bool
	s  *MeshSession
}

type fetchResult struct {
	data []byte
	from string
	err  error
}

// mJob is one key operation of M. The root runs them in order, one at a time.
type mJob struct {
	op   keyOp
	ms   *msProc
	req  keys.Request
	spis []uint32
	res  chan callResult
}

// probeRun is one probe run of the trunk.
type probeRun struct {
	ms    *msProc
	id    [trunkProbeLen - 1]byte
	round int
	tick  *time.Timer
	wait  *time.Timer
}

// tagState is the classify entry and the source entries of one sender tag of the member.
type tagState struct {
	name string // The VPC name in the data plane.
	vni  uint32
	recs map[*record]struct{}
	refs map[netip.Prefix]int
	// The entries in the data plane.
	classify bool
	sources  map[netip.Prefix]struct{}
}

// mChild is the root side of one M.
type mChild struct {
	name   string
	addr   netip.AddrPort
	inc    uint64
	port   uint64
	cell   uint32
	meter  uint32
	box    *proc.Mailbox
	down   *proc.Values
	up     *proc.Values
	cancel context.CancelFunc
	ending bool
	// isUp is true between the up change and the down change of the member.
	isUp bool
	s    *MeshSession
	// id is the last relay ID that the member gave, for the metrics while it has no session.
	id string
	// base is the final counts of the earlier M of the member, as its series go on.
	base trunkCounts
	// values and parts are the newest values of the up map that the root gave to V.
	values *memberValues
	parts  map[VPCKey]*recordSet
}

// mProc is the process M of one listed peer relay. It owns the ports entry of its trunk port,
// the classify and source entries of the records, and its cell.
type mProc struct {
	r      *Router
	c      *mChild
	box    *proc.Mailbox
	ctx    context.Context
	cancel context.CancelFunc
	dialer bool

	ms      *msProc // The MS that is up, or nil.
	opening *msProc // The MS of a dial, before Open.
	seq     uint64  // The number of the last MS.
	dialing bool
	wait    redial
	redialT *time.Timer
	everUp  bool
	isUp    bool
	session *MeshSession
	downWhy MeshDown
	closing bool // The keys of an ended MS close.

	sub     mSub
	path    trunkPath
	pathTo  netip.AddrPort
	ported  bool
	metered bool
	offered bool
	txOK    bool
	kst     kState
	fresh   bool
	tries   int
	kwait   redial
	kT      *time.Timer
	pending []keys.Request
	jobs    []mJob
	cur     *mJob
	run     *probeRun
	retryT  *time.Timer
	answers *rate.Limiter
	ver     uint64
	fetches int

	senders   map[string]*pProc
	receivers map[string]*pProc
	// failed has the tenants whose call ended for a cause other than a stall. They get no new
	// call until the next MS.
	failed map[string]bool
	ps     map[*pProc]context.CancelFunc // Each P that did not end, with the end of its watch.

	parts map[VPCKey]*recordSet
	tags  map[uint32]*tagState
	// later has the records of each VPC that wait for the delete of other entries (see tagWaits).
	// They go in after that write.
	later map[VPCKey]*recordSet
	// tagSession is the session of the classify and source entries in the data plane.
	tagSession uint64

	// w sends the table changes of M up to the root. touched has the tags whose entries go in the
	// next event; portDel and portDirty ask for the delete and the write of the ports entry; next
	// has the other updates.
	w         tableWriter
	touched   map[uint32]bool
	portDel   bool
	portDirty bool
	next      batch

	ending     bool
	endDown    MeshDown
	keysClosed bool
	// final is true after the end of M and its tasks: M resets its counts. over is true after
	// that write.
	final  bool
	over   bool
	counts trunkCounts
}

// startMember starts the M of c.
func startMember(r *Router, c *mChild) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &mProc{
		r: r, c: c, box: c.box, ctx: ctx, cancel: cancel, dialer: r.mesh.name < c.name,
		answers: rate.NewLimiter(probeRate, probeRate), senders: map[string]*pProc{}, receivers: map[string]*pProc{},
		failed: map[string]bool{}, ps: map[*pProc]context.CancelFunc{}, parts: map[VPCKey]*recordSet{}, tags: map[uint32]*tagState{},
		later: map[VPCKey]*recordSet{}, touched: map[uint32]bool{},
	}
	proc.Watch(ctx, c.down, func(keys []string) { m.box.Send(valuesChanged{keys: keys}) })
	go m.loop()
}

func (m *mProc) loop() {
	m.startDial()
	for !m.over {
		<-m.box.Wake()
		for _, e := range m.box.Take() {
			m.handle(e)
		}
		// The key jobs go up after the table changes of the same step.
		m.nextJob()
		if !m.final && m.done() {
			m.finish()
			m.flush()
		}
	}
	m.cancel()
	for _, e := range m.box.Close() {
		m.refuse(e)
	}
	if m.everUp && m.endDown != 0 {
		m.toRoot(mChange{c: MeshChange{Name: m.c.name, Down: m.endDown}})
	}
	m.toRoot(mEnded{final: m.counts})
}

// done reports whether M ended and each of its children, tasks and tables events ended.
func (m *mProc) done() bool {
	return m.ending && m.keysClosed && m.cur == nil && len(m.jobs) == 0 && m.ms == nil && m.opening == nil &&
		len(m.ps) == 0 && !m.dialing && m.kst != kCalling && m.fetches == 0 && !m.w.pending() && !m.tablesWait()
}

// finish reads the final counts after the ports entry is gone, then resets the indices for the
// pools. M refuses new events from here, and ends after that write.
func (m *mProc) finish() {
	m.final = true
	var err error
	if m.counts, err = readTrunk(bg, m.r.cfg.Target, m.c.cell, m.c.meter); err != nil {
		slog.Error("Failed to read the final counts of a trunk", "relay", m.c.name, "error", err)
	}
	m.next.zeroCell(m.c.cell)
	m.next.zeroPortDrops(m.c.meter)
	m.w.then(func(err error) {
		if err != nil {
			slog.Error("Failed to reset the counts of a trunk", "relay", m.c.name, "error", err)
		}
		m.over = true
	})
}

// toRoot sends msg to the root.
func (m *mProc) toRoot(msg any) { m.r.box.Send(fromM{m: m.c, msg: msg}) }

func (m *mProc) handle(e any) {
	if m.final {
		if e, ok := e.(toTablesDone); ok {
			m.w.done(e.err)
		} else {
			m.refuse(e)
		}
		return
	}
	switch e := e.(type) {
	case toTablesDone:
		m.w.done(e.err)
	case dialed:
		m.dialed(e)
	case redialEv:
		m.redialT = nil
		m.startDial()
	case toMConn:
		m.accepted(e)
	case msUp:
		m.msUp(e.ms)
	case msEnded:
		m.msEnded(e)
	case mIncoming:
		m.incoming(e)
	case mTrunkApply:
		if e.ms != m.ms || m.ending {
			e.res <- callResult{err: rpc.Errorf(rpc.FailedPrecondition, "mesh session is not the session of the member now")}
			return
		}
		m.job(mJob{op: opApply, ms: e.ms, req: e.req, res: e.res})
	case toKeysDone:
		m.keysDone(e)
	case keysCalled:
		m.keysCalled(e)
	case keysRetry:
		if e.ms == m.ms && m.kst == kWaiting {
			m.kT, m.kst = nil, kIdle
			m.stepKeys()
		}
	case toRekeyed:
		if m.ms != nil && !m.ending && e.session == m.ms.n {
			m.pending = append(m.pending, e.req)
			m.stepKeys()
		}
	case toTxExpired:
		if m.ms != nil && e.session == m.ms.n {
			m.txOK = false
			if m.sub != subKeying {
				slog.Info("Trunk has no transmit SA, keys again", "relay", m.c.name)
				m.stopProbe()
				m.sub = subKeying
				m.up().Delete(keyValues)
			}
		}
	case toPacketIn:
		m.packetIn(e.pin)
	case probeTick:
		m.probeTick(e.run)
	case probeWait:
		if e.run == m.run && m.sub == subProbing {
			m.probed(false)
		}
	case probeAgain:
		if e.run == m.run && m.sub == subLimited && m.ms == e.run.ms {
			m.retryT = nil
			m.sub = subProbing
			m.startProbe()
		}
	case valuesChanged:
		m.setsChanged(e.keys)
	case pChanged:
		if m.receivers[e.p.tenant] == e.p {
			for _, k := range e.keys {
				if rs := proc.Load[*recordSet](e.p.up, k); rs != nil {
					m.records(rs.vpc, rs)
				}
			}
		}
	case pEnded:
		m.pEnded(e)
	case toAsk:
		e.reply <- askAnswer{up: m.ms != nil && !m.ending, s: m.session}
	case toFetch:
		m.fetch(e.n)
	case fetchDone:
		m.fetches--
		m.toRoot(mFetched{n: e.n, data: e.data, err: e.err})
	case toMEnd:
		m.end(e)
	}
}

// refuse answers an event that came after the end of M.
func (m *mProc) refuse(e any) {
	switch e := e.(type) {
	case toMConn:
		e.res <- errNotMember
	case mIncoming:
		e.done <- rpc.Errorf(rpc.Unavailable, "mesh session ended")
	case mTrunkApply:
		e.res <- callResult{err: rpc.Errorf(rpc.Unavailable, "mesh session ended")}
	case toAsk:
		e.reply <- askAnswer{}
	case toFetch:
		m.toRoot(mFetched{n: e.n, err: rpc.Errorf(rpc.NotFound, "member ended")})
	}
}

// up returns the up map of M.
func (m *mProc) up() *proc.Values { return m.c.up }

// Dials and sessions.

// startDial dials the member when this relay dials it and has no session.
func (m *mProc) startDial() {
	if !m.dialer || m.ending || m.dialing || m.opening != nil || m.ms != nil || m.redialT != nil {
		return
	}
	m.dialing = true
	cfg, addr := m.r.mesh, m.c.addr
	go func() {
		ctx, cancel := context.WithTimeout(m.ctx, meshOpenTimeout)
		defer cancel()
		qc, err := cfg.tr.Dial(ctx, net.UDPAddrFromAddrPort(addr), cfg.tls, cfg.quic)
		m.box.Send(dialed{qc: qc, err: err})
	}()
}

func (m *mProc) dialed(e dialed) {
	m.dialing = false
	if e.err == nil && m.ending {
		_ = e.qc.CloseWithError(quic.ApplicationErrorCode(dpv1.MeshCloseCode_MESH_CLOSE_CODE_RESTART), "relay stops")
		return
	}
	if e.err != nil {
		m.dialFailed(fmt.Errorf("dial: %w", e.err))
		return
	}
	m.seq++
	m.opening = startMS(m.r, m.box, newMeshConn(e.qc, m.r.mesh.mux, true), m.c.name, m.seq, msOpen{})
}

// callErrorAttrs returns the QUIC close attributes of a failed call to a peer, or its rpc code.
func callErrorAttrs(err error) []any {
	var appErr *quic.ApplicationError
	var transportErr *quic.TransportError
	if errors.As(err, &appErr) || errors.As(err, &transportErr) {
		return connection.QUICCloseAttrs(err)
	}
	return []any{"code", rpc.CodeOf(err)}
}

// dialFailed waits before the next dial. The first failure after a session is a warning.
func (m *mProc) dialFailed(err error) {
	if m.ending {
		return
	}
	if err == nil {
		err = errors.New("session ended before Open")
	}
	attrs := append([]any{"relay", m.c.name, "addr", m.c.addr}, connection.QUICCloseAttrs(err)...)
	if m.wait.wait == 0 {
		slog.Warn("Failed to open mesh session", attrs...)
	} else {
		slog.Debug("Failed to open mesh session", attrs...)
	}
	m.redialT = time.AfterFunc(m.wait.next(), func() { m.box.Send(redialEv{}) })
}

// accepted takes a session that the member dialed and that passed Open.
func (m *mProc) accepted(e toMConn) {
	if m.ending {
		e.res <- errNotMember
		return
	}
	m.seq++
	startMS(m.r, m.box, e.c, m.c.name, m.seq, e.open)
	e.res <- nil
}

// msUp makes ms the session of the member. It replaces the session before, as Mesh.admit did.
func (m *mProc) msUp(ms *msProc) {
	if m.ending || (ms.c.dialer && ms != m.opening) || (m.ms != nil && ms.n < m.ms.n) {
		ms.box.Send(msEnd{code: dpv1.MeshCloseCode_MESH_CLOSE_CODE_UNSPECIFIED, msg: "mesh session is not the session of the member"})
		return
	}
	if m.opening == ms {
		m.opening = nil
	}
	if old := m.ms; old != nil {
		old.box.Send(msEnd{code: dpv1.MeshCloseCode_MESH_CLOSE_CODE_UNSPECIFIED, msg: "a new session replaced this one"})
		m.drop()
		m.job(mJob{op: opClose, ms: old})
	}
	m.ms = ms
	m.wait = redial{}
	m.session = &MeshSession{name: m.c.name, relay: ms.open.ref, version: ms.open.ver, qc: ms.c.qc}
	m.sub, m.offered, m.txOK, m.fresh, m.tries, m.pending = subKeying, false, false, true, 0, nil
	if m.kT != nil {
		m.kT.Stop()
		m.kT = nil
	}
	if m.kst != kCalling {
		m.kst = kIdle
	}
	m.writePort()
	if !m.isUp {
		m.isUp, m.everUp = true, true
		m.toRoot(mChange{c: MeshChange{Name: m.c.name, Up: true}})
	}
	m.toRoot(mSession{s: m.session})
	m.syncSenders()
	m.stepKeys()
}

// msEnded takes the end of an MS: a failed Open, or the end of the session of the member.
func (m *mProc) msEnded(e msEnded) {
	switch e.ms {
	case m.opening:
		m.opening = nil
		m.dialFailed(e.err)
	case m.ms:
		m.ms, m.session = nil, nil
		m.downWhy = MeshLost
		if e.restart {
			m.downWhy = MeshRestart
		}
		m.drop()
		m.portDel = true
		if !m.ending {
			m.closing = true
			m.job(mJob{op: opClose, ms: e.ms})
			m.startDial()
		}
	}
}

// drop ends the P processes and the probe of the session, and deletes the trunk entries of the
// records and the member values: the routes go to other candidates.
func (m *mProc) drop() {
	for _, p := range m.senders {
		p.box.Send(toEnd{})
	}
	for _, p := range m.receivers {
		p.box.Send(toEnd{})
		m.stopWatch(p)
	}
	clear(m.senders)
	clear(m.receivers)
	clear(m.failed)
	clear(m.later)
	for vpc := range m.parts {
		m.records(vpc, nil)
	}
	m.stopProbe()
	m.up().Delete(keyValues)
	m.sub = subKeying
}

// stopWatch ends the watch of the records of a receiving P.
func (m *mProc) stopWatch(p *pProc) {
	if stop := m.ps[p]; stop != nil {
		stop()
	}
}

// writePort puts the ports entry of the trunk for the session in the next tables event.
func (m *mProc) writePort() { m.portDirty = true }

// flush sends the table changes of M up when no event of M is at the root.
func (m *mProc) flush() {
	// An event with no updates runs its functions at once, and they can add changes.
	for !m.w.busy {
		// The session changes only after the writes before it put in their entries.
		m.newTagSession()
		if !m.tablesWait() && len(m.w.wait) == 0 {
			return
		}
		m.sendTables()
	}
}

// sendTables sends the table changes of M up in one tables event: the entries of the tags, then
// the delete of the ports entry, then the ports entry of the session now, then the other updates.
func (m *mProc) sendTables() {
	var b batch
	tags := m.tagChanges(&b)
	md := trunkKey(m.c.port)
	del := m.portDel && m.ported
	if del {
		b.port(p4.Update_DELETE, m.c.port, nil, "")
	}
	put, meter := m.portDirty && m.ms != nil && !m.ending, false
	if put {
		pa := dp.PortAction{Trunk: true, Session: m.ms.n, Addr: m.ms.open.psp, MTU: uint16(m.mtu()), MeterIndex: m.c.meter}
		if meter = !m.metered; meter {
			// The meter indices can have the config of an ended agent connection.
			b.meter(dp.MeterPort, m.c.meter, 0, 0)
			for lane := range uint32(dpLanes) {
				b.meter(dp.MeterLane, dpLanes*m.c.meter+lane, 0, 0)
			}
		}
		if m.ported && !del {
			b.port(p4.Update_MODIFY, m.c.port, &pa, md)
		} else {
			b.port(p4.Update_INSERT, m.c.port, &pa, md)
		}
	}
	m.portDel, m.portDirty = false, false
	b = append(b, m.next...)
	m.next = nil
	m.w.send(b, func(err error) {
		if tags != nil {
			if err != nil {
				slog.Error("Failed to write the entries of the records of a mesh member", "relay", m.c.name, "error", err)
			} else {
				m.commitTags(tags)
			}
		}
		if del {
			if err != nil {
				slog.Error("Failed to delete the port entries of a trunk", "relay", m.c.name, "error", err)
			}
			m.ported = false
		}
		if put {
			if err != nil {
				slog.Error("Failed to write the port entries of a trunk", "relay", m.c.name, "error", err)
			} else {
				m.ported, m.metered = true, true
			}
		}
		// The records that waited for this write go in now, or wait for the next one.
		for vpc, rs := range m.later {
			m.records(vpc, rs)
		}
	}, func(b batch, _ bool) { m.toRoot(mTables{b: b}) })
}

// tablesWait reports whether table changes of M wait for the next event.
func (m *mProc) tablesWait() bool {
	return len(m.touched) > 0 || m.portDel || m.portDirty || len(m.next) > 0
}

// mtu returns the MTU of the trunk now. A new session at the same address keeps the last path.
func (m *mProc) mtu() int {
	switch {
	case m.sub == subFull:
		return trunkMTU
	case m.sub == subLimited:
		return trunkLimitedMTU
	case m.path == pathFull && m.ms != nil && m.pathTo == m.ms.open.psp:
		return trunkMTU
	}
	return trunkLimitedMTU
}

// end ends M: its MS and P processes end, its entries go, and its keys close.
func (m *mProc) end(e toMEnd) {
	if m.ending {
		return
	}
	m.ending, m.endDown = true, e.down
	m.cancel()
	if m.redialT != nil {
		m.redialT.Stop()
	}
	if m.kT != nil {
		m.kT.Stop()
	}
	for _, ms := range []*msProc{m.ms, m.opening} {
		if ms != nil {
			ms.box.Send(msEnd{code: e.code, msg: e.msg})
		}
	}
	m.drop()
	m.portDel = true
	for _, j := range m.jobs {
		if j.res != nil {
			j.res <- callResult{err: rpc.Errorf(rpc.Unavailable, "mesh session ended")}
		}
	}
	m.jobs = nil
	m.job(mJob{op: opClose})
}

// Keys.

// job queues a key operation, and sends the next one to the root when none runs.
func (m *mProc) job(j mJob) {
	m.jobs = append(m.jobs, j)
	m.nextJob()
}

// nextJob sends the next key job to the root when none runs. The table changes of M go up first, so
// the root writes them before the keys entries.
func (m *mProc) nextJob() {
	m.flush()
	if m.cur != nil || len(m.jobs) == 0 || m.tablesWait() {
		return
	}
	j := m.jobs[0]
	m.jobs = m.jobs[1:]
	m.cur = &j
	var session uint64
	if j.ms != nil {
		session = j.ms.n
	}
	m.toRoot(mKeys{op: j.op, session: session, req: j.req, spis: j.spis})
}

// keysDone takes the result of the running key job.
func (m *mProc) keysDone(e toKeysDone) {
	j := m.cur
	if j == nil || j.op != e.op {
		return
	}
	m.cur = nil
	defer m.nextJob()
	switch j.op {
	case opClose:
		if m.ending {
			m.keysClosed = true
			return
		}
		if m.closing {
			m.closing = false
			if m.ms == nil && m.isUp {
				m.isUp = false
				slog.Info("Mesh member is down", "relay", m.c.name, "reason", m.downWhy.String())
				m.toRoot(mChange{c: MeshChange{Name: m.c.name, Down: m.downWhy}})
			}
		}
	case opApply:
		if e.err != nil {
			j.res <- callResult{err: e.err}
			return
		}
		j.res <- callResult{out: &dpv1.KeysResponse{RefusedSpis: e.refused}}
		if j.ms == m.ms && e.tx {
			m.txOK = true
			m.maybeProbe()
		}
	case opOffer, opRefused:
		if j.ms != m.ms || m.kst != kOffer {
			return
		}
		if e.err != nil {
			m.keysFailed(e.err)
			return
		}
		m.call(e.offer)
	}
}

// stepKeys gives the member the next key change: a new offer, or the oldest rekey that waits.
func (m *mProc) stepKeys() {
	if m.ms == nil || m.ending || m.kst != kIdle {
		return
	}
	switch {
	case m.fresh:
		m.fresh, m.tries, m.pending = false, 0, nil
		m.kst = kOffer
		m.job(mJob{op: opOffer, ms: m.ms})
	case m.offered && len(m.pending) > 0:
		req := m.pending[0]
		m.pending = m.pending[1:]
		m.call(req)
	}
}

// call gives req to the member in a TrunkKeys call task.
func (m *mProc) call(req keys.Request) {
	m.kst = kCalling
	ms := m.ms
	go func() {
		ctx, cancel := context.WithTimeout(ms.ctx, trunkKeysTimeout)
		defer cancel()
		res, err := ms.c.client.TrunkKeys(ctx, keyproto.ToProto(req))
		m.box.Send(keysCalled{ms: ms, refused: res.GetRefusedSpis(), err: err})
	}()
}

// keysCalled takes the answer of the member to a key change. The member refuses an SPI that it
// holds from another receiver, and gets a new SA for it.
func (m *mProc) keysCalled(e keysCalled) {
	// Each failed call counts, also a call whose session ended or changed while it ran.
	if e.err != nil {
		keyCallFailed(trunkKeysCall, e.err)
	}
	if m.kst == kCalling {
		m.kst = kIdle
	}
	if e.ms != m.ms || m.ending {
		m.stepKeys()
		return
	}
	if e.err != nil && e.ms.ctx.Err() != nil {
		// The session ends: msEnded comes next.
		return
	}
	if e.err != nil {
		m.keysFailed(e.err)
		return
	}
	if len(e.refused) > 0 {
		rekeyRefusals.WithLabelValues(trunkKeysCall).Add(float64(len(e.refused)))
		if m.tries++; m.tries > maxClashes {
			m.keysFailed(errors.New("member refused the SPIs of each offer"))
			return
		}
		m.kst = kOffer
		m.job(mJob{op: opRefused, ms: m.ms, spis: e.refused})
		return
	}
	m.tries = 0
	m.kwait = redial{}
	m.offered = true
	m.maybeProbe()
	m.stepKeys()
}

// keysFailed waits before a new offer: the member can have a part of the keys.
func (m *mProc) keysFailed(err error) {
	if rpc.CodeOf(err) == rpc.Unimplemented {
		slog.Info("Mesh member has no trunk", "relay", m.c.name)
		m.kst = kWaiting
		return
	}
	if m.kwait.wait == 0 {
		slog.Warn("Failed to give trunk keys to a mesh member", append([]any{"relay", m.c.name}, callErrorAttrs(err)...)...)
	} else {
		slog.Debug("Failed to give trunk keys to a mesh member", append([]any{"relay", m.c.name}, callErrorAttrs(err)...)...)
	}
	m.kst, m.fresh = kWaiting, true
	ms := m.ms
	m.kT = time.AfterFunc(m.kwait.next(), func() { m.box.Send(keysRetry{ms: ms}) })
}

// Probes.

// maybeProbe starts the probes when each relay gave its keys on the session.
func (m *mProc) maybeProbe() {
	if m.ms != nil && m.offered && m.txOK && m.sub == subKeying {
		m.sub = subProbing
		m.startProbe()
	}
}

// startProbe starts a probe run: full-size trunk messages 300 ms apart.
func (m *mProc) startProbe() {
	m.stopProbe()
	run := &probeRun{ms: m.ms}
	_, _ = rand.Read(run.id[:])
	m.run = run
	run.wait = time.AfterFunc(trunkProbeWait, func() { m.box.Send(probeWait{run: run}) })
	m.probeTick(run)
}

func (m *mProc) probeTick(run *probeRun) {
	if run != m.run || m.sub != subProbing || run.round >= trunkProbeRounds {
		return
	}
	run.round++
	msg := make([]byte, trunkMTU)
	msg[0] = trunkMsgProbe
	copy(msg[1:], run.id[:])
	m.seal(msg)
	if run.round < trunkProbeRounds {
		run.tick = time.AfterFunc(trunkProbeInterval, func() { m.box.Send(probeTick{run: run}) })
	}
}

// stopProbe stops the timers of the probe run and of its retry.
func (m *mProc) stopProbe() {
	if run := m.run; run != nil {
		if run.tick != nil {
			run.tick.Stop()
		}
		run.wait.Stop()
	}
	if m.retryT != nil {
		m.retryT.Stop()
		m.retryT = nil
	}
}

// probed keeps the result of the probe run: the trunk MTU, and the member values for V.
func (m *mProc) probed(ok bool) {
	m.stopProbe()
	old := m.path
	m.sub, m.path, m.pathTo = subLimited, pathLimited, m.ms.open.psp
	if ok {
		m.sub, m.path = subFull, pathFull
	}
	if m.path != old {
		if ok {
			slog.Info("Trunk path carries full-size packets", "relay", m.c.name, "mtu", trunkMTU)
		} else {
			slog.Warn("Trunk path does not carry full-size packets", "relay", m.c.name, "mtu", trunkLimitedMTU)
		}
	}
	m.writePort()
	if !ok {
		run := m.run
		m.retryT = time.AfterFunc(trunkProbeRetry, func() { m.box.Send(probeAgain{run: run}) })
	}
	m.ver++
	ms, vals := m.ms, &memberValues{inc: m.c.inc, ver: m.ver, ref: m.ms.open.ref, port: m.c.port, cell: m.c.cell, mtu: m.mtu()}
	// V gets the member values after the write of the ports entry.
	m.w.then(func(error) {
		if m.ms == ms && m.sub != subKeying && m.ver == vals.ver {
			proc.Store(m.up(), keyValues, vals)
		}
	})
}

// seal sends msg, a message of this relay with tag 0, to the member.
func (m *mProc) seal(msg []byte) {
	po := &p4.PacketOut{Payload: msg, Metadata: dp.PacketOutMeta{Kind: dp.KindSeal, Port: m.c.port, Session: m.ms.n}.Metadata()}
	if err := m.r.cfg.Target.PacketOut(po); err != nil {
		slog.Debug("Failed to send a trunk message", "relay", m.c.name, "error", err)
	}
}

// packetIn takes a message of the member itself: a full-size probe, which gets an answer of the
// same size, or the answer to a probe of this relay.
func (m *mProc) packetIn(pin packetIn) {
	msg := pin.payload
	if m.ms == nil || pin.md.session != m.ms.n || pin.md.kind != dp.KindPunt || len(msg) < trunkProbeLen {
		return
	}
	switch msg[0] {
	case trunkMsgProbe:
		if m.answers.Allow() {
			msg[0] = trunkMsgReply
			m.seal(msg)
		}
	case trunkMsgReply:
		run := m.run
		if run != nil && m.sub == subProbing && len(msg) == trunkMTU && [trunkProbeLen - 1]byte(msg[1:trunkProbeLen]) == run.id {
			m.probed(true)
		}
	}
}

// Presence.

// setsChanged gives the new announcement sets to the sending P of their tenant.
func (m *mProc) setsChanged(keys []string) {
	for _, k := range keys {
		project, _, ok := strings.Cut(strings.TrimPrefix(k, keySet), "/")
		if !ok {
			continue
		}
		if p := m.senders[project]; p != nil {
			if set := proc.Load[*annSet](m.c.down, k); set != nil {
				proc.Store(p.down, k, set)
			} else {
				p.down.Delete(k)
			}
		}
	}
	m.syncSenders()
}

// tenants returns the tenants with announcements.
func (m *mProc) tenants() map[string]bool {
	out := map[string]bool{}
	for _, v := range m.c.down.LoadAll() {
		if set := proc.As[*annSet](v); set != nil && len(set.entries) > 0 {
			out[set.vpc.Project] = true
		}
	}
	return out
}

// syncSenders keeps one sending P for each tenant with announcements on the session.
func (m *mProc) syncSenders() {
	if m.ms == nil || m.ending {
		return
	}
	want := m.tenants()
	for tenant, p := range m.senders {
		if !want[tenant] {
			p.box.Send(toEnd{})
			delete(m.senders, tenant)
		}
	}
	for tenant := range want {
		if m.senders[tenant] != nil || m.failed[tenant] {
			continue
		}
		down := &proc.Values{}
		for k, v := range m.c.down.LoadAll() {
			if set := proc.As[*annSet](v); set != nil && set.vpc.Project == tenant {
				down.Store(k, v)
			}
		}
		p := startSend(m.box, m.ms, tenant, down)
		m.senders[tenant] = p
		m.ps[p] = nil
	}
}

// incoming starts a receiving P for an incoming call. A new call of a tenant ends the old one.
func (m *mProc) incoming(e mIncoming) {
	if e.ms != m.ms || m.ending {
		e.done <- rpc.Errorf(rpc.Unavailable, "mesh session is not the session of the member now")
		return
	}
	if old := m.receivers[e.tenant]; old != nil {
		old.box.Send(toEnd{})
		m.stopWatch(old)
		m.dropTenant(e.tenant)
	}
	p := startReceive(m.box, e.ms, e.tenant, e.st, e.first, e.done)
	m.receivers[e.tenant] = p
	ctx, cancel := context.WithCancel(m.ctx)
	m.ps[p] = cancel
	proc.Watch(ctx, p.up, func(keys []string) { m.box.Send(pChanged{p: p, keys: keys}) })
}

// dropTenant deletes the records of each VPC of tenant.
func (m *mProc) dropTenant(tenant string) {
	for vpc := range m.later {
		if vpc.Project == tenant {
			delete(m.later, vpc)
		}
	}
	for vpc := range m.parts {
		if vpc.Project == tenant {
			m.records(vpc, nil)
		}
	}
}

func (m *mProc) pEnded(e pEnded) {
	p := e.p
	if stop := m.ps[p]; stop != nil {
		stop()
	}
	delete(m.ps, p)
	if m.receivers[p.tenant] == p {
		delete(m.receivers, p.tenant)
		m.dropTenant(p.tenant)
	}
	if m.senders[p.tenant] != p {
		return
	}
	// The call ended by itself. After a stall, M opens it again at once, with the full VPC list
	// and the full sets. After a different cause, the tenant gets no call until the next MS.
	delete(m.senders, p.tenant)
	if m.ms != p.ms {
		return
	}
	if !e.stalled {
		slog.Warn("Failed to send attachments to a mesh member",
			append([]any{"relay", m.c.name, "tenant", p.tenant}, callErrorAttrs(e.err)...)...)
		m.failed[p.tenant] = true
		return
	}
	m.syncSenders()
}

// records makes the trunk entries of vpc match the records rs, and stores the part of vpc for the
// root after their write. A nil rs deletes them.
func (m *mProc) records(vpc VPCKey, rs *recordSet) {
	if rs != nil && len(rs.recs) == 0 {
		rs = nil
	}
	if m.tagWaits(rs) {
		m.later[vpc] = rs
		return
	}
	delete(m.later, vpc)
	old := m.parts[vpc]
	touched := m.touched
	if old != nil {
		for id, rec := range old.recs {
			if rs == nil || rs.recs[id] != rec {
				m.unref(rec, touched)
			}
		}
	}
	if rs != nil {
		for id, rec := range rs.recs {
			if old == nil || old.recs[id] != rec {
				m.ref(rec, touched)
			}
		}
	}
	if rs == nil {
		delete(m.parts, vpc)
	} else {
		m.parts[vpc] = rs
	}
	// The part goes up after the write of the entries of its records, if no later part replaced it.
	key := setKey(keyPart, vpc)
	m.w.then(func(error) {
		if m.parts[vpc] != rs {
			return
		}
		if rs == nil {
			m.up().Delete(key)
			return
		}
		proc.Store(m.up(), key, rs)
	})
}

// hasTagEntries reports whether the data plane has entries of the records.
func (m *mProc) hasTagEntries() bool {
	for _, ts := range m.tags {
		if ts.classify || len(ts.sources) > 0 {
			return true
		}
	}
	return false
}

// tagWaits reports whether the entries of rs wait for the delete of other entries: the entries of
// the session before, also the ones of an event at the root, or the entries of another VPC with
// the tag of a record of rs.
func (m *mProc) tagWaits(rs *recordSet) bool {
	if rs == nil {
		return false
	}
	if m.ms != nil && m.ms.n != m.tagSession && (m.hasTagEntries() || m.w.busy) {
		return true
	}
	for _, rec := range rs.recs {
		if ts := m.tags[rec.tag]; ts != nil && len(ts.recs) == 0 && ts.name != vpcName(rec.vpc, rec.networkID) {
			return true
		}
	}
	return false
}

// ref adds rec to the entries of its tag. A tag names one VPC: a record of another VPC with that
// tag gets no entries.
func (m *mProc) ref(rec *record, touched map[uint32]bool) {
	name := vpcName(rec.vpc, rec.networkID)
	ts := m.tags[rec.tag]
	if ts == nil {
		ts = &tagState{name: name, vni: rec.networkID, recs: map[*record]struct{}{}, refs: map[netip.Prefix]int{}, sources: map[netip.Prefix]struct{}{}}
		m.tags[rec.tag] = ts
	}
	if ts.name != name {
		slog.Warn("Refused an announcement of a mesh member with the tag of another VPC", "relay", m.c.name, "tag", rec.tag, "attachment", rec.id)
		return
	}
	ts.recs[rec] = struct{}{}
	for _, p := range rec.prefixes {
		ts.refs[p]++
	}
	touched[rec.tag] = true
}

func (m *mProc) unref(rec *record, touched map[uint32]bool) {
	ts := m.tags[rec.tag]
	if ts == nil {
		return
	}
	if _, ok := ts.recs[rec]; !ok {
		return
	}
	delete(ts.recs, rec)
	for _, p := range rec.prefixes {
		if ts.refs[p]--; ts.refs[p] <= 0 {
			delete(ts.refs, p)
		}
	}
	touched[rec.tag] = true
}

// tagEntries is the classify entry and the source entries of one tag after a write.
type tagEntries struct {
	classify bool
	sources  map[netip.Prefix]struct{}
}

// newTagSession makes the session of the MS that is up the session of the entries of the records,
// when the data plane has no entries of the records: they are all of one session.
func (m *mProc) newTagSession() {
	if m.ms == nil || m.ms.n == m.tagSession || m.hasTagEntries() {
		return
	}
	m.tagSession = m.ms.n
	for tag, ts := range m.tags {
		if len(ts.recs) > 0 {
			m.touched[tag] = true
		}
	}
}

// tagChanges adds to b the changes of the classify and source entries of the touched tags, and
// returns the entries of each tag after the write, or nil for no touched tag.
func (m *mProc) tagChanges(b *batch) map[uint32]tagEntries {
	if len(m.touched) == 0 {
		return nil
	}
	md := trunkKey(m.c.port)
	nexts := map[uint32]tagEntries{}
	tags := make([]uint32, 0, len(m.touched))
	for tag := range m.touched {
		tags = append(tags, tag)
	}
	clear(m.touched)
	slices.Sort(tags)
	session := m.tagSession
	for _, tag := range tags {
		ts := m.tags[tag]
		if ts == nil {
			continue
		}
		want := tagEntries{classify: len(ts.recs) > 0 && m.ms != nil && m.ms.n == session, sources: map[netip.Prefix]struct{}{}}
		if want.classify {
			for p := range ts.refs {
				want.sources[p] = struct{}{}
			}
		}
		key := dp.ClassifyKey{Port: m.c.port, Session: session, Tag: tag}
		switch {
		case want.classify && !ts.classify:
			b.insert(key.Entry(dp.ContextAction{VPC: ts.name, VNI: ts.vni, Cell: m.c.cell}), md)
		case !want.classify && ts.classify:
			b.remove(key.Entry(nil))
		}
		for p := range want.sources {
			if _, ok := ts.sources[p]; !ok {
				b.insert(dp.SourceKey{Port: m.c.port, Session: session, Tag: tag, Src: p}.Entry(dp.NoAction{}), md)
			}
		}
		for p := range ts.sources {
			if _, ok := want.sources[p]; !ok {
				b.remove(dp.SourceKey{Port: m.c.port, Session: session, Tag: tag, Src: p}.Entry(nil))
			}
		}
		nexts[tag] = want
	}
	return nexts
}

// commitTags keeps the entries of the tags after their write. A tag with no records and no entries
// goes; a tag whose last record went after the build keeps its entries until the next event.
func (m *mProc) commitTags(nexts map[uint32]tagEntries) {
	for tag, n := range nexts {
		ts := m.tags[tag]
		ts.classify, ts.sources = n.classify, n.sources
		if len(ts.recs) == 0 && !ts.classify && len(ts.sources) == 0 {
			delete(m.tags, tag)
		}
	}
}

// fetch gets the host snapshot of the member in a task.
func (m *mProc) fetch(n uint64) {
	if m.ms == nil || m.ending {
		m.toRoot(mFetched{n: n, err: rpc.Errorf(rpc.NotFound, "member has no open session")})
		return
	}
	m.fetches++
	client := m.ms.c.client
	go func() {
		data, err := fetchSnapshot(m.ctx, client)
		m.box.Send(fetchDone{n: n, data: data, err: err})
	}()
}

// redial gives the waits before the dials of one member.
type redial struct{ wait time.Duration }

// next returns the wait before the next dial. The random part stops the relays from dialing all
// at one time.
func (b *redial) next() time.Duration {
	b.wait = min(max(2*b.wait, redialMin), redialMax)
	return b.wait + mrand.N(b.wait/2+1)
}

// trunkKey is the writer key of the entries of a trunk port.
func trunkKey(port uint64) string { return fmt.Sprintf("t/%d", port) }
