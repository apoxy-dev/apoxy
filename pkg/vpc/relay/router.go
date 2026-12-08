// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apoxy-dev/softpsp/keys"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	p4 "github.com/p4lang/p4runtime/go/p4/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/build"
	"github.com/apoxy-dev/apoxy/pkg/vpc/internal/proc"
	"github.com/apoxy-dev/apoxy/pkg/vpc/p2p"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/rpc"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

const (
	// tickInterval is the time between two ticks of the key engine.
	tickInterval = time.Second
	// maxPacketIns is the most PacketIns that wait for the root. The data plane drops the others.
	maxPacketIns = 4096
	// maxHelloWait is the most Hellos that wait for the host.
	maxHelloWait = 4096
	// maxCells and maxMeters are the sizes of the index pools: the cells counter has two indices
	// for each cell, and the port meter has one index for each port.
	maxCells  = 1 << 20
	maxMeters = 1 << 16
)

// bg is the context of the entry writes and reads. The root writes the changes of the processes,
// and their deletes, also while the relay stops.
var bg = context.Background()

// desiredState is what the host wants the relay to serve. It is immutable.
type desiredState struct {
	tenants map[string]struct{}
	vpcs    map[VPCKey]Network
}

// Router is the root process of the relay control plane. The host calls its methods from any
// goroutine; Run runs the process.
type Router struct {
	cfg  Config
	ver  *dpv1.Version
	box  *proc.Mailbox
	pins *proc.Mailbox
	// stateChanges counts the state changes of the connections with routes, by the new state.
	stateChanges [numAnnouncerStates]atomic.Uint64
	onEnd        atomic.Pointer[func(AttachmentStats)]
	onHello      atomic.Pointer[func(AgentHello)]
	// hellos has the Hellos that wait for onHello.
	hellos   chan AgentHello
	helloMax int
	// mesh is set by SetMesh before Run. It is nil for a relay with no mesh.
	mesh          *meshState
	members       atomic.Pointer[[]MeshMember]
	onMeshChange  atomic.Pointer[func(MeshChange)]
	onMeshSession atomic.Pointer[func(*MeshSession)]

	desiredMu sync.Mutex
	desired   atomic.Pointer[desiredState]

	// The fields below belong to the goroutine of Run.
	keys     *keyEngine
	vs       map[VPCKey]*vChild
	conns    map[uint64]*rootConn
	sids     map[[8]byte]uint64
	lanes    map[netip.AddrPort]uint64 // The access port of each lane port in a ports entry.
	lastPort uint64
	tag      uint32
	tags     map[uint32]struct{}
	cells    pool
	meters   pool
	attaches uint64
	hooks    []hookTask
	hookOn   bool
	asks     map[uint64]*statsRun
	lastAsk  uint64
	trust    map[string]*trustGen
	draining bool
	alts     []*dpv1.RelayRef
	stopping bool
	turns    turns
	// The M of each listed member by name, each M that did not end, and the M of each trunk port.
	ms     map[string]*mChild
	mall   map[*mChild]struct{}
	trunks map[uint64]*mChild
	inc    uint64
	// sets has the newest announcement set of each V, for a new M.
	sets    map[VPCKey]*annSet
	fetchN  uint64
	fetches map[uint64]*fetchRun
	// interval is the table write interval. pending has the table changes of each event that
	// waits for the next write, which is at mark when it is set, or after the events of this turn
	// when writeNow is set.
	interval  time.Duration
	pending   []tablesEvent
	lastWrite time.Time
	mark      *time.Timer
	markC     <-chan time.Time
	writeNow  bool
}

// tablesEvent is the table changes of one event in the pending batch. done gets the result of
// their write.
type tablesEvent struct {
	b    batch
	done func(error)
}

// fetchRun is one FetchSnapshot ask: the members that it did not ask yet, in name order.
type fetchRun struct {
	reply chan fetchResult
	names []string
}

// memberKey is the turn key of the events of a member.
type memberKey string

// vChild is the root side of one V.
type vChild struct {
	key    VPCKey
	net    Network
	box    *proc.Mailbox
	down   *proc.Values
	up     *proc.Values
	cancel context.CancelFunc // Ends the watch of up.
	ending bool
}

// rootConn is the root side of one access port.
type rootConn struct {
	port  uint64
	v     *vChild
	l     *link
	tag   uint32
	cell  uint32
	meter uint32
	atts  map[string]rootAtt // Assigned attachments that did not end.
	hooks int                // Hook tasks of the port that did not end.
	ended bool
	// rx is the sum of the receive counts that V has for the port, or -1 for none.
	rx int64
	// lanes and seen are the lane ports in the ports entry of A, and the lanes that had a
	// keepalive.
	lanes [MaxLaneSources]netip.AddrPort
	seen  uint8
}

type rootAtt struct {
	att  *Attachment
	cell uint32
}

// hookTask is one call of a host hook. port is 0 for a task of no connection.
type hookTask struct {
	port uint64
	run  func()
}

// statsRun is one AttachmentStats ask that waits for the answers of the V processes.
type statsRun struct {
	reply chan []AttachmentStats
	wait  map[*vChild]struct{}
	out   []AttachmentStats
}

// NewRouter returns the root of a relay with cfg. Run starts it.
func NewRouter(cfg Config) (*Router, error) {
	if cfg.Relay.GetId() == "" {
		return nil, errors.New("relay config needs a relay ID")
	}
	if cfg.Target == nil {
		return nil, errors.New("relay config needs a data plane target")
	}
	if cfg.Addresses == nil {
		return nil, errors.New("relay config needs an address source")
	}
	if cfg.LaneRate > 0 && cfg.LaneBurst == 0 {
		cfg.LaneBurst = int(cfg.LaneRate / 10)
	}
	cfg.LaneBurst = max(cfg.LaneBurst, minBurst)
	if cfg.TunnelRate > 0 && cfg.TunnelBurst == 0 {
		cfg.TunnelBurst = int(cfg.TunnelRate / 10)
	}
	cfg.TunnelBurst = max(cfg.TunnelBurst, minBurst)
	cfg.LaneSources = min(max(cfg.LaneSources, 0), MaxLaneSources)
	interval := DefaultTableWriteInterval
	if cfg.TableWriteInterval != nil {
		if interval = *cfg.TableWriteInterval; interval < 0 {
			return nil, errors.New("relay config has a negative table write interval")
		}
	}
	k, err := newKeyEngine(cfg.Target, cfg.MasterKeyLifetime)
	if err != nil {
		return nil, err
	}
	r := &Router{
		cfg:      cfg,
		helloMax: maxHelloWait,
		ver:      dpv1.LocalVersion(build.BuildVersion),
		box:      proc.NewMailbox(0),
		pins:     proc.NewMailbox(maxPacketIns),
		keys:     k,
		vs:       map[VPCKey]*vChild{},
		conns:    map[uint64]*rootConn{},
		sids:     map[[8]byte]uint64{},
		lanes:    map[netip.AddrPort]uint64{},
		tags:     map[uint32]struct{}{},
		cells:    pool{max: maxCells},
		meters:   pool{max: maxMeters},
		asks:     map[uint64]*statsRun{},
		trust:    map[string]*trustGen{},
		ms:       map[string]*mChild{},
		mall:     map[*mChild]struct{}{},
		trunks:   map[uint64]*mChild{},
		sets:     map[VPCKey]*annSet{},
		fetches:  map[uint64]*fetchRun{},
		interval: interval,
	}
	r.desired.Store(&desiredState{tenants: map[string]struct{}{}, vpcs: map[VPCKey]Network{}})
	return r, nil
}

// AddTenant tells the relay to serve the VPCs of project. It does not block.
func (r *Router) AddTenant(project string) {
	r.change(project, func(d *desiredState) { d.tenants[project] = struct{}{} })
}

// RemoveTenant ends the VPCs of project and their connections. It does not block.
func (r *Router) RemoveTenant(project string) {
	r.change(project, func(d *desiredState) {
		delete(d.tenants, project)
		maps.DeleteFunc(d.vpcs, func(k VPCKey, _ Network) bool { return k.Project == project })
	})
}

// AddVPC tells the relay to serve vpc with the data n. A later call with new data is a change; a
// new network ID ends the connections of the VPC. It does not block.
func (r *Router) AddVPC(vpc VPCKey, n Network) {
	r.change(vpc, func(d *desiredState) { d.vpcs[vpc] = n })
}

// RemoveVPC ends vpc and its connections. It does not block.
func (r *Router) RemoveVPC(vpc VPCKey) {
	r.change(vpc, func(d *desiredState) { delete(d.vpcs, vpc) })
}

// change makes a new desired state with fn and tells the root.
func (r *Router) change(key any, fn func(*desiredState)) {
	r.desiredMu.Lock()
	old := r.desired.Load()
	d := &desiredState{tenants: maps.Clone(old.tenants), vpcs: maps.Clone(old.vpcs)}
	fn(d)
	r.desired.Store(d)
	r.desiredMu.Unlock()
	r.box.Send(desiredChanged{key: key})
}

// Recheck checks the agent certs of the open connections of project again, with the trust data of
// now. A connection whose cert fails closes with CERT.
func (r *Router) Recheck(project string) { r.box.Send(recheckEv{project: project}) }

// OnAttachmentEnd sets the function that gets the last stats of an attachment. Set it before Run.
func (r *Router) OnAttachmentEnd(fn func(AttachmentStats)) { r.onEnd.Store(&fn) }

// OnAgentHello sets the function that gets the accepted Session calls in order.
func (r *Router) OnAgentHello(fn func(AgentHello)) { r.onHello.Store(&fn) }

// AttachmentStats returns the counters of each live attachment, sorted by ID. It returns nil when
// the router does not run.
func (r *Router) AttachmentStats() []AttachmentStats {
	reply := make(chan []AttachmentStats, 1)
	if !r.box.Send(statsAsk{reply: reply}) {
		return nil
	}
	return <-reply
}

// Run runs the root until ctx ends, then waits for its processes and tasks.
func (r *Router) Run(ctx context.Context) error {
	r.hellos = make(chan AgentHello, r.helloMax)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for h := range r.hellos {
			(*r.onHello.Load())(h)
		}
	}()
	defer func() {
		close(r.hellos)
		<-sent
	}()
	r.cfg.Target.OnPacketIn(func(p *p4.PacketIn) bool {
		pin, ok := pinOf(p)
		return !ok || r.pins.Send(pin)
	})
	defer r.cfg.Target.OnPacketIn(nil)
	tick := time.NewTicker(tickInterval)
	defer tick.Stop()
	defer func() {
		if r.mark != nil {
			r.mark.Stop()
		}
	}()
	done := ctx.Done()
	for {
		for _, e := range r.box.Take() {
			r.turns.add(r.keyOf(e), e)
		}
		for _, e := range r.pins.Take() {
			pin := e.(packetIn)
			r.turns.add(r.pinKey(pin), pin)
		}
		for {
			e, ok := r.turns.next()
			if !ok {
				break
			}
			r.handle(e)
		}
		if r.writeNow {
			r.writeTables()
		}
		if r.stopping && len(r.vs) == 0 && len(r.mall) == 0 && !r.hookOn && len(r.hooks) == 0 && len(r.pending) == 0 {
			r.pins.Close()
			for _, e := range r.box.Close() {
				r.refuse(e)
			}
			return nil
		}
		select {
		case <-r.box.Wake():
		case <-r.pins.Wake():
		case now := <-tick.C:
			if !r.stopping {
				r.tick(now)
			}
		case <-r.markC:
			r.writeTables()
		case <-done:
			done = nil
			r.stop()
		}
	}
}

// keyOf returns the turn key of an event: its VPC, or nil for the host.
func (r *Router) keyOf(e any) any {
	switch e := e.(type) {
	case accepted:
		return e.l.vpc
	case desiredChanged:
		return e.key
	case fromV:
		return e.v.key
	case assignDone:
		return e.att.VPC
	case slotLost:
		if c := r.conns[e.port]; c != nil {
			return c.v.key
		}
	case vUpChanged:
		return e.v.key
	case fromM:
		return memberKey(e.m.name)
	case mUpChanged:
		return memberKey(e.m.name)
	case meshOpened:
		return memberKey(e.open.name)
	}
	return nil
}

func (r *Router) pinKey(pin packetIn) any {
	port := pin.md.port
	if port == 0 {
		port = r.puntPort(pin)
	}
	if c := r.conns[port]; c != nil {
		return c.v.key
	}
	if m := r.trunks[port]; m != nil {
		return memberKey(m.name)
	}
	return nil
}

// puntPort returns the access port of a PUNT with no port: the port of the SID of a probe, or the
// port of the lane port of a keepalive. It returns 0 for a keepalive of a lane that had one.
func (r *Router) puntPort(pin packetIn) uint64 {
	if sid, ok := p2p.ProbeSID(pin.payload); ok {
		return r.sids[sid]
	}
	if !isKeepalive(pin.payload) {
		return 0
	}
	c := r.conns[r.lanes[pin.md.from]]
	if c == nil {
		return 0
	}
	if i := slices.Index(c.lanes[:], pin.md.from); i >= 0 && c.seen&(1<<i) == 0 {
		return c.port
	}
	return 0
}

// setLanes keeps the lane ports in the ports entry of an access port. A lane port that two ports
// have goes to the port that added it last.
func (r *Router) setLanes(m vLanes) {
	c := r.conns[m.port]
	if c == nil || c.ended {
		return
	}
	for _, a := range c.lanes {
		if a.IsValid() && !slices.Contains(m.lanes[:], a) && r.lanes[a] == c.port {
			delete(r.lanes, a)
		}
	}
	for _, a := range m.lanes {
		if a.IsValid() && !slices.Contains(c.lanes[:], a) {
			r.lanes[a] = c.port
		}
	}
	c.lanes, c.seen = m.lanes, m.seen
}

// refuse answers an event that the root did not take, at its end.
func (r *Router) refuse(e any) {
	switch e := e.(type) {
	case accepted:
		e.res <- rpc.Errorf(rpc.Unavailable, "relay stopped")
	case slotLost:
		close(e.done)
	case statsAsk:
		e.reply <- nil
	case trunkAsk:
		e.reply <- nil
	case meshOpened:
		e.res <- errMeshStopped
	case askEv:
		e.reply <- askAnswer{}
	case fetchEv:
		e.reply <- fetchResult{err: rpc.Errorf(rpc.Unavailable, "relay stopped")}
	}
}

func (r *Router) handle(e any) {
	switch e := e.(type) {
	case accepted:
		r.accept(e)
	case desiredChanged:
		r.reconcileKey(e.key)
	case recheckEv:
		r.recheck(e.project)
	case slotLost:
		r.slotLost(e)
	case drainEv:
		r.draining, r.alts = true, r.alternates()
		for _, v := range r.vs {
			v.box.Send(toDrain{alternates: r.alts})
		}
	case endAllEv:
		for _, v := range r.vs {
			v.box.Send(toEndConn{code: e.code, msg: e.msg})
		}
	case statsAsk:
		r.askStats(e)
	case trunkAsk:
		r.trunkStats(e)
	case packetIn:
		r.packetIn(e)
	case hookDone:
		r.hookOn = false
		r.nextHook()
	case hookPortDone:
		r.hookOn = false
		if c := r.conns[e.port]; c != nil {
			c.hooks--
			r.maybeForget(c)
		}
		r.nextHook()
	case assignDone:
		r.assigned(e)
	case fromV:
		r.fromV(e.v, e.msg)
	case vUpChanged:
		if r.vs[e.v.key] == e.v {
			r.publishSet(e.v.key, proc.Load[*annSet](e.v.up, keyAnnounce))
		}
	case membersChanged:
		r.syncMembers()
	case meshOpened:
		r.meshOpened(e)
	case askEv:
		if c := r.ms[e.name]; c == nil || c.ending || !c.box.Send(toAsk{reply: e.reply}) {
			e.reply <- askAnswer{}
		}
	case fetchEv:
		r.startFetch(e.reply)
	case fromM:
		r.fromM(e.m, e.msg)
	case mUpChanged:
		r.memberChanged(e.m, e.keys)
	}
}

// hook queues a host hook call. The calls run one at a time, in order.
func (r *Router) hook(port uint64, fn func()) {
	if c := r.conns[port]; c != nil {
		c.hooks++
	}
	r.hooks = append(r.hooks, hookTask{port: port, run: fn})
	r.nextHook()
}

func (r *Router) nextHook() {
	if r.hookOn || len(r.hooks) == 0 {
		return
	}
	h := r.hooks[0]
	r.hooks = r.hooks[1:]
	r.hookOn = true
	go func() {
		h.run()
		if h.port != 0 {
			r.box.Send(hookPortDone{port: h.port})
		} else {
			r.box.Send(hookDone{})
		}
	}()
}

// network returns n with the MTU default and limit.
func network(n Network) Network {
	if n.MTU == 0 {
		n.MTU = vpcv1alpha1.DefaultMTU
	}
	// The API server checks the MTU only when the spec changes, so a network can have more.
	n.MTU = min(n.MTU, vpcv1alpha1.MaxMTU)
	return n
}

// reconcileKey reconciles a VPC, or each VPC of a tenant.
func (r *Router) reconcileKey(key any) {
	switch k := key.(type) {
	case VPCKey:
		r.reconcile(k)
	case string:
		keys := map[VPCKey]struct{}{}
		for vk := range r.vs {
			if vk.Project == k {
				keys[vk] = struct{}{}
			}
		}
		for vk := range r.desired.Load().vpcs {
			if vk.Project == k {
				keys[vk] = struct{}{}
			}
		}
		for vk := range keys {
			r.reconcile(vk)
		}
	}
}

// reconcile starts, changes or ends the V of key to match the desired state.
func (r *Router) reconcile(key VPCKey) {
	d := r.desired.Load()
	n, want := d.vpcs[key]
	if _, ok := d.tenants[key.Project]; !ok || r.stopping {
		want = false
	}
	n = network(n)
	v := r.vs[key]
	switch {
	case v == nil && want:
		r.startV(key, n)
	case v == nil, v.ending:
	case !want || n.ID != v.net.ID:
		// A new network ID is a new VPC in the data plane: V ends, and a new one starts at its end.
		v.ending = true
		v.box.Send(toEnd{})
	case !equalNetwork(n, v.net):
		v.net = n
		proc.Store(v.down, keyNetwork, &n)
	}
}

func equalNetwork(a, b Network) bool {
	return a.ID == b.ID && a.Name == b.Name && a.MTU == b.MTU &&
		slices.Equal(a.DNSServers, b.DNSServers) && slices.Equal(a.DNSSearchDomains, b.DNSSearchDomains)
}

func (r *Router) startV(key VPCKey, n Network) {
	ctx, cancel := context.WithCancel(context.Background())
	v := &vChild{key: key, net: n, box: proc.NewMailbox(0), down: &proc.Values{}, up: &proc.Values{}, cancel: cancel}
	proc.Store(v.down, keyNetwork, &n)
	proc.Store(v.down, keyTrust, r.trustOf(key.Project))
	// storeView finds V in r.vs: the parts that members gave before the start of V go to it now.
	r.vs[key] = v
	for c := range r.mall {
		if !c.ending && c.parts[key] != nil {
			r.storeView(c, key)
		}
	}
	proc.Watch(ctx, v.up, func([]string) { r.box.Send(vUpChanged{v: v}) })
	startVPC(r, v)
	if r.draining {
		v.box.Send(toDrain{alternates: r.alts})
	}
}

// trustOf returns the trust value of a tenant.
func (r *Router) trustOf(project string) *trustGen {
	t := r.trust[project]
	if t == nil {
		t = &trustGen{}
		r.trust[project] = t
	}
	return t
}

func (r *Router) recheck(project string) {
	t := &trustGen{n: r.trustOf(project).n + 1}
	r.trust[project] = t
	for key, v := range r.vs {
		if key.Project == project {
			proc.Store(v.down, keyTrust, t)
		}
	}
}

// stop ends each V and each M. Run returns when they ended.
func (r *Router) stop() {
	r.stopping = true
	for _, v := range r.vs {
		if !v.ending {
			v.ending = true
			v.box.Send(toEnd{})
		}
	}
	for c := range r.mall {
		r.endMember(c, dpv1.MeshCloseCode_MESH_CLOSE_CODE_RESTART, "relay stops", 0)
	}
}

// accept gives a Session call with its Hello to the V of its VPC, which starts a new A.
func (r *Router) accept(e accepted) {
	v := r.vs[e.l.vpc]
	if v == nil || v.ending || r.stopping {
		e.res <- rpc.Errorf(rpc.Unavailable, "relay does not serve VPC %s/%s", e.l.vpc.Project, e.l.vpc.UID)
		return
	}
	tag := r.newTag()
	if tag == 0 {
		e.res <- rpc.Errorf(rpc.ResourceExhausted, "relay has no free session tag")
		return
	}
	cell, ok := r.cells.get()
	if !ok {
		delete(r.tags, tag)
		e.res <- rpc.Errorf(rpc.ResourceExhausted, "relay has no free counter cell")
		return
	}
	meter, ok := r.meters.get()
	if !ok {
		delete(r.tags, tag)
		r.cells.put(cell)
		e.res <- rpc.Errorf(rpc.ResourceExhausted, "relay has no free meter")
		return
	}
	r.lastPort++
	c := &rootConn{port: r.lastPort, v: v, l: e.l, tag: tag, cell: cell, meter: meter, atts: map[string]rootAtt{}, rx: -1}
	r.conns[c.port] = c
	r.sids[e.l.probe.SID] = c.port
	e.l.owned.Store(true)
	// The calls of the agent wait in the mailbox of A until A starts.
	box := proc.NewMailbox(0)
	e.l.a.Store(box)
	if !v.box.Send(toConn{l: e.l, st: e.st, hello: e.hello, box: box, port: c.port, tag: tag, cell: cell, meter: meter}) {
		c.ended = true
		e.l.streamEnd()
		r.maybeForget(c)
		e.res <- rpc.Errorf(rpc.Unavailable, "relay does not serve VPC %s/%s", e.l.vpc.Project, e.l.vpc.UID)
		return
	}
	if name := e.hello.GetName(); r.onHello.Load() != nil && len(name) <= validation.DNS1123SubdomainMaxLength &&
		ValidateAttachment(name, nil) == nil {
		select {
		case r.hellos <- AgentHello{VPC: e.l.vpc, Network: v.net.Name, Identity: e.l.subject, Name: name, Instance: e.hello.GetInstance(), At: time.Now()}:
		default:
		}
	}
	e.res <- nil
}

// newTag returns a free 24-bit session tag, or 0 when none is free. A tag comes again only after
// all the other tags.
func (r *Router) newTag() uint32 {
	// A tag goes in the VNI field of a trunk packet, and 0 there is no tag.
	if len(r.tags) >= pspwire.MaxVNI {
		return 0
	}
	for {
		r.tag = r.tag%pspwire.MaxVNI + 1
		if _, used := r.tags[r.tag]; !used {
			r.tags[r.tag] = struct{}{}
			return r.tag
		}
	}
}

// maybeForget frees the indices of an ended port when its hook tasks ended, and tells the host.
func (r *Router) maybeForget(c *rootConn) {
	if !c.ended || c.hooks > 0 || r.conns[c.port] != c {
		return
	}
	delete(r.conns, c.port)
	if r.sids[c.l.probe.SID] == c.port {
		delete(r.sids, c.l.probe.SID)
	}
	delete(r.tags, c.tag)
	r.cells.put(c.cell)
	r.meters.put(c.meter)
	c.l.done()
}

func (r *Router) slotLost(e slotLost) {
	c := r.conns[e.port]
	if c == nil || c.ended || !c.v.box.Send(toSlotLost{port: e.port, done: e.done}) {
		close(e.done)
	}
}

func (r *Router) packetIn(pin packetIn) {
	if pin.md.kind != dp.KindPunt && pin.md.kind != dp.KindMiss {
		return
	}
	port := pin.md.port
	if pin.md.kind == dp.KindPunt && port == 0 {
		// A probe or a keepalive.
		port = r.puntPort(pin)
	}
	if c := r.conns[port]; c != nil && !c.ended {
		c.v.box.Send(toPacketIn{port: port, pin: pin})
		return
	}
	if m := r.trunks[port]; m != nil && pin.md.kind == dp.KindPunt {
		m.box.Send(toPacketIn{port: port, pin: pin})
	}
}

func (r *Router) askStats(e statsAsk) {
	if len(r.vs) == 0 {
		e.reply <- nil
		return
	}
	r.lastAsk++
	run := &statsRun{reply: e.reply, wait: map[*vChild]struct{}{}}
	r.asks[r.lastAsk] = run
	for _, v := range r.vs {
		if v.box.Send(toStats{ask: r.lastAsk}) {
			run.wait[v] = struct{}{}
		}
	}
	r.answerStats(r.lastAsk)
}

// answerStats answers an ask when no V is left to answer it.
func (r *Router) answerStats(ask uint64) {
	run := r.asks[ask]
	if run == nil || len(run.wait) > 0 {
		return
	}
	delete(r.asks, ask)
	slices.SortFunc(run.out, func(a, b AttachmentStats) int { return cmp.Compare(a.ID, b.ID) })
	run.reply <- run.out
}

// tick runs the tick of the key engine. It sends each rekey notice to the process of the port: to
// the connection process through its VPC process, or to the member process. It sends the expiry
// notice of a TX SA only to the member process of a trunk port. It adds the changes to the keys
// entries to the pending batch, which the root writes at the end of this turn, and gives the
// receive counts to the VPC processes.
func (r *Router) tick(now time.Time) {
	if lt, ok := r.cfg.Target.(LoadTarget); ok {
		lt.SampleLoad(now)
	}
	// Write the pending batch first when it has changes to the keys entries. Else the Read of the
	// tick does not show them, the tick makes the same changes again, and their second Write fails.
	if slices.ContainsFunc(r.pending, func(ev tablesEvent) bool {
		return slices.ContainsFunc(ev.b, func(u *p4.Update) bool { return u.GetEntity().GetExternEntry().GetExternId() == dp.ExternKeys })
	}) {
		r.writeTables()
	}
	kt := r.keys.tick(bg, time.Now)
	for _, n := range kt.expired {
		if m := r.trunks[n.port]; m != nil {
			m.box.Send(toTxExpired{session: n.session})
		}
	}
	for _, n := range kt.rekeys {
		msg := toRekeyed{port: n.port, session: n.session, req: n.req}
		if c := r.conns[n.port]; c != nil && !c.ended {
			c.v.box.Send(msg)
		} else if m := r.trunks[n.port]; m != nil {
			m.box.Send(msg)
		}
	}
	for _, b := range kt.events {
		r.addTables(b, true, func(err error) {
			if err != nil {
				keyTickFailures.WithLabelValues(tickWrite).Inc()
				if ok, unlogged := tickFailures.take(tickWrite, time.Now()); ok {
					slog.Warn("Failed to write keys entries", "error", err, "unlogged", unlogged)
				}
			}
		})
	}
	for port, v := range kt.rx {
		if c := r.conns[port]; c != nil && !c.ended && int64(v.packets) != c.rx {
			c.rx = int64(v.packets)
			proc.Store(c.v.down, rxKey(port), v)
		}
	}
}

func (r *Router) assigned(e assignDone) {
	c := r.conns[e.port]
	if e.err == nil && (c == nil || c.ended) {
		// The connection ended before the result came.
		r.hook(0, func() { r.cfg.Addresses.Release(e.att) })
		return
	}
	if c == nil {
		return
	}
	res := toAssigned{port: e.port, att: e.att.ID, err: e.err}
	if e.err == nil {
		cell, ok := r.cells.get()
		if !ok {
			r.hook(e.port, func() { r.cfg.Addresses.Release(e.att) })
			res.err = rpc.Errorf(rpc.ResourceExhausted, "relay has no free counter cell")
		} else {
			r.attaches++
			e.att.Addresses = e.addrs
			c.atts[e.att.ID] = rootAtt{att: e.att, cell: cell}
			res.addrs, res.cell, res.instance = e.addrs, cell, r.attaches
		}
	}
	c.v.box.Send(res)
}

func (r *Router) fromV(v *vChild, msg any) {
	switch m := msg.(type) {
	case vAssign:
		r.assign(m)
	case vKeys:
		r.runKeys(v, m)
	case vTables:
		r.addTables(m.b, m.chain, func(err error) { v.box.Send(toTablesDone{port: m.port, err: err}) })
	case vAttachmentStart:
		r.hook(m.port, func() { r.cfg.Addresses.Attached(m.att) })
	case vAttachmentEnd:
		r.attachmentEnd(m)
	case vLanes:
		r.setLanes(m)
	case vConnEnded:
		r.connEnded(m)
	case vStatsAnswer:
		if run := r.asks[m.ask]; run != nil {
			delete(run.wait, v)
			run.out = append(run.out, m.stats...)
			r.answerStats(m.ask)
		}
	case vEnded:
		v.cancel()
		if r.vs[v.key] == v {
			delete(r.vs, v.key)
			r.publishSet(v.key, nil)
		}
		for ask, run := range r.asks {
			if _, ok := run.wait[v]; ok {
				delete(run.wait, v)
				r.answerStats(ask)
			}
		}
		r.reconcile(v.key)
	}
}

// assign runs the Assign hook of a new attachment. onLost waits until the connection of the
// attachment deleted its ports entry.
func (r *Router) assign(m vAssign) {
	c := r.conns[m.port]
	if c == nil || c.ended {
		return
	}
	port, att := m.port, m.att
	// The call ends when the connection closes, so a held Assign does not hold the hook tasks.
	ctx := c.l.qc.Context()
	r.hook(port, func() {
		addrs, err := r.cfg.Addresses.Assign(ctx, att, func() {
			done := make(chan struct{})
			if r.box.Send(slotLost{port: port, att: att.ID, done: done}) {
				<-done
			}
		})
		if err != nil && rpc.CodeOf(err) == rpc.Unknown {
			err = rpc.Errorf(rpc.Unavailable, "no addresses: %v", err)
		}
		r.box.Send(assignDone{port: port, att: att, addrs: addrs, err: err})
	})
}

// runKeys runs a key operation of an A, adds its keys entries to the pending batch and answers it
// after their write.
func (r *Router) runKeys(v *vChild, m vKeys) {
	done := toKeysDone{port: m.port, op: m.op}
	now := time.Now()
	var b batch
	var undo func()
	switch m.op {
	case opOffer:
		b, done.offer, done.refused, done.ok, undo, done.err = r.keys.offer(m.port, m.vni, m.mtu, m.req, now)
	case opApply:
		b, done.refused, done.err = r.keys.apply(m.port, m.req, now)
	case opRevoke, opClose:
		var err error
		if b, err = r.keys.close(m.port); err != nil {
			slog.Warn("Failed to delete the keys entries of a connection", "port", m.port, "error", err)
		}
		if c := r.conns[m.port]; c != nil && c.rx >= 0 {
			c.rx = -1
			v.down.Delete(rxKey(m.port))
		}
	}
	r.addTables(b, m.chain, func(err error) {
		switch {
		case err == nil:
			r.keys.tell(m.port, done.offer.SAs)
		case m.op == opRevoke || m.op == opClose:
			slog.Warn("Failed to delete the keys entries of a connection", "port", m.port, "error", err)
		case done.err == nil:
			if undo != nil {
				undo()
			}
			done.offer, done.ok = keys.Request{}, false
			done.err = rpc.Errorf(rpc.Unavailable, "failed to write keys entries: %v", err)
		}
		v.box.Send(done)
	})
}

// addTables adds the table changes b of one event to the pending batch, and done gets the result
// after the write. When a waiting chain needs the event (chain), or the last write was the write
// interval ago or more, the root writes the batch after the events of this turn. Else it writes the
// batch at the next mark.
func (r *Router) addTables(b batch, chain bool, done func(error)) {
	if len(b) == 0 && len(r.pending) == 0 {
		done(nil)
		return
	}
	r.pending = append(r.pending, tablesEvent{b: b, done: done})
	switch wait := r.interval - time.Since(r.lastWrite); {
	case chain || wait <= 0:
		r.writeNow = true
	case r.markC == nil:
		if r.mark == nil {
			r.mark = time.NewTimer(wait)
		} else {
			r.mark.Reset(wait)
		}
		r.markC = r.mark.C
	}
}

// writeTables writes the pending batch in one Write and answers each event in order. When the
// batch fails, the root writes each event alone, so that a bad change does not stop the others.
func (r *Router) writeTables() {
	r.writeNow = false
	if r.markC != nil {
		r.mark.Stop()
		r.markC = nil
	}
	evs := r.pending
	r.pending = nil
	if len(evs) == 0 {
		return
	}
	var all batch
	for _, e := range evs {
		all = append(all, e.b...)
	}
	err := all.write(bg, r.cfg.Target)
	if err != nil && len(evs) > 1 {
		slog.Warn("Failed to write a batch of table changes; writing each change alone", "changes", len(evs), "error", err)
		for _, e := range evs {
			e.done(e.b.write(bg, r.cfg.Target))
		}
		r.lastWrite = time.Now()
		return
	}
	r.lastWrite = time.Now()
	for _, e := range evs {
		e.done(err)
	}
}

func (r *Router) attachmentEnd(m vAttachmentEnd) {
	c := r.conns[m.port]
	if c == nil {
		return
	}
	delete(c.atts, m.att.ID)
	r.cells.put(m.cell)
	r.endHooks(m)
}

// endHooks queues the hook tasks of the end of an attachment: its final counts, then Release.
func (r *Router) endHooks(m vAttachmentEnd) {
	if st := m.stats; st != nil {
		if fn := r.onEnd.Load(); fn != nil {
			r.hook(m.port, func() { (*fn)(*st) })
		}
	}
	r.hook(m.port, func() { r.cfg.Addresses.Release(m.att) })
}

// connEnded frees the attachments of an ended port, and then its indices. The set of V with no
// announcement of the port goes to each M first, so the tag comes again only after that.
func (r *Router) connEnded(m vConnEnded) {
	c := r.conns[m.port]
	if c == nil {
		return
	}
	if r.vs[c.v.key] == c.v {
		r.publishSet(c.v.key, proc.Load[*annSet](c.v.up, keyAnnounce))
	}
	c.ended = true
	for _, a := range c.lanes {
		if r.lanes[a] == c.port {
			delete(r.lanes, a)
		}
	}
	for _, end := range m.ends {
		r.attachmentEnd(end)
	}
	// The assigned attachments that A did not take go back too.
	for id, a := range c.atts {
		delete(c.atts, id)
		r.cells.put(a.cell)
		r.endHooks(vAttachmentEnd{port: m.port, att: a.att})
	}
	if c.rx >= 0 {
		c.rx = -1
		c.v.down.Delete(rxKey(m.port))
	}
	r.maybeForget(c)
}

// turns has the events of the root in one queue for each key. A pass takes at most one event of
// each key, so a burst of one VPC does not delay another.
type turns struct {
	q     map[any][]any
	order []any
}

func (t *turns) add(key, e any) {
	if t.q == nil {
		t.q = map[any][]any{}
	}
	if len(t.q[key]) == 0 {
		t.order = append(t.order, key)
	}
	t.q[key] = append(t.q[key], e)
}

// next returns the next event: the first event of the next key in turn.
func (t *turns) next() (any, bool) {
	if len(t.order) == 0 {
		return nil, false
	}
	key := t.order[0]
	t.order = t.order[1:]
	q := t.q[key]
	e := q[0]
	if len(q) == 1 {
		delete(t.q, key)
	} else {
		t.q[key] = q[1:]
		t.order = append(t.order, key)
	}
	return e, true
}
