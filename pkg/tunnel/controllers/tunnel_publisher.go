package controllers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/apilog"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/ipalloc"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/metrics"
	tunnet "github.com/apoxy-dev/apoxy/pkg/tunnel/net"
)

// LabelRelay is the name of the relay that wrote a Tunnel.
const LabelRelay = "vpc.apoxy.dev/relay"

const (
	syncScanInterval = time.Second
	syncRetryCap     = 30 * time.Second
	syncTimeout      = 10 * time.Second
	// syncParallelism is the maximum number of Tunnel writes in flight for one
	// publisher, so a slow write does not delay the writes of other attachments.
	syncParallelism = 16
)

// TunnelPublisher assigns each attachment its address with no apiserver call.
// A worker writes and deletes the Tunnel objects later.
type TunnelPublisher struct {
	client    client.Client
	relayName string
	slots     *slotAllocator

	mu       sync.Mutex
	networks map[string]tunnet.NetworkID // VPCNetwork name -> NetworkID
	tunnels  map[string]*tunnelState     // Tunnel name (attachment ID) -> state
	stopped  bool                        // ReleaseAll ran.

	// holdCreates stops Tunnel creates while a bulk delete of this relay's Tunnels
	// runs.
	holdCreates bool
	// resyncMu makes Resync calls run one at a time.
	resyncMu sync.Mutex

	wake       chan struct{}
	syncSlots  chan struct{} // one token per Tunnel write in flight
	stopWorker context.CancelFunc
	workerDone chan struct{}
	stopOnce   sync.Once
}

// TunnelInfo is the data of a Tunnel that comes from its agent.
type TunnelInfo struct {
	// Name is the name that the agent gave. It goes in LabelTunnelName.
	Name   string
	Labels map[string]string
	// Addresses go in status.addresses as they are.
	Addresses []string
	Routes    []netip.Prefix
}

// connAlloc records the /96 that one attachment was assigned.
type connAlloc struct {
	alloc *ipalloc.ConnAllocator
	v6    netip.Prefix
	slot  ipalloc.Slot

	// lost runs before the publisher takes the /96 away.
	lost func()

	// tunnel is the object to publish. It is nil before PublishAddress.
	tunnel    *vpcv1alpha1.Tunnel
	published bool
}

// staleAlloc records a Tunnel of this relay that no attachment here owns. It
// holds no addresses.
func staleAlloc() *connAlloc { return &connAlloc{} }

// tunnelState tracks one Tunnel name. An allocation is freed only when it is
// neither live nor written.
type tunnelState struct {
	live    *connAlloc // the attachment that now uses this ID
	written *connAlloc // the attachment whose Tunnel can exist in the apiserver

	busy     bool
	attempts int
	retryAt  time.Time
	// pendingSince is when the oldest waiting write became due, or zero.
	pendingSince time.Time
}

// markPending records that a write became due at now, unless an older one
// waits.
func (st *tunnelState) markPending(now time.Time) {
	if st.pendingSince.IsZero() {
		st.pendingSince = now
	}
}

// needsDelete reports whether a Tunnel of an ended attachment can still exist.
func (st *tunnelState) needsDelete() bool {
	return st.written != nil && st.written != st.live
}

// needsCreate reports whether the live attachment has no confirmed Tunnel.
func (st *tunnelState) needsCreate() bool {
	return st.live != nil && st.live.tunnel != nil && !st.live.published
}

// NewTunnelPublisher creates a TunnelPublisher that writes the Tunnels of the
// relay relayName.
func NewTunnelPublisher(c client.Client, relayName string, leaser ipalloc.SlotLeaser) *TunnelPublisher {
	ctx, cancel := context.WithCancel(context.Background())
	p := &TunnelPublisher{
		client:     c,
		relayName:  relayName,
		slots:      newSlotAllocator(leaser),
		networks:   make(map[string]tunnet.NetworkID),
		tunnels:    make(map[string]*tunnelState),
		wake:       make(chan struct{}, 1),
		syncSlots:  make(chan struct{}, syncParallelism),
		stopWorker: cancel,
		workerDone: make(chan struct{}),
	}
	go p.run(ctx)
	return p
}

// SetNetworkID records the NetworkID of a VPCNetwork name and leases a spare
// slot for it.
func (p *TunnelPublisher) SetNetworkID(name string, id tunnet.NetworkID) {
	p.mu.Lock()
	p.networks[name] = id
	p.mu.Unlock()
	p.slots.EnsureSpare(id)
}

// RemoveNetwork forgets a deleted VPCNetwork and returns all of its slots.
func (p *TunnelPublisher) RemoveNetwork(ctx context.Context, name string) {
	p.mu.Lock()
	id, ok := p.networks[name]
	delete(p.networks, name)
	var attachments map[string]*connAlloc
	if ok {
		attachments = p.liveAttachments(func(rec *connAlloc) bool { return rec.slot.Network == id })
	}
	p.mu.Unlock()
	if ok {
		p.endAttachments(attachments)
		p.slots.ReleaseNetwork(ctx, id)
	}
}

// AssignAddress takes a /96 from the held slots for attachment id. PublishAddress
// writes its Tunnel, and ReleaseAddress ends it. onLost runs before the publisher
// takes the /96 away: when the slot or the network is lost, or at ReleaseAll.
func (p *TunnelPublisher) AssignAddress(ctx context.Context, id string, network tunnet.NetworkID, onLost func()) (netip.Prefix, error) {
	p.mu.Lock()
	_, known := p.networkName(network)
	available := known && !p.stopped
	p.mu.Unlock()
	if !available {
		return netip.Prefix{}, fmt.Errorf("network %x is not available", network)
	}
	v6, v4, alloc, err := p.slots.Allocate(ctx, network)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("failed to allocate an overlay address: %w", err)
	}
	// Only the /96 is used.
	p.slots.Release(alloc, netip.Prefix{}, v4)
	p.mu.Lock()
	defer p.mu.Unlock()
	if st := p.tunnels[id]; st != nil && st.live != nil {
		p.slots.Release(alloc, v6, netip.Prefix{})
		return netip.Prefix{}, fmt.Errorf("attachment ID %q is already active", id)
	}
	if _, known := p.networkName(network); p.stopped || !known || !p.slots.Contains(alloc) {
		p.slots.Release(alloc, v6, netip.Prefix{})
		slot := alloc.Slot()
		return netip.Prefix{}, fmt.Errorf("overlay slot %s generation %d is no longer held", ipalloc.SlotLabelValue(slot), slot.Generation)
	}
	if onLost == nil {
		onLost = func() {}
	}
	// A second caller of lost waits until the first call ends.
	p.state(id).live = &connAlloc{alloc: alloc, v6: v6, slot: alloc.Slot(), lost: sync.OnceFunc(onLost)}
	return v6, nil
}

// PublishAddress gives the worker the Tunnel of attachment id to write. It
// does nothing when the attachment ended or has a Tunnel.
func (p *TunnelPublisher) PublishAddress(id string, info TunnelInfo) {
	p.mu.Lock()
	st := p.tunnels[id]
	if st == nil || st.live == nil || st.live.tunnel != nil {
		p.mu.Unlock()
		return
	}
	rec := st.live
	networkName, known := p.networkName(rec.slot.Network)
	if !known || !p.slots.Contains(rec.alloc) {
		p.mu.Unlock()
		return
	}
	rec.tunnel = p.newTunnel(id, networkName, rec.slot, info)
	st.markPending(time.Now())
	p.mu.Unlock()
	p.wakeWorker()
}

// ReleaseAddress ends attachment id. A written /96 is freed after the worker
// confirms the Tunnel delete.
func (p *TunnelPublisher) ReleaseAddress(id string) {
	p.end(id, nil)
}

// networkName returns the VPCNetwork name of a known network. The caller
// holds p.mu.
func (p *TunnelPublisher) networkName(id tunnet.NetworkID) (string, bool) {
	for name, known := range p.networks {
		if known == id {
			return name, true
		}
	}
	return "", false
}

// InvalidateSlot drops a slot the leaser lost so no new attachments allocate
// from it, and ends the attachments that use it. Wired to the leaser's
// slot-lost notification where one exists.
func (p *TunnelPublisher) InvalidateSlot(s ipalloc.Slot) {
	p.mu.Lock()
	p.slots.InvalidateSlot(s)
	attachments := p.liveAttachments(func(rec *connAlloc) bool { return sameSlotGeneration(rec.slot, s) })
	p.mu.Unlock()
	p.endAttachments(attachments)
	metrics.TunnelSlotLosses.Inc()
}

// liveAttachments returns the live attachments that match. The caller holds
// p.mu.
func (p *TunnelPublisher) liveAttachments(match func(*connAlloc) bool) map[string]*connAlloc {
	attachments := make(map[string]*connAlloc)
	for id, st := range p.tunnels {
		if st.live != nil && match(st.live) {
			attachments[id] = st.live
		}
	}
	return attachments
}

// endAttachments calls onLost of each attachment, then ends it.
func (p *TunnelPublisher) endAttachments(attachments map[string]*connAlloc) {
	for id, rec := range attachments {
		rec.lost()
		p.end(id, rec)
	}
}

// end stops the live use of id and starts the delete of its Tunnel. With only
// set, it does nothing when another allocation uses id now.
func (p *TunnelPublisher) end(id string, only *connAlloc) {
	p.mu.Lock()
	st := p.tunnels[id]
	if st == nil || st.live == nil || (only != nil && st.live != only) {
		p.mu.Unlock()
		return
	}
	rec := st.live
	st.live = nil
	st.retryAt = time.Time{}
	written := st.written == rec
	if written {
		st.markPending(time.Now())
	} else {
		p.release(rec)
	}
	if st.written == nil {
		delete(p.tunnels, id)
	}
	p.mu.Unlock()

	if written {
		metrics.TunnelCleanupPending.Inc()
		p.wakeWorker()
	}
}

// state returns the Tunnel state for id, creating it on first use. The caller
// must hold mu.
func (p *TunnelPublisher) state(id string) *tunnelState {
	st := p.tunnels[id]
	if st == nil {
		st = &tunnelState{}
		p.tunnels[id] = st
	}
	return st
}

// release returns an attachment's /96 to its pool. The caller holds mu, or
// owns rec alone.
func (p *TunnelPublisher) release(rec *connAlloc) {
	if rec.alloc == nil {
		return // A stale Tunnel holds nothing.
	}
	p.slots.Release(rec.alloc, rec.v6, netip.Prefix{})
}

// newTunnel builds the Tunnel object with addresses and routes in status. It
// is not patched after create.
func (p *TunnelPublisher) newTunnel(id, networkName string, slot ipalloc.Slot, info TunnelInfo) *vpcv1alpha1.Tunnel {
	return &vpcv1alpha1.Tunnel{
		ObjectMeta: metav1.ObjectMeta{
			Name:   id,
			Labels: p.tunnelLabels(info, networkName, slot),
		},
		Spec: vpcv1alpha1.TunnelSpec{
			NetworkRef: vpcv1alpha1.VPCNetworkRef{Name: networkName},
			RelayRef:   vpcv1alpha1.RelayRef{Name: p.relayName},
		},
		Status: vpcv1alpha1.TunnelStatus{
			Addresses:        info.Addresses,
			AdvertisedRoutes: prefixesToStrings(info.Routes),
		},
	}
}

// createTunnel creates want and then writes its status. A Tunnel of an older
// attachment is deleted, and the next attempt creates want.
func (p *TunnelPublisher) createTunnel(ctx context.Context, want *vpcv1alpha1.Tunnel) error {
	t := want.DeepCopy()
	if err := p.client.Create(ctx, t); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return err
		}
		if err := p.client.Get(ctx, client.ObjectKeyFromObject(want), t); err != nil {
			return err
		}
		if !sameAttachment(t, want) {
			if err := p.client.Delete(ctx, t); client.IgnoreNotFound(err) != nil {
				return err
			}
			return fmt.Errorf("tunnel %s of an older attachment was still present", want.Name)
		}
	}
	t.Status = *want.Status.DeepCopy()
	return p.client.Status().Update(ctx, t)
}

// sameAttachment reports whether two Tunnels describe one attachment: the
// same relay, slot and slot generation.
func sameAttachment(a, b *vpcv1alpha1.Tunnel) bool {
	for _, k := range []string{LabelRelay, ipalloc.LabelSlot, ipalloc.LabelSlotGeneration} {
		if a.Labels[k] != b.Labels[k] {
			return false
		}
	}
	return true
}

// tunnelLabels merges the agent labels with the identity labels of the relay.
// An agent name that is not a valid label value goes through labelValue.
func (p *TunnelPublisher) tunnelLabels(info TunnelInfo, networkName string, slot ipalloc.Slot) map[string]string {
	labels := make(map[string]string, len(info.Labels)+6)
	for k, v := range info.Labels {
		labels[k] = v
	}
	labels[vpcv1alpha1.LabelNetwork] = networkName
	labels[vpcv1alpha1.LabelTunnelName] = labelValue(info.Name)
	labels[LabelRelay] = p.relayName
	labels[ipalloc.LabelSlot] = ipalloc.SlotLabelValue(slot)
	labels[ipalloc.LabelSlotGeneration] = strconv.FormatUint(slot.Generation, 10)
	return labels
}

// labelValue makes a valid label value from an agent string. A long value is
// cut to 32 chars; a value with bad characters becomes a hash.
func labelValue(v string) string {
	if len(validation.IsValidLabelValue(v)) == 0 {
		return v
	}
	if len(v) > validation.LabelValueMaxLength {
		if t := v[:32]; len(validation.IsValidLabelValue(t)) == 0 {
			return t
		}
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])[:32]
}

// errDeletePending means the Tunnel still exists after Delete, usually because
// its finalizers have not run yet.
var errDeletePending = errors.New("tunnel deletion is still pending")

// deleteTunnel deletes the attachment's Tunnel object, tolerating a concurrent
// delete (orphan GC or drain may race the release).
func (p *TunnelPublisher) deleteTunnel(ctx context.Context, id string) error {
	t := &vpcv1alpha1.Tunnel{ObjectMeta: metav1.ObjectMeta{Name: id}}
	if err := p.client.Delete(ctx, t); err != nil {
		return client.IgnoreNotFound(err)
	}
	var remaining vpcv1alpha1.Tunnel
	if err := p.client.Get(ctx, client.ObjectKey{Name: id}, &remaining); err != nil {
		return client.IgnoreNotFound(err)
	}
	return errDeletePending
}

// syncTunnel makes one apiserver attempt for a Tunnel: delete for an ended
// attachment, else create when create is true.
func (p *TunnelPublisher) syncTunnel(ctx context.Context, id string, create bool) error {
	p.mu.Lock()
	st := p.tunnels[id]
	if st == nil || st.busy {
		p.mu.Unlock()
		return nil
	}
	var rec *connAlloc
	switch {
	case st.needsDelete():
		rec = st.written
	case create && st.needsCreate() && p.slots.Contains(st.live.alloc):
		// Recorded before the call: a create that fails can still exist.
		rec = st.live
		st.written = rec
	default:
		p.mu.Unlock()
		return nil
	}
	write := rec == st.live
	st.busy = true
	p.mu.Unlock()

	var err error
	if write {
		err = p.createTunnel(ctx, rec.tunnel)
	} else {
		err = p.deleteTunnel(ctx, id)
	}

	p.mu.Lock()
	st.busy = false
	if err != nil {
		st.attempts++
		st.retryAt = time.Now().Add(syncRetryDelay(st.attempts))
		p.mu.Unlock()
		if !write {
			metrics.TunnelCleanupRetries.Inc()
		}
		return err
	}
	if st.attempts > 0 {
		// The apiserver answers again, so the other writes that wait for a retry go now.
		if n := p.clearRetries(st); n > 0 {
			// This runs after the return paths below release mu.
			defer func() {
				slog.Info("Retrying waiting Tunnel writes after a write succeeded", slog.Int("retried", n))
				p.wakeWorker()
			}()
		}
	}
	st.attempts = 0
	st.retryAt = time.Time{}
	if write {
		rec.published = true
		if !st.needsDelete() && !st.needsCreate() {
			st.pendingSince = time.Time{}
		}
		p.mu.Unlock()
		slog.Debug("Published Tunnel", slog.String("tunnel", id))
		return nil
	}
	st.written = nil
	p.release(rec)
	if st.live == nil {
		delete(p.tunnels, id)
	} else if !st.needsCreate() {
		st.pendingSince = time.Time{}
	}
	p.mu.Unlock()

	metrics.TunnelCleanupPending.Dec()
	// A new attachment with this ID can publish now.
	p.wakeWorker()
	return nil
}

// clearRetries makes the other idle retries due now and returns their count. It
// keeps attempts, so a write that fails again waits longer. The caller holds mu.
func (p *TunnelPublisher) clearRetries(except *tunnelState) int {
	n := 0
	for _, st := range p.tunnels {
		if st == except || st.busy || st.retryAt.IsZero() {
			continue
		}
		st.retryAt = time.Time{}
		n++
	}
	return n
}

func syncRetryDelay(attempt int) time.Duration {
	d := time.Second
	for i := 1; i < attempt && d < syncRetryCap; i++ {
		d *= 2
	}
	if d > syncRetryCap {
		return syncRetryCap
	}
	return d
}

func (p *TunnelPublisher) wakeWorker() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// run writes Tunnel changes until ctx ends. It returns after the writes in
// flight end.
func (p *TunnelPublisher) run(ctx context.Context) {
	defer close(p.workerDone)
	var syncs sync.WaitGroup
	defer syncs.Wait()
	ticker := time.NewTicker(syncScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-ticker.C:
		}
		p.syncDue(ctx, true, &syncs)
	}
}

// syncDue starts one attempt for each due Tunnel, at most syncParallelism at a
// time, and reports the write backlog. Creates are skipped when create is false.
func (p *TunnelPublisher) syncDue(ctx context.Context, create bool, syncs *sync.WaitGroup) {
	now := time.Now()
	p.mu.Lock()
	create = create && !p.holdCreates
	ids := make([]string, 0)
	creates := 0
	var oldest time.Time
	for id, st := range p.tunnels {
		needsCreate := st.needsCreate()
		if !st.needsDelete() && !needsCreate {
			st.pendingSince = time.Time{}
			continue
		}
		if needsCreate {
			creates++
		}
		st.markPending(now)
		if oldest.IsZero() || st.pendingSince.Before(oldest) {
			oldest = st.pendingSince
		}
		if st.busy || st.retryAt.After(now) {
			continue
		}
		if st.needsDelete() || (create && needsCreate) {
			ids = append(ids, id)
		}
	}
	p.mu.Unlock()
	metrics.SetTunnelBacklog(p, creates, oldest)

	for _, id := range ids {
		select {
		case p.syncSlots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		syncs.Add(1)
		go func() {
			defer func() {
				<-p.syncSlots
				syncs.Done()
			}()
			opCtx, cancel := context.WithTimeout(ctx, syncTimeout)
			defer cancel()
			switch err := p.syncTunnel(opCtx, id, create); {
			case err == nil || ctx.Err() != nil:
			case errors.Is(err, errDeletePending):
				slog.Debug("Tunnel delete waits for finalizers; retrying", slog.String("tunnel", id))
			default:
				slog.Warn("Failed to write Tunnel; retrying",
					append([]any{slog.String("tunnel", id)}, apilog.WriteErrorAttrs(err)...)...)
			}
		}()
	}
}

func sameSlotGeneration(a, b ipalloc.Slot) bool {
	return a.Network == b.Network && a.ID == b.ID && a.Generation == b.Generation
}

// ReleaseAll ends all attachments, stops the worker, returns all slots, then
// deletes the pending Tunnels.
func (p *TunnelPublisher) ReleaseAll(ctx context.Context) error {
	p.mu.Lock()
	p.stopped = true
	attachments := p.liveAttachments(func(*connAlloc) bool { return true })
	p.mu.Unlock()
	p.endAttachments(attachments)
	p.stopOnce.Do(p.stopWorker)
	select {
	case <-p.workerDone:
	case <-ctx.Done():
	}
	defer metrics.DeleteTunnelBacklog(p)
	err := p.slots.ReleaseAll(ctx)
	// A dead ctx would fail every pending delete at once; leave them.
	if ctx.Err() != nil || !p.hasPendingDeletes() {
		return err
	}
	delErr := p.deleteAllTunnels(ctx)
	if delErr == nil {
		p.mu.Lock()
		for id, st := range p.tunnels {
			if st.needsDelete() {
				p.release(st.written)
				st.written = nil
				metrics.TunnelCleanupPending.Dec()
			}
			if st.live == nil {
				delete(p.tunnels, id)
			}
		}
		p.mu.Unlock()
		return err
	}
	slog.Debug("Bulk Tunnel delete failed; deleting one at a time", slog.Any("error", delErr))
	p.mu.Lock()
	for _, st := range p.tunnels {
		st.retryAt = time.Time{}
	}
	p.mu.Unlock()
	var syncs sync.WaitGroup
	p.syncDue(ctx, false, &syncs)
	syncs.Wait()
	return err
}

func (p *TunnelPublisher) hasPendingDeletes() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, st := range p.tunnels {
		if st.needsDelete() {
			return true
		}
	}
	return false
}

// deleteAllTunnels deletes every Tunnel of this relay in one request.
func (p *TunnelPublisher) deleteAllTunnels(ctx context.Context) error {
	return p.client.DeleteAllOf(ctx, &vpcv1alpha1.Tunnel{}, client.MatchingLabels{LabelRelay: p.relayName})
}

// Resync deletes this relay's Tunnels that no attachment uses and creates the
// missing ones. Call it at boot and when the apiserver is back.
func (p *TunnelPublisher) Resync(ctx context.Context) error {
	p.resyncMu.Lock()
	defer p.resyncMu.Unlock()
	p.mu.Lock()
	idle := len(p.tunnels) == 0
	p.holdCreates = idle
	p.mu.Unlock()
	if idle {
		// No attachment here has a Tunnel, so all of this relay's Tunnels go.
		err := p.deleteAllTunnels(ctx)
		p.mu.Lock()
		p.holdCreates = false
		p.mu.Unlock()
		p.wakeWorker()
		if err == nil {
			return nil
		}
		slog.Debug("Bulk Tunnel delete failed; listing Tunnels", slog.Any("error", err))
	}

	var list vpcv1alpha1.TunnelList
	if err := p.client.List(ctx, &list, client.MatchingLabels{LabelRelay: p.relayName}); err != nil {
		return fmt.Errorf("failed to list Tunnels: %w", err)
	}
	present := make(map[string]bool, len(list.Items))
	now := time.Now()
	stale := 0
	p.mu.Lock()
	for i := range list.Items {
		id := list.Items[i].Name
		present[id] = true
		if p.tunnels[id] == nil {
			p.tunnels[id] = &tunnelState{written: staleAlloc(), pendingSince: now}
			stale++
		}
	}
	missing, retried := 0, 0
	for id, st := range p.tunnels {
		if st.busy {
			continue
		}
		// A create in flight can be missing from the list.
		if st.live != nil && st.live.published && !present[id] {
			st.live.published = false
			st.markPending(now)
			missing++
		}
		// The apiserver answers again, so the writes that wait for a retry go now.
		if !st.retryAt.IsZero() {
			st.retryAt, st.attempts = time.Time{}, 0
			retried++
		}
	}
	p.mu.Unlock()
	metrics.TunnelCleanupPending.Add(float64(stale))
	if stale > 0 || missing > 0 || retried > 0 {
		slog.Info("Syncing Tunnels with the apiserver",
			slog.Int("stale", stale), slog.Int("missing", missing), slog.Int("retried", retried))
		p.wakeWorker()
	}
	return nil
}

// prefixesToStrings renders a slice of prefixes as CIDR strings, returning nil
// for an empty slice so the Tunnel status omits the field.
func prefixesToStrings(prefixes []netip.Prefix) []string {
	if len(prefixes) == 0 {
		return nil
	}
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out
}
