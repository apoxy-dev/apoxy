package controllers

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/ipalloc"
	tunnet "github.com/apoxy-dev/apoxy/pkg/tunnel/net"
)

// testNetwork is the NetworkID of the network "corp" that newPublisher resolves.
var testNetwork = tunnet.NetworkID{0x00, 0x00, 0x01}

func publisherScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, vpcv1alpha1.Install(s))
	return s
}

// newPublisher builds a TunnelPublisher over a fake client + local leaser and
// resolves one network ("corp").
func newPublisher(t *testing.T) (*TunnelPublisher, client.Client, tunnet.NetworkID) {
	t.Helper()
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
		Build()
	p, netID := newPublisherWithClient(t, c)
	return p, c, netID
}

// newPublisherWithClient builds a TunnelPublisher over c + a local leaser and
// resolves one network ("corp").
func newPublisherWithClient(t *testing.T, c client.Client) (*TunnelPublisher, tunnet.NetworkID) {
	t.Helper()
	p := NewTunnelPublisher(c, "relay-0", ipalloc.NewLocalSlotLeaser())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		p.ReleaseAll(ctx)
	})
	p.SetNetworkID("corp", testNetwork)
	return p, testNetwork
}

// attach gives attachment id a /96 in "corp" and queues its Tunnel with the
// agent name name. It returns the /96.
func attach(t *testing.T, p *TunnelPublisher, id, name string) netip.Prefix {
	t.Helper()
	v6, err := p.AssignAddress(context.Background(), id, testNetwork, nil)
	require.NoError(t, err)
	p.PublishAddress(id, TunnelInfo{Name: name, Addresses: []string{v6.String()}})
	return v6
}

// settle waits until the publisher has no Tunnel work left.
func settle(t *testing.T, p *TunnelPublisher) {
	t.Helper()
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, st := range p.tunnels {
			if st.busy || st.needsDelete() || st.needsCreate() {
				return false
			}
		}
		return true
	}, 5*time.Second, 5*time.Millisecond, "Tunnel writes did not settle")
}

// retryNow makes every pending Tunnel write due and wakes the worker.
func retryNow(p *TunnelPublisher) {
	p.mu.Lock()
	for _, st := range p.tunnels {
		st.retryAt = time.Time{}
	}
	p.mu.Unlock()
	p.wakeWorker()
}

// tunnelExists reports whether the Tunnel named name is in the apiserver.
func tunnelExists(t *testing.T, c client.Client, name string) bool {
	t.Helper()
	err := c.Get(context.Background(), client.ObjectKey{Name: name}, &vpcv1alpha1.Tunnel{})
	if apierrors.IsNotFound(err) {
		return false
	}
	require.NoError(t, err)
	return true
}

// TestTunnelPublisherSlotLossEndsExactGeneration: a lost slot ends only the
// attachments of that slot generation, and gives no more addresses.
func TestTunnelPublisherSlotLossEndsExactGeneration(t *testing.T) {
	ctx := context.Background()
	p, _, netID := newPublisher(t)

	lost, otherLost := 0, 0
	first, err := p.AssignAddress(ctx, "att-slot-a", netID, func() { lost++ })
	require.NoError(t, err)
	p.mu.Lock()
	lostSlot := p.tunnels["att-slot-a"].live.slot
	newGeneration := lostSlot
	newGeneration.Generation++
	p.tunnels["att-slot-new-generation"] = &tunnelState{live: &connAlloc{slot: newGeneration, lost: func() { otherLost++ }}}
	p.mu.Unlock()
	p.InvalidateSlot(lostSlot)
	require.Equal(t, 1, lost, "the attachment of the lost slot did not end")
	require.Zero(t, otherLost, "an attachment of another slot generation ended")
	// Read the state under the lock and assert after it: a failed assert with
	// the lock held stops the cleanup, which also takes the lock.
	p.mu.Lock()
	lostTunnel := p.tunnels["att-slot-a"]
	newTunnel := p.tunnels["att-slot-new-generation"]
	newLive := newTunnel != nil && newTunnel.live != nil
	p.mu.Unlock()
	require.Nil(t, lostTunnel, "the attachment of the lost slot is still live")
	require.True(t, newLive, "the attachment of the new slot generation is not live")

	second, err := p.AssignAddress(ctx, "att-slot-b", netID, nil)
	require.NoError(t, err)
	firstSlot, _, ok := ipalloc.SlotOf(first)
	require.True(t, ok)
	secondSlot, _, ok := ipalloc.SlotOf(second)
	require.True(t, ok)
	require.NotEqual(t, firstSlot.ID, secondSlot.ID, "lost slot accepted a new allocation")
}

// TestTunnelPublisherReattachDoesNotWaitForCleanup: an attachment with the ID
// of an ended one gets a new /96 at once; its Tunnel waits for the old delete.
func TestTunnelPublisherReattachDoesNotWaitForCleanup(t *testing.T) {
	ctx := context.Background()
	deleteStarted := make(chan struct{})
	allowDelete := make(chan struct{})
	var blockDelete atomic.Bool
	blockDelete.Store(true)
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if blockDelete.CompareAndSwap(true, false) {
					close(deleteStarted)
					<-allowDelete
				}
				return c.Delete(ctx, obj, opts...)
			},
		}).
		Build()
	p, _ := newPublisherWithClient(t, c)

	const id = "att-reused"
	oldV6 := attach(t, p, id, "agent-old")
	settle(t, p)
	p.ReleaseAddress(id)
	<-deleteStarted

	newV6 := attach(t, p, id, "agent-new")
	require.NotEqual(t, oldV6, newV6, "quarantined /96 was reused before the old Tunnel was deleted")

	var tunnel vpcv1alpha1.Tunnel
	require.NoError(t, c.Get(ctx, client.ObjectKey{Name: id}, &tunnel))
	require.Equal(t, "agent-old", tunnel.Labels[vpcv1alpha1.LabelTunnelName], "new Tunnel written before the old one was deleted")

	close(allowDelete)
	settle(t, p)
	require.NoError(t, c.Get(ctx, client.ObjectKey{Name: id}, &tunnel))
	require.Equal(t, "agent-new", tunnel.Labels[vpcv1alpha1.LabelTunnelName])
	require.Equal(t, []string{newV6.String()}, tunnel.Status.Addresses)

	// The old /96 went back after its Tunnel was deleted.
	next := attach(t, p, "att-next", "agent-next")
	require.Equal(t, oldV6, next, "old /96 was not released after the delete")
}

// TestTunnelPublisherQuarantinesUntilTunnelIsGone: an allocation stays out of
// the pool until a retry confirms its Tunnel is gone.
func TestTunnelPublisherQuarantinesUntilTunnelIsGone(t *testing.T) {
	ctx := context.Background()

	setFinalizer := func(t *testing.T, c client.Client, name string, finalizers []string) {
		var tunnel vpcv1alpha1.Tunnel
		require.NoError(t, c.Get(ctx, client.ObjectKey{Name: name}, &tunnel))
		tunnel.Finalizers = finalizers
		require.NoError(t, c.Update(ctx, &tunnel))
	}
	cases := []struct {
		name string
		hold func(t *testing.T, c client.Client, failing *atomic.Bool, name string)
		free func(t *testing.T, c client.Client, failing *atomic.Bool, name string)
	}{
		{
			name: "delete fails",
			hold: func(_ *testing.T, _ client.Client, failing *atomic.Bool, _ string) { failing.Store(true) },
			free: func(_ *testing.T, _ client.Client, failing *atomic.Bool, _ string) { failing.Store(false) },
		},
		{
			name: "finalizer keeps the Tunnel",
			hold: func(t *testing.T, c client.Client, _ *atomic.Bool, name string) {
				setFinalizer(t, c, name, []string{"test.apoxy.dev/hold"})
			},
			free: func(t *testing.T, c client.Client, _ *atomic.Bool, name string) {
				setFinalizer(t, c, name, nil)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var failing atomic.Bool
			c := fake.NewClientBuilder().
				WithScheme(publisherScheme(t)).
				WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						if failing.Load() {
							return fmt.Errorf("apiserver unavailable")
						}
						return c.Delete(ctx, obj, opts...)
					},
				}).
				Build()
			p, _ := newPublisherWithClient(t, c)

			const id = "att-d"
			first := attach(t, p, id, "agent-d")
			settle(t, p)

			tc.hold(t, c, &failing, id)
			p.ReleaseAddress(id)
			require.Eventually(t, func() bool {
				p.mu.Lock()
				defer p.mu.Unlock()
				st := p.tunnels[id]
				return st != nil && st.attempts > 0
			}, 2*time.Second, 10*time.Millisecond, "failed delete was not kept for retry")

			next := attach(t, p, "att-e", "agent-e")
			require.NotEqual(t, first, next, "address reused before the Tunnel was gone")

			tc.free(t, c, &failing, id)
			retryNow(p)
			settle(t, p)
			require.False(t, tunnelExists(t, c, id))

			reused := attach(t, p, "att-f", "agent-f")
			require.Equal(t, first, reused, "address stayed quarantined after the Tunnel was gone")
		})
	}
}

func TestTunnelPublisherAssignAddressUnresolvedNetwork(t *testing.T) {
	ctx := context.Background()
	p, _, _ := newPublisher(t)

	_, err := p.AssignAddress(ctx, "att-x", tunnet.NetworkID{0x00, 0x00, 0x09}, nil)
	require.Error(t, err, "an attachment to an unprovisioned network got an address")
	p.mu.Lock()
	n := len(p.tunnels)
	p.mu.Unlock()
	require.Zero(t, n, "state was recorded when the network is unresolved")
}

func TestTunnelPublisherReleaseAddressUnknownID(t *testing.T) {
	p, _, _ := newPublisher(t)
	// No allocation record and no Tunnel object: the release is a safe no-op.
	p.ReleaseAddress("att-z")
	p.mu.Lock()
	tunnelsLeft := len(p.tunnels)
	p.mu.Unlock()
	require.Zero(t, tunnelsLeft)
}

// TestTunnelPublisherAttachesWhileAPIServerIsDown: attachments get addresses
// with every Tunnel call failing, and the Tunnel is written when the apiserver is back.
func TestTunnelPublisherAttachesWhileAPIServerIsDown(t *testing.T) {
	ctx := context.Background()
	var down atomic.Bool
	down.Store(true)
	unavailable := apierrors.NewServiceUnavailable("project apiserver is down")
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if down.Load() {
					return unavailable
				}
				return c.Create(ctx, obj, opts...)
			},
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if down.Load() {
					return unavailable
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()
	p, _ := newPublisherWithClient(t, c)

	const id = "att-offline"
	v6 := attach(t, p, id, "agent-offline")
	// The address comes at once, also while the apiserver is down.
	require.True(t, v6.Addr().Is6() && v6.Bits() == 96 && tunnet.NetworkPrefix(testNetwork).Contains(v6.Addr()),
		"address = %s, want a /96 of the network", v6)
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.tunnels[id].attempts > 0
	}, 2*time.Second, 10*time.Millisecond, "the Tunnel write was not tried")

	down.Store(false)
	retryNow(p)
	settle(t, p)
	var got vpcv1alpha1.Tunnel
	require.NoError(t, c.Get(ctx, client.ObjectKey{Name: id}, &got))
	require.Equal(t, []string{v6.String()}, got.Status.Addresses)
}

// TestTunnelPublisherRecoveredWriteRetriesOthers: when a write that failed
// succeeds, the other writes that wait for a retry go at once.
func TestTunnelPublisherRecoveredWriteRetriesOthers(t *testing.T) {
	cases := []struct {
		name string
		// published: att-a has a Tunnel before the outage, and its delete recovers.
		published bool
		// firstTry: att-a attaches after the others fail, and its writes do not fail.
		firstTry    bool
		wantRetried bool
	}{
		{name: "create succeeds after failures", wantRetried: true},
		{name: "delete succeeds after failures", published: true, wantRetried: true},
		{name: "first write succeeds", firstTry: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const idA = "att-a"
			var down atomic.Bool
			fail := func(name string) error {
				if down.Load() && !(tc.firstTry && name == idA) {
					return apierrors.NewServiceUnavailable("apiserver is down")
				}
				return nil
			}
			c := fake.NewClientBuilder().
				WithScheme(publisherScheme(t)).
				WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
						if err := fail(obj.GetName()); err != nil {
							return err
						}
						return c.Create(ctx, obj, opts...)
					},
					Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						if err := fail(obj.GetName()); err != nil {
							return err
						}
						return c.Delete(ctx, obj, opts...)
					},
				}).
				Build()
			p, _ := newPublisherWithClient(t, c)
			others := []string{"att-b", "att-c"}

			// held is after the test ends, so no write retries on its own delay.
			held := time.Now().Add(time.Hour)
			hold := func(id string) {
				require.Eventuallyf(t, func() bool {
					p.mu.Lock()
					defer p.mu.Unlock()
					st := p.tunnels[id]
					if st == nil || st.busy || st.attempts < 1 {
						return false
					}
					st.retryAt = held
					return true
				}, 5*time.Second, 5*time.Millisecond, "the write of %s did not fail", id)
			}
			retry := func(id string) (int, time.Time) {
				p.mu.Lock()
				defer p.mu.Unlock()
				st := p.tunnels[id]
				return st.attempts, st.retryAt
			}

			if tc.published {
				attach(t, p, idA, "agent-a")
				settle(t, p)
			}
			down.Store(true)
			switch {
			case tc.published:
				p.ReleaseAddress(idA)
				hold(idA)
			case !tc.firstTry:
				attach(t, p, idA, "agent-a")
				hold(idA)
			}
			for _, id := range others {
				attach(t, p, id, id)
				hold(id)
			}
			for _, id := range others {
				attempts, _ := retry(id)
				require.Equalf(t, 1, attempts, "%s retried on its own delay before %s wrote", id, idA)
			}

			if tc.firstTry {
				attach(t, p, idA, "agent-a")
			} else {
				down.Store(false)
				p.mu.Lock()
				p.tunnels[idA].retryAt = time.Time{}
				p.mu.Unlock()
				p.wakeWorker()
			}

			if tc.wantRetried {
				require.Eventually(t, func() bool {
					return tunnelExists(t, c, "att-b") && tunnelExists(t, c, "att-c")
				}, time.Second, 5*time.Millisecond, "the waiting writes did not go after the write of att-a succeeded")
				require.Equal(t, !tc.published, tunnelExists(t, c, idA))
				return
			}
			require.Eventually(t, func() bool {
				p.mu.Lock()
				defer p.mu.Unlock()
				st := p.tunnels[idA]
				return st != nil && st.live != nil && st.live.published
			}, 5*time.Second, 5*time.Millisecond, "the first write of att-a did not succeed")
			for _, id := range others {
				attempts, retryAt := retry(id)
				require.Equalf(t, 1, attempts, "%s was retried", id)
				require.Truef(t, retryAt.Equal(held), "a first write cleared the retry of %s", id)
			}
		})
	}
}

// TestTunnelPublisherReleaseBeforeWrite: the /96 of an attachment released
// before its Tunnel write goes back at once with no apiserver call.
func TestTunnelPublisherReleaseBeforeWrite(t *testing.T) {
	var calls atomic.Int32
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				calls.Add(1)
				return c.Create(ctx, obj, opts...)
			},
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				calls.Add(1)
				return c.Delete(ctx, obj, opts...)
			},
		}).
		Build()
	p, _ := newPublisherWithClient(t, c)
	// Hold the worker so the release comes before any write.
	p.stopWorker()
	<-p.workerDone

	first := attach(t, p, "att-brief", "agent-brief")
	p.ReleaseAddress("att-brief")

	p.mu.Lock()
	tunnelsLeft := len(p.tunnels)
	p.mu.Unlock()
	require.Zero(t, tunnelsLeft)
	next := attach(t, p, "att-next", "agent-next")
	require.Equal(t, first, next, "the /96 was not released at once")
	require.Zero(t, calls.Load(), "a Tunnel call was made for an attachment that was never written")
}

// TestTunnelPublisherCreateFindsExistingTunnel covers a create that finds a
// Tunnel with the same name.
func TestTunnelPublisherCreateFindsExistingTunnel(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		// labels of the Tunnel present before the attachment; nil means an earlier
		// create of this same attachment reached the apiserver.
		labels map[string]string
	}{
		{name: "earlier attempt of the same attachment"},
		{
			name: "Tunnel of an older attachment",
			labels: map[string]string{
				LabelRelay:                  "relay-0",
				ipalloc.LabelSlot:           "000001-0100",
				ipalloc.LabelSlotGeneration: "7",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lostReply atomic.Bool
			lostReply.Store(tc.labels == nil)
			c := fake.NewClientBuilder().
				WithScheme(publisherScheme(t)).
				WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
						if err := c.Create(ctx, obj, opts...); err != nil {
							return err
						}
						if lostReply.CompareAndSwap(true, false) {
							return context.DeadlineExceeded
						}
						return nil
					},
				}).
				Build()
			const id = "att-existing"
			if tc.labels != nil {
				require.NoError(t, c.Create(ctx, &vpcv1alpha1.Tunnel{
					ObjectMeta: metav1.ObjectMeta{Name: id, Labels: tc.labels},
				}))
			}
			p, _ := newPublisherWithClient(t, c)

			attach(t, p, id, "agent-new")
			require.Eventually(t, func() bool {
				var got vpcv1alpha1.Tunnel
				if err := c.Get(ctx, client.ObjectKey{Name: id}, &got); err != nil {
					retryNow(p)
					return false
				}
				if got.Labels[vpcv1alpha1.LabelTunnelName] != "agent-new" || len(got.Status.Addresses) == 0 {
					retryNow(p)
					return false
				}
				return true
			}, 5*time.Second, 10*time.Millisecond, "Tunnel of the new attachment was not written")
		})
	}
}

// TestTunnelPublisherReleaseAll covers shutdown: slots go back, the Tunnel of
// a released attachment is deleted, and a Tunnel not yet written is not created.
func TestTunnelPublisherReleaseAll(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
		Build()
	leaser := &countingLeaser{inner: ipalloc.NewLocalSlotLeaser()}
	p := NewTunnelPublisher(c, "relay-0", leaser)
	p.SetNetworkID("corp", testNetwork)

	const released, unwritten = "att-released", "att-unwritten"
	attach(t, p, released, "agent-released")
	settle(t, p)
	// Hold the worker so the delete is left for ReleaseAll.
	p.stopWorker()
	<-p.workerDone
	p.ReleaseAddress(released)

	lost := 0
	_, err := p.AssignAddress(ctx, unwritten, testNetwork, func() { lost++ })
	require.NoError(t, err)
	p.PublishAddress(unwritten, TunnelInfo{Name: "agent-unwritten"})

	releaseCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	require.NoError(t, p.ReleaseAll(releaseCtx))

	require.False(t, tunnelExists(t, c, released), "Tunnel of the released attachment was not deleted")
	require.False(t, tunnelExists(t, c, unwritten), "Tunnel was created after ReleaseAll")
	require.Equal(t, 1, lost, "onLost of the live attachment did not run")
	require.Equal(t, leaser.leaseCount(), leaser.releaseCount(), "a leased slot was not released")
	_, _, _, err = p.slots.Allocate(ctx, testNetwork)
	require.ErrorIs(t, err, errAllocatorClosed)
}

// TestLabelValue: valid values pass, long clean values are cut to 32 chars, and
// other bad values are hashed.
func TestLabelValue(t *testing.T) {
	fullHex := "bf3df5c6a1e2d3c4b5a6978877665544bf3df5c6a1e2d3c4b5a6978877665544" // 64 hex, like a CRI container ID
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "valid passes through", in: "abc-123", want: "abc-123"},
		{name: "empty passes through", in: "", want: ""},
		{name: "over-long clean value truncates to the producer prefix", in: fullHex, want: fullHex[:32]},
		{name: "invalid characters hash", in: "not/a/label!", want: labelValue("not/a/label!")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := labelValue(tc.in)
			require.Equal(t, tc.want, got)
			require.LessOrEqual(t, len(got), 63)
		})
	}
	// The hashed form is stable and distinct from the input.
	h := labelValue("not/a/label!")
	require.Equal(t, h, labelValue("not/a/label!"))
	require.Len(t, h, 32)
	require.NotContains(t, h, "/")
}

// TestTunnelPublisherSlowWriteDoesNotDelayOthers: a hung create does not hold
// back other attachments, and its ID gets no second write.
func TestTunnelPublisherSlowWriteDoesNotDelayOthers(t *testing.T) {
	slowStarted := make(chan struct{})
	release := make(chan struct{})
	var slowCreates atomic.Int32
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if obj.GetName() == "att-slow" {
					if slowCreates.Add(1) == 1 {
						close(slowStarted)
					}
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return c.Create(ctx, obj, opts...)
			},
		}).
		Build()
	p, _ := newPublisherWithClient(t, c)

	attach(t, p, "att-slow", "agent-slow")
	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("slow create did not start")
	}

	fast := make([]string, 2*syncParallelism)
	for i := range fast {
		fast[i] = fmt.Sprintf("att-fast-%d", i)
		attach(t, p, fast[i], "agent-fast")
	}
	require.Eventually(t, func() bool {
		for _, id := range fast {
			if !tunnelExists(t, c, id) {
				return false
			}
		}
		return true
		// The slow create stays blocked for syncTimeout, which is longer than this wait.
	}, 5*time.Second, 5*time.Millisecond, "a slow create held back the other Tunnels")

	retryNow(p)
	require.Never(t, func() bool { return slowCreates.Load() > 1 }, 200*time.Millisecond, 10*time.Millisecond,
		"a second write started for an ID with a write in flight")
	require.False(t, tunnelExists(t, c, "att-slow"))

	close(release)
	settle(t, p)
	require.True(t, tunnelExists(t, c, "att-slow"))
	require.EqualValues(t, 1, slowCreates.Load())
}

// TestTunnelPublisherLimitsWritesInFlight covers the write limit: with every
// create blocked, no more than syncParallelism run at once.
func TestTunnelPublisherLimitsWritesInFlight(t *testing.T) {
	release := make(chan struct{})
	var inFlight, maxInFlight atomic.Int32
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				n := inFlight.Add(1)
				defer inFlight.Add(-1)
				for m := maxInFlight.Load(); n > m && !maxInFlight.CompareAndSwap(m, n); m = maxInFlight.Load() {
				}
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
				return c.Create(ctx, obj, opts...)
			},
		}).
		Build()
	p, _ := newPublisherWithClient(t, c)

	ids := make([]string, syncParallelism+4)
	for i := range ids {
		ids[i] = fmt.Sprintf("att-%d", i)
		attach(t, p, ids[i], "agent")
	}
	require.Eventually(t, func() bool { return inFlight.Load() == syncParallelism },
		2*time.Second, 5*time.Millisecond, "writes did not reach the limit")
	require.Never(t, func() bool { return maxInFlight.Load() > syncParallelism },
		200*time.Millisecond, 10*time.Millisecond, "more writes than the limit ran at once")

	close(release)
	settle(t, p)
	for _, id := range ids {
		require.True(t, tunnelExists(t, c, id), "Tunnel %s was not written", id)
	}
}

// TestTunnelPublisherAssignAddress: attachments get one /96 each from the held
// slots, with no apiserver call and no /32.
func TestTunnelPublisherAssignAddress(t *testing.T) {
	ctx := context.Background()
	c := fake.NewClientBuilder().
		WithScheme(publisherScheme(t)).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
				return apierrors.NewServiceUnavailable("project apiserver is down")
			},
		}).
		Build()
	p, netID := newPublisherWithClient(t, c)

	seen := make(map[netip.Prefix]bool)
	for i := range 3 {
		v6, err := p.AssignAddress(ctx, fmt.Sprintf("att-%d", i), netID, nil)
		require.NoError(t, err)
		require.Equal(t, 96, v6.Bits())
		require.True(t, tunnet.NetworkPrefix(netID).Contains(v6.Addr()), "address %s is not in the network", v6)
		require.False(t, seen[v6], "address %s was given twice", v6)
		seen[v6] = true
	}
	_, err := p.AssignAddress(ctx, "att-0", netID, nil)
	require.Error(t, err, "a live attachment ID got a second address")

	// The attachments hold no /32: the next allocation of the slot gets its first /32.
	v6, v4, alloc, err := p.slots.Allocate(ctx, netID)
	require.NoError(t, err)
	require.Equal(t, byte(0), v4.Addr().As4()[3], "v4 = %s", v4)
	p.slots.Release(alloc, v6, v4)

	// A second release of one /96 must not free another user's /96.
	p.ReleaseAddress("att-0")
	p.ReleaseAddress("att-0")
	again, err := p.AssignAddress(ctx, "att-3", netID, nil)
	require.NoError(t, err)
	require.True(t, seen[again], "a freed /96 was not used again")
	next, err := p.AssignAddress(ctx, "att-4", netID, nil)
	require.NoError(t, err)
	require.NotEqual(t, again, next)
	require.False(t, seen[next], "a /96 in use was given again")
}

// TestTunnelPublisherPublishAddress covers the Tunnel of an attachment: its
// name is the attachment ID, and the relay labels win over the agent labels.
func TestTunnelPublisherPublishAddress(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	longName := "agent." + strings.Repeat("a", 70) + ".example"
	cases := []struct {
		name       string
		info       TunnelInfo
		wantLabels map[string]string
		wantRoutes []string
	}{
		{
			name: "name only",
			info: TunnelInfo{Name: "agent-a", Addresses: []string{"fd61::1/96"}},
		},
		{
			name: "agent labels and routes",
			info: TunnelInfo{
				Name:      "agent-a",
				Labels:    map[string]string{"app": "payments", "tier": "db"},
				Addresses: []string{"fd61::1/96"},
				Routes:    []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("fd00:1::/64")},
			},
			wantLabels: map[string]string{"app": "payments", "tier": "db"},
			wantRoutes: []string{"10.20.0.0/16", "fd00:1::/64"},
		},
		{
			name: "agent labels with relay label keys",
			info: TunnelInfo{
				Name: "agent-a",
				Labels: map[string]string{
					"app":                       "payments",
					LabelRelay:                  "forged-relay",
					vpcv1alpha1.LabelNetwork:    "forged-network",
					vpcv1alpha1.LabelTunnelName: "forged-name",
					ipalloc.LabelSlot:           "ffffff-ffff",
					ipalloc.LabelSlotGeneration: "999",
				},
				Addresses: []string{"fd61::1/96"},
			},
			wantLabels: map[string]string{"app": "payments"},
		},
		{
			name:       "name longer than a label value",
			info:       TunnelInfo{Name: longName, Addresses: []string{"fd61::1/96"}},
			wantLabels: map[string]string{vpcv1alpha1.LabelTunnelName: longName[:32]},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			p, c, netID := newPublisher(t)
			_, err := p.AssignAddress(ctx, id, netID, nil)
			require.NoError(t, err)
			p.PublishAddress(id, tc.info)
			settle(t, p)

			var got vpcv1alpha1.Tunnel
			require.NoError(t, c.Get(ctx, client.ObjectKey{Name: id}, &got))
			require.Equal(t, "corp", got.Spec.NetworkRef.Name)
			require.Equal(t, "relay-0", got.Spec.RelayRef.Name)
			require.Equal(t, tc.info.Addresses, got.Status.Addresses)
			require.Equal(t, tc.wantRoutes, got.Status.AdvertisedRoutes)

			want := map[string]string{
				vpcv1alpha1.LabelNetwork:    "corp",
				vpcv1alpha1.LabelTunnelName: tc.info.Name,
				LabelRelay:                  "relay-0",
				ipalloc.LabelSlot:           "000001-0100",
				ipalloc.LabelSlotGeneration: "1",
			}
			for k, v := range tc.wantLabels {
				want[k] = v
			}
			require.Equal(t, want, got.Labels)
		})
	}
}

// TestTunnelPublisherAttachment runs the steps of each case on one attachment
// and checks its Tunnel, its onLost calls, and its /96 at the end.
func TestTunnelPublisherAttachment(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	cases := []struct {
		name  string
		steps []string
		// wantTunnel is whether the Tunnel is in the apiserver at the end.
		wantTunnel bool
		wantLost   int
		// wantNext is what a new attachment gets at the end: "same" is the /96
		// of the first one, "other" is a different /96, "error" is no address.
		wantNext string
	}{
		{name: "assigned only", steps: []string{"settle"}, wantNext: "other"},
		{name: "published", steps: []string{"publish", "settle"}, wantTunnel: true, wantNext: "other"},
		{name: "published two times", steps: []string{"publish", "settle", "publish", "settle"}, wantTunnel: true, wantNext: "other"},
		{name: "released", steps: []string{"publish", "settle", "release", "settle"}, wantNext: "same"},
		{name: "released two times", steps: []string{"publish", "settle", "release", "release", "settle"}, wantNext: "same"},
		{name: "released before the publish", steps: []string{"release", "publish", "settle"}, wantNext: "same"},
		{
			name:       "published while the apiserver is down",
			steps:      []string{"api down", "publish", "tried", "api up", "settle"},
			wantTunnel: true,
			wantNext:   "other",
		},
		{
			name:     "released before the write worked",
			steps:    []string{"api down", "publish", "tried", "release", "api up", "settle"},
			wantNext: "same",
		},
		{
			name:       "address is held while the delete fails",
			steps:      []string{"publish", "settle", "api down", "release", "tried"},
			wantTunnel: true,
			wantNext:   "other",
		},
		{
			name:       "resync writes a Tunnel that another writer deleted",
			steps:      []string{"publish", "settle", "delete object", "resync", "settle"},
			wantTunnel: true,
			wantNext:   "other",
		},
		{name: "slot lost", steps: []string{"publish", "settle", "lose slot", "lose slot", "settle"}, wantLost: 1, wantNext: "other"},
		{name: "slot lost before the publish", steps: []string{"lose slot", "publish", "settle"}, wantLost: 1, wantNext: "other"},
		{
			name:       "other slot generation lost",
			steps:      []string{"publish", "settle", "lose other generation", "settle"},
			wantTunnel: true,
			wantNext:   "other",
		},
		{name: "released, then slot lost", steps: []string{"publish", "settle", "release", "lose slot", "settle"}, wantNext: "other"},
		{name: "network removed", steps: []string{"publish", "settle", "remove network", "settle"}, wantLost: 1, wantNext: "error"},
		{name: "publisher stopped", steps: []string{"publish", "settle", "stop"}, wantLost: 1, wantNext: "error"},
		{name: "publisher stopped before the publish", steps: []string{"stop", "publish"}, wantLost: 1, wantNext: "error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			var down atomic.Bool
			unavailable := func() error {
				if down.Load() {
					return apierrors.NewServiceUnavailable("project apiserver is down")
				}
				return nil
			}
			// store is the apiserver state. The publisher reaches it through c.
			store := fake.NewClientBuilder().
				WithScheme(publisherScheme(t)).
				WithStatusSubresource(&vpcv1alpha1.Tunnel{}).
				Build()
			c := interceptor.NewClient(store, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if err := unavailable(); err != nil {
						return err
					}
					return c.Create(ctx, obj, opts...)
				},
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if err := unavailable(); err != nil {
						return err
					}
					return c.Delete(ctx, obj, opts...)
				},
			})
			p, netID := newPublisherWithClient(t, c)

			lost := 0
			first, err := p.AssignAddress(ctx, id, netID, func() { lost++ })
			require.NoError(t, err)
			slot, _, ok := ipalloc.SlotOf(first)
			require.True(t, ok)
			slot.Generation = 1
			info := TunnelInfo{Name: "agent-a", Addresses: []string{first.String()}}

			for _, step := range tc.steps {
				switch step {
				case "publish":
					p.PublishAddress(id, info)
				case "release":
					p.ReleaseAddress(id)
				case "settle":
					settle(t, p)
				case "api down":
					down.Store(true)
				case "api up":
					down.Store(false)
					retryNow(p)
				case "tried":
					require.Eventually(t, func() bool {
						p.mu.Lock()
						defer p.mu.Unlock()
						st := p.tunnels[id]
						return st != nil && st.attempts > 0
					}, 2*time.Second, 5*time.Millisecond, "the Tunnel write was not tried")
				case "delete object":
					require.NoError(t, store.Delete(ctx, &vpcv1alpha1.Tunnel{ObjectMeta: metav1.ObjectMeta{Name: id}}))
				case "resync":
					require.NoError(t, p.Resync(ctx))
				case "lose slot":
					p.InvalidateSlot(slot)
				case "lose other generation":
					other := slot
					other.Generation++
					p.InvalidateSlot(other)
				case "remove network":
					p.RemoveNetwork(ctx, "corp")
				case "stop":
					require.NoError(t, p.ReleaseAll(ctx))
				default:
					t.Fatalf("unknown step %q", step)
				}
			}

			require.Equal(t, tc.wantTunnel, tunnelExists(t, store, id), "Tunnel in the apiserver")
			require.Equal(t, tc.wantLost, lost, "onLost calls")
			next, err := p.AssignAddress(ctx, "next", netID, nil)
			switch tc.wantNext {
			case "same":
				require.NoError(t, err)
				require.Equal(t, first, next, "the /96 was not freed")
			case "other":
				require.NoError(t, err)
				require.NotEqual(t, first, next, "the /96 was given to a second attachment")
			case "error":
				require.Error(t, err)
			default:
				t.Fatalf("unknown wantNext %q", tc.wantNext)
			}
		})
	}
}
