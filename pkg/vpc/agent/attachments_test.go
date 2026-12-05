// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
)

// TestAttachErrors checks the errors of Attach and Detach before Run, while
// Run runs and after it returned.
func TestAttachErrors(t *testing.T) {
	const before, running, after = "before Run", "while Run runs", "after Run"
	cases := []struct {
		phase  string
		name   string
		spec   AttachmentSpec
		detach string
		want   error // Of the call. Nil means success.
	}{
		{phase: before, name: "name is not a DNS-1123 subdomain", spec: AttachmentSpec{Name: "X_1"}, want: ErrInvalidAttachment},
		{phase: before, name: "label is not valid", spec: AttachmentSpec{Name: "x", Labels: map[string]string{"a b": "c"}}, want: ErrInvalidAttachment},
		{phase: before, name: "route is not valid", spec: AttachmentSpec{Name: "x", Routes: []netip.Prefix{{}}}, want: ErrInvalidAttachment},
		{phase: before, name: "name of the base", spec: AttachmentSpec{Name: "base"}, want: ErrAttachmentExists},
		{phase: before, name: "no relay session", spec: AttachmentSpec{Name: "x"}, want: errNoRelay},
		{phase: before, name: "detach the base", detach: "base", want: ErrBaseAttachment},
		{phase: before, name: "detach an unknown name", detach: "x", want: ErrNoAttachment},
		{phase: running, name: "name is not a DNS-1123 subdomain", spec: AttachmentSpec{Name: "X_1"}, want: ErrInvalidAttachment},
		{phase: running, name: "name of the base", spec: AttachmentSpec{Name: "base"}, want: ErrAttachmentExists},
		{phase: running, name: "name in use", spec: AttachmentSpec{Name: "used"}, want: ErrAttachmentExists},
		{phase: running, name: "detach the base", detach: "base", want: ErrBaseAttachment},
		{phase: running, name: "detach an unknown name", detach: "x", want: ErrNoAttachment},
		{phase: after, name: "name is not a DNS-1123 subdomain", spec: AttachmentSpec{Name: "X_1"}, want: ErrInvalidAttachment},
		{phase: after, name: "label is not valid", spec: AttachmentSpec{Name: "x", Labels: map[string]string{"a b": "c"}}, want: ErrInvalidAttachment},
		{phase: after, name: "route is not valid", spec: AttachmentSpec{Name: "x", Routes: []netip.Prefix{{}}}, want: ErrInvalidAttachment},
		{phase: after, name: "name of a previous Run", spec: AttachmentSpec{Name: "used"}, want: ErrAttachmentExists},
		{phase: after, name: "no relay session", spec: AttachmentSpec{Name: "x"}, want: errNoRelay},
		{phase: after, name: "detach the base", detach: "base", want: ErrBaseAttachment},
		{phase: after, name: "detach a name of a previous Run", detach: "used"},
		{phase: after, name: "detach an unknown name", detach: "x", want: ErrNoAttachment},
	}
	for _, tc := range cases {
		t.Run(tc.phase+"/"+tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var a *Agent
			if tc.phase == before {
				a = New(Config{Name: "base"})
			} else {
				w := newWorld(t)
				ta := w.agent(t, "base", w.relay(t, "relay-1"), agentOptions{})
				ta.attached(t)
				_, err := ta.a.Attach(ctx, AttachmentSpec{Name: "used"})
				require.NoError(t, err)
				if tc.phase == after {
					ta.stop()
				}
				a = ta.a
			}
			names := func() []string {
				var out []string
				for _, at := range a.Attachments() {
					out = append(out, at.Name)
				}
				return out
			}
			old := names()
			start := time.Now()
			var err error
			if tc.detach != "" {
				err = a.Detach(ctx, tc.detach)
			} else {
				_, err = a.Attach(ctx, tc.spec)
			}
			assert.Less(t, time.Since(start), time.Second, "the call waits")
			if tc.want == nil {
				require.NoError(t, err)
				assert.NotContains(t, names(), tc.detach)
				assert.ErrorIs(t, a.Detach(ctx, tc.detach), ErrNoAttachment, "second Detach")
				return
			}
			assert.ErrorIs(t, err, tc.want)
			assert.Equal(t, old, names(), "a failed call changes no attachment")
		})
	}
}

// TestReadsOutsideRun checks the public reads of an agent that does not run.
func TestReadsOutsideRun(t *testing.T) {
	cases := []struct {
		name string
		ran  bool // Run ran and returned.
	}{
		{name: "before Run"},
		{name: "after Run", ran: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := New(Config{Name: "base"})
			if tc.ran {
				w := newWorld(t)
				ta := w.agent(t, "base", w.relay(t, "relay-1"), agentOptions{})
				ta.attached(t)
				ta.stop()
				a = ta.a
			}
			st := a.Status()
			assert.Zero(t, st.RTT)
			assert.Empty(t, st.Connections)
			ats := a.Attachments()
			require.Len(t, ats, 1)
			assert.Equal(t, "base", ats[0].Name)
			assert.False(t, ats[0].Address.IsValid(), "address of the base")
			assert.Empty(t, a.Routes())
			servers, search := a.DNS()
			assert.Nil(t, servers)
			assert.Nil(t, search)
		})
	}
}

// TestAttachInFlight checks that at most maxInFlight Attach calls of extra
// attachments are open at once on a relay session, and that all of them end.
func TestAttachInFlight(t *testing.T) {
	w := newWorld(t)
	r := w.relay(t, "relay-1")
	a := w.agent(t, "a", r, agentOptions{})
	a.attached(t)
	release := w.addrs.hold("x-")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const n = 200
	errs := make(chan error, n)
	for i := range n {
		go func() {
			_, err := a.a.Attach(ctx, AttachmentSpec{Name: fmt.Sprintf("x-%d", i)})
			errs <- err
		}()
	}
	require.Eventually(t, func() bool {
		now, _ := r.openCalls()
		return now == maxInFlight
	}, 5*time.Second, 10*time.Millisecond)
	// With no limit, all calls get to the relay in this time.
	time.Sleep(200 * time.Millisecond)
	release()
	for range n {
		require.NoError(t, <-errs)
	}
	_, most := r.openCalls()
	assert.Equal(t, maxInFlight, most)
	assert.Len(t, a.a.Attachments(), n+1)
}

// TestAttachmentsOnNewSession checks that the agent attaches the extras on each
// new relay session, and the order of the callbacks.
func TestAttachmentsOnNewSession(t *testing.T) {
	// A relay that drains keeps its session until the drain ends.
	drained := []string{"attach OLD", "deprecate OLD", "attach NEW", "detach OLD"}
	ended := []string{"attach OLD", "detach OLD", "attach NEW"}
	cases := []struct {
		name string
		move string // drain or lost.
		// The relays have no mesh, so the drain gives no alternate, and the
		// draining relay stops Accept, as a relay host in its lame duck. The
		// agent has the other relay in its list.
		lameDuck bool
		want     []string // Callbacks of each extra attachment.
	}{
		{name: "drain", move: "drain", want: drained},
		{name: "drain with no alternate", move: "drain", lameDuck: true, want: drained},
		{name: "session lost", move: "lost", want: ended},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.mesh = !tc.lameDuck
			r1, r2 := w.relay(t, "relay-1"), w.relay(t, "relay-2")
			opts := agentOptions{}
			if w.mesh {
				joinMesh(t, r1, r2)
				// The relays of an identity file let the agent move to an alternate that is not in the list.
				opts.identityFile = true
			} else {
				opts.relays = []identity.Relay{r1.ref(), r2.ref()}
			}
			a := w.agent(t, "a", r1, opts)
			a.attached(t)
			from := r1
			if a.current().addr == r2.addr {
				from = r2
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			old := map[string]netip.Addr{}
			for _, name := range []string{"x-1", "x-2", "x-3"} {
				at, err := a.a.Attach(ctx, AttachmentSpec{Name: name})
				require.NoError(t, err)
				old[name] = at.Address
			}

			switch tc.move {
			case "drain":
				// The relay closes the sessions that stay when its drain ends.
				dctx, dcancel := context.WithTimeout(ctx, time.Second)
				defer dcancel()
				if tc.lameDuck {
					from.stopAccept()
				}
				var wg sync.WaitGroup
				wg.Go(func() { from.srv.Drain(dctx) })
				t.Cleanup(wg.Wait)
			case "lost":
				a.reconnect()
			}
			a.attached(t)

			for name, addr := range old {
				require.Eventually(t, func() bool { return len(a.events(name)) == len(tc.want) }, 10*time.Second, 10*time.Millisecond,
					"callbacks of %s: %v", name, a.events(name))
				now := a.extraAddr(name)
				assert.NotEqual(t, addr, now, "%s has a new address", name)
				names := strings.NewReplacer("OLD", name+" "+addr.String(), "NEW", name+" "+now.String())
				var want []string
				for _, e := range tc.want {
					want = append(want, names.Replace(e))
				}
				assert.Equal(t, want, a.events(name))
			}
			id := identity.ID{Project: testProject, VPC: testVPC, Agent: "a"}.String()
			require.Eventually(t, func() bool { return w.addrs.LiveOf(id) == 4 }, 5*time.Second, 10*time.Millisecond,
				"the relay releases the old addresses")
			if tc.move == "drain" {
				assert.Equal(t, 8, w.addrs.Overlap(id), "the new session has all attachments before the old one closes")
			}
		})
	}
}

// TestDetachDialedAttachment checks that b reaches a again soon after a
// detaches the extra attachment that b dialed its peer session to.
func TestDetachDialedAttachment(t *testing.T) {
	cases := []struct {
		name  string
		noPSP bool // The PSP probes of a and b get no reply.
	}{
		{name: "PSP"},
		{name: "QUIC", noPSP: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			r := w.relay(t, "relay-1")
			a, b := w.agent(t, "a", r, agentOptions{noPSP: tc.noPSP}), w.agent(t, "b", r, agentOptions{noPSP: tc.noPSP})
			ea, eb := a.attached(t), b.attached(t)
			echo(t, a.stack, ea.addr, 9001)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			x1, err := a.a.Attach(ctx, AttachmentSpec{Name: "x-1"})
			require.NoError(t, err)
			echo(t, a.stack, x1.Address, 9002)
			ping(t, b.stack, eb.addr, x1.Address, 9002, "to x-1")

			start := time.Now()
			require.NoError(t, a.a.Detach(ctx, "x-1"))
			x2, err := a.a.Attach(ctx, AttachmentSpec{Name: "x-2"})
			require.NoError(t, err)
			echo(t, a.stack, x2.Address, 9003)
			deadline := start.Add(2 * time.Second)
			reachBy(t, b.stack, eb.addr, ea.addr, 9001, deadline)
			reachBy(t, b.stack, eb.addr, x2.Address, 9003, deadline)
			t.Logf("b reaches the base of a and x-2 %s after the detach of x-1", time.Since(start).Round(time.Millisecond))
		})
	}
}

// reachBy sends from src to dst:port until the echo comes, and fails the test
// at deadline.
func reachBy(t *testing.T, s *stack.Stack, src, dst netip.Addr, port uint16, deadline time.Time) {
	t.Helper()
	for time.Now().Before(deadline) {
		c, err := gonet.DialUDP(s, fullAddr(src, 0), fullAddr(dst, port), ipv6.ProtocolNumber)
		require.NoError(t, err)
		_, err = c.Write([]byte("x"))
		require.NoError(t, err)
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err = c.Read(make([]byte, 64))
		_ = c.Close()
		if err == nil {
			return
		}
	}
	t.Fatalf("no answer from %s by the deadline", dst)
}

// TestAttachmentMemory checks the heap and the goroutines that each extra
// attachment keeps.
func TestAttachmentMemory(t *testing.T) {
	const n, budget = 1000, 4096
	if os.Getenv("AGENT_MEMORY_TEST") == "" {
		// Other tests free memory while they stop, so the test runs in a new process.
		cmd := exec.Command(os.Args[0], "-test.run=^TestAttachmentMemory$", "-test.v")
		cmd.Env = append(os.Environ(), "AGENT_MEMORY_TEST=1")
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		require.NoError(t, err)
		return
	}
	w := newWorld(t)
	ta := w.agent(t, "a", w.relay(t, "relay-1"), agentOptions{noPSP: true})
	ta.attached(t)
	a := ta.a
	ctx := context.Background()

	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	goroutines := runtime.NumGoroutine()
	before := heap()
	var wg sync.WaitGroup
	for k := range 8 {
		wg.Go(func() {
			for i := k; i < n; i += 8 {
				_, err := a.Attach(ctx, AttachmentSpec{Name: fmt.Sprintf("x-%d", i)})
				assert.NoError(t, err)
			}
		})
	}
	wg.Wait()
	after := heap()
	per := (int64(after) - int64(before)) / n
	t.Logf("Heap for each extra attachment, the relay state too: %d bytes", per)
	assert.LessOrEqual(t, per, int64(budget))
	assert.Len(t, a.Attachments(), n+1)
	// Other goroutines of the agent and the relay can start in this time, so a small number is OK.
	assert.LessOrEqual(t, runtime.NumGoroutine(), goroutines+32, "no goroutine for each attachment")

	for i := range n {
		require.NoError(t, a.Detach(ctx, fmt.Sprintf("x-%d", i)))
	}
	assert.Len(t, a.Attachments(), 1)
}

// TestExtraAttachments sends UDP to and from another attachment of agent a.
func TestExtraAttachments(t *testing.T) {
	cases := []struct {
		name   string
		noPSP  bool // The PSP probes of a get no reply.
		before bool // a attaches the extra before the first packet.
	}{
		{name: "PSP, extra after the first packet"},
		{name: "PSP, extra before the first packet", before: true},
		{name: "QUIC, extra after the first packet", noPSP: true},
		{name: "QUIC, extra before the first packet", noPSP: true, before: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			r := w.relay(t, "relay-1")
			a, b := w.agent(t, "a", r, agentOptions{noPSP: tc.noPSP}), w.agent(t, "b", r, agentOptions{})
			ea, eb := a.attached(t), b.attached(t)
			echo(t, a.stack, ea.addr, 9000)
			echo(t, b.stack, eb.addr, 9001)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var x Attachment
			attach := func() {
				var err error
				x, err = a.a.Attach(ctx, AttachmentSpec{Name: "a-2"})
				require.NoError(t, err)
				echo(t, a.stack, x.Address, 9002)
			}
			if tc.before {
				attach()
			}
			ping(t, b.stack, eb.addr, ea.addr, 9000, "to a")
			if !tc.before {
				attach()
			}
			ping(t, b.stack, eb.addr, x.Address, 9002, "to a-2")
			ping(t, a.stack, x.Address, eb.addr, 9001, "from a-2")
			// The route of a-2 comes from the relay and can come later.
			require.Eventually(t, func() bool { return slices.Contains(b.routeSet(), x.Prefixes[0]) },
				5*time.Second, 10*time.Millisecond, "OnRoutes of b has the routes of a")
			assert.NotContains(t, a.routeSet(), x.Prefixes[0], "OnRoutes of a has no routes of a")

			// After a detaches the extra, b drops its routes, and the base stays.
			require.NoError(t, a.a.Detach(ctx, "a-2"))
			assert.Equal(t, []string{"attach a-2 " + x.Address.String(), "detach a-2 " + x.Address.String()}, a.events("a-2"))
			require.Eventually(t, func() bool { return !slices.Contains(b.routeSet(), x.Prefixes[0]) },
				5*time.Second, 10*time.Millisecond, "the relay removes the route of a-2")
			ping(t, b.stack, eb.addr, ea.addr, 9000, "to a again")
		})
	}
}

// TestRootReplies checks that the root answers the public calls after it publishes the snapshot.
// The shutdown answers an Attach and a Detach at once, also while their sessions and callbacks run.
func TestRootReplies(t *testing.T) {
	newRoot := func() *root {
		return &root{a: New(Config{}), cancel: func() {}, specs: map[string]*AttachmentSpec{},
			attaches: map[*AttachmentSpec]*attachReq{}}
	}
	listed := func(r *root, name string) bool {
		return slices.ContainsFunc(r.a.Attachments(), func(at Attachment) bool { return at.Name == name })
	}

	t.Run("a reply comes after the snapshot of its step", func(t *testing.T) {
		r := newRoot()
		r.flush()
		// In one step the root takes the spec a-2, and refuses a second Attach of a-2.
		r.specs["a-2"] = &AttachmentSpec{Name: "a-2"}
		var published bool
		r.reply(func() { published = listed(r, "a-2") })
		reply := make(chan attachReply, 1)
		r.attachRequest(attachReqMsg{&AttachmentSpec{Name: "a-2"}, context.Background(), reply})
		require.Empty(t, reply, "the handler sent the reply")
		r.flush()
		require.Len(t, reply, 1, "no reply after the flush")
		require.ErrorIs(t, (<-reply).err, ErrAttachmentExists)
		assert.True(t, published, "the replies came before the snapshot of the step")
	})

	t.Run("an Attach that waits at the shutdown", func(t *testing.T) {
		r := newRoot()
		spec := &AttachmentSpec{Name: "a-2"}
		r.specs[spec.Name] = spec
		// A session has not answered the Attach yet.
		q := &attachReq{spec: spec, reply: make(chan attachReply, 1), wait: map[*session]bool{{}: true}}
		r.attaches[spec] = q
		r.flush()
		require.True(t, listed(r, "a-2"))
		r.shutdown()
		require.Empty(t, q.reply, "the shutdown sent the reply before the snapshot")
		var gone bool
		r.reply(func() { gone = !listed(r, "a-2") })
		r.flush()
		require.Len(t, q.reply, 1, "no reply after the flush")
		require.ErrorIs(t, (<-q.reply).err, errNoRelay)
		assert.True(t, gone, "the snapshot at the reply has the spec of the failed Attach")
	})

	t.Run("a Detach that waits at the shutdown", func(t *testing.T) {
		r := newRoot()
		// A session has not detached yet, and the OnDetach of the Detach has not returned.
		r.seq = 1
		q := &detachReq{spec: &AttachmentSpec{Name: "a-2"}, reply: make(chan error, 1),
			wait: map[*session]bool{{}: true}, lastSeq: 1}
		r.detaches = []*detachReq{q}
		r.shutdown()
		require.Empty(t, q.reply, "the shutdown sent the reply before the snapshot")
		r.flush()
		require.Len(t, q.reply, 1, "no reply after the flush")
		require.NoError(t, <-q.reply)
	})
}
