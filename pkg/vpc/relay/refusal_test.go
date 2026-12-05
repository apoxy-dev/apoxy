// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/keys"
	p4 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/vpc/rpc"
)

// msgCounter is a slog handler that counts the log lines of each message.
type msgCounter struct {
	mu sync.Mutex
	n  map[string]int
}

func (h *msgCounter) Enabled(context.Context, slog.Level) bool { return true }
func (h *msgCounter) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *msgCounter) WithGroup(string) slog.Handler            { return h }

func (h *msgCounter) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.n[r.Message]++
	return nil
}

func (h *msgCounter) count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n[msg]
}

// countLogs sends the default slog lines to a counter until the end of the test.
func countLogs(t *testing.T) *msgCounter {
	h := &msgCounter{n: map[string]int{}}
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })
	return h
}

// TestRefusalLog checks the limit of the log lines of refused handshakes: one line for each reason
// in each interval, and the next line gives the refusals that got no line.
func TestRefusalLog(t *testing.T) {
	t0 := time.Now()
	steps := []struct {
		at       time.Duration
		reason   string
		line     bool
		unlogged int
	}{
		{at: 0, reason: reasonRevoked, line: true},
		{at: time.Second, reason: reasonRevoked},
		{at: 2 * time.Second, reason: reasonRevoked},
		{at: 2 * time.Second, reason: reasonNoAgentCA, line: true},
		{at: logLimitInterval, reason: reasonRevoked, line: true, unlogged: 2},
		{at: logLimitInterval + time.Second, reason: reasonRevoked},
		{at: 3 * logLimitInterval, reason: reasonRevoked, line: true, unlogged: 1},
		{at: 3 * logLimitInterval, reason: reasonNoAgentCA, line: true},
	}
	var l logLimit
	for _, s := range steps {
		line, unlogged := l.take(s.reason, t0.Add(s.at))
		assert.Equal(t, s.line, line, "a line for %s at %v", s.reason, s.at)
		assert.Equal(t, s.unlogged, unlogged, "the refusals of %s with no line before %v", s.reason, s.at)
	}
}

// TestKeyTickFailureMetric checks the count of failed key tick steps: ticks whose Read fails, and a
// tick whose Write of a keys change fails. Each failure counts, and a step that fails again in one
// log interval gives no new log line.
func TestKeyTickFailureMetric(t *testing.T) {
	const port = 7
	failures := func(step string) float64 { return testutil.ToFloat64(keyTickFailures.WithLabelValues(step)) }
	r, tg, box := newRootTest(t)
	v := &vChild{box: box}
	r.runKeys(v, vKeys{port: port, op: opOffer, req: peerSA(keys.OpOffer, 0x1001, testVNI, life), vni: testVNI, mtu: 1400, chain: true})
	r.writeTables()
	require.Len(t, box.Take(), 1, "the answer of the offer")
	rx := len(entriesOf(t, tg, rxDir))
	require.NotZero(t, rx, "RX entries after the offer")

	logs := countLogs(t)
	// The tests of the package do not run in parallel, so after this reset the first failure of each
	// step in this test gets a line.
	tickFailures.mu.Lock()
	tickFailures.last, tickFailures.held = nil, nil
	tickFailures.mu.Unlock()
	before := failures(tickRead)
	tg.fail = true
	for range 3 {
		r.tick(time.Now())
	}
	tg.fail = false
	assert.Equal(t, 3.0, failures(tickRead)-before, "failed Reads of the ticks")
	assert.Equal(t, 1, logs.count("Failed to read keys entries"), "log lines of three failed Reads in one interval")

	// The engine drops the keys of the port, and the data plane refuses the deletes of the tick.
	before = failures(tickWrite)
	r.keys.drop(port)
	tg.refuse = keysOf(p4.Update_DELETE, rxDir)
	r.tick(time.Now())
	r.writeTables()
	assert.Equal(t, float64(rx), failures(tickWrite)-before, "failed Writes of the changes of the tick")
	assert.Equal(t, 1, logs.count("Failed to write keys entries"), "log lines of the failed Writes of one tick")
}

// TestKeyCallFailedCode checks the code label of a failed key call. A code that is not a defined
// error code counts as Unknown.
func TestKeyCallFailedCode(t *testing.T) {
	// The call label is only in this test, so no other test adds to its series.
	const call = "test_call"
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "defined code", err: &rpc.Error{Code: rpc.Unavailable}, want: "Unavailable"},
		{name: "code that is not defined", err: &rpc.Error{Code: rpc.Code(99)}, want: "Unknown"},
		{name: "code OK with an error", err: &rpc.Error{Code: rpc.OK}, want: "Unknown"},
		{name: "error with no code", err: errors.New("stream closed"), want: "Unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := testutil.ToFloat64(keyCallFailures.WithLabelValues(call, tc.want))
			assert.Equal(t, tc.want, keyCallFailed(call, tc.err))
			assert.Equal(t, 1.0, testutil.ToFloat64(keyCallFailures.WithLabelValues(call, tc.want))-before)
		})
	}
}
