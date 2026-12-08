// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log"
	"log/slog"
	"math/big"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/keys"
	p4 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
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

// poolTrust is a Trust with one agent CA pool for all tenants and no revoked agents.
type poolTrust struct{ pool *x509.CertPool }

func (tr poolTrust) AgentCA(string) (*x509.CertPool, error) { return tr.pool, nil }

func (poolTrust) Revoked(string, string) ([]vpcv1alpha1.RevokedAgent, error) { return nil, nil }

// captureRefusalLogs sends the default slog lines to a buffer and clears the refusal log limit.
func captureRefusalLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	refusals.mu.Lock()
	prevLast, prevHeld := refusals.last, refusals.held
	refusals.last, refusals.held = nil, nil
	refusals.mu.Unlock()
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
		refusals.mu.Lock()
		refusals.last, refusals.held = prevLast, prevHeld
		refusals.mu.Unlock()
	})
	return &buf
}

// unverifiedChain returns an agent leaf and an intermediate named issuer that did not sign the leaf.
func unverifiedChain(t *testing.T, id identity.ID, cn, issuer string) []*x509.Certificate {
	t.Helper()
	interKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now()
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: issuer},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, interTmpl, &interKey.PublicKey, interKey)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		URIs:         []*url.URL{id.URI()},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, &x509.Certificate{Subject: interTmpl.Subject},
		&leafKey.PublicKey, leafKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	inter, err := x509.ParseCertificate(interDER)
	require.NoError(t, err)
	return []*x509.Certificate{leaf, inter}
}

// TestRefusalLogHasNoCertText checks the log and the error of a refused agent cert.
func TestRefusalLogHasNoCertText(t *testing.T) {
	const queryMarker = "fake-query-value-for-log-test"
	queryURI, err := url.Parse("spiffe://tenant-a/vpc/vpc-a/agent/agent-a?token=" + queryMarker)
	require.NoError(t, err)
	agentID := identity.ID{
		Project: "fake-tenant-for-log-test",
		VPC:     "fake-vpc-for-log-test",
		Agent:   "fake-agent-for-log-test",
	}
	const (
		leafMarker   = "fake-leaf-subject-for-log-test"
		issuerMarker = "fake-issuer-subject-for-log-test"
	)

	cases := []struct {
		name   string
		trust  Trust
		chain  func(t *testing.T) []*x509.Certificate
		reason string
		hidden []string
		// cause reports whether the error still wraps the cause of the refusal.
		cause func(err error) bool
	}{
		{
			name:  "a cert whose URI is not an agent ID",
			trust: poolTrust{},
			chain: func(*testing.T) []*x509.Certificate {
				return []*x509.Certificate{{URIs: []*url.URL{queryURI}}}
			},
			reason: reasonBadSAN,
			hidden: []string{queryMarker},
			cause:  func(err error) bool { return errors.Unwrap(err) != nil },
		},
		{
			name:  "a cert with a well-formed agent ID on a chain that does not verify",
			trust: poolTrust{pool: x509.NewCertPool()},
			chain: func(t *testing.T) []*x509.Certificate {
				return unverifiedChain(t, agentID, leafMarker, issuerMarker)
			},
			reason: reasonUnknownCA,
			hidden: []string{agentID.Project, agentID.VPC, agentID.Agent, leafMarker, issuerMarker},
			cause: func(err error) bool {
				var unknown x509.UnknownAuthorityError
				return errors.As(err, &unknown)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := captureRefusalLogs(t)
			now := time.Now()
			_, err := checkCert(tc.trust, tc.chain(t), now)
			require.Error(t, err)
			refused(err, now)
			assert.Contains(t, err.Error(), tc.reason)
			assert.True(t, tc.cause(err), "the error wraps the cause")
			assert.Contains(t, buf.String(), "reason="+tc.reason)
			for _, hidden := range tc.hidden {
				assert.NotContains(t, err.Error(), hidden)
				assert.NotContains(t, buf.String(), hidden)
			}
		})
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
