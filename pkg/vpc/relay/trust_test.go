// SPDX-License-Identifier: AGPL-3.0-only

package relay_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp/aead"
	"github.com/apoxy-dev/apoxy/pkg/vpc/rpc"
	"github.com/apoxy-dev/apoxy/pkg/vpc/vpctest"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// refusalReasons are the values of the reason label of apoxy_vpc_relay_refused_handshakes_total.
var refusalReasons = []string{
	"no_trust", "no_cert", "bad_san", "no_agent_ca", "no_revocation_list", "expired", "unknown_ca", "bad_chain", "revoked",
}

// stepTrust is a Trust whose AgentCA and Revoked calls fail with their own error.
type stepTrust struct {
	pool          *x509.CertPool
	caErr, revErr error
	revoked       []vpcv1alpha1.RevokedAgent
}

func (s *stepTrust) AgentCA(string) (*x509.CertPool, error) { return s.pool, s.caErr }

func (s *stepTrust) Revoked(string, string) ([]vpcv1alpha1.RevokedAgent, error) {
	return s.revoked, s.revErr
}

// registryValue returns the sum of the series of the metric name in the controller-runtime
// registry that have the label pairs kv.
func registryValue(t *testing.T, name string, kv ...string) float64 {
	t.Helper()
	mfs, err := metrics.Registry.Gather()
	require.NoError(t, err)
	var n float64
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			got := map[string]string{}
			for _, l := range m.GetLabel() {
				got[l.GetName()] = l.GetValue()
			}
			match := true
			for i := 0; i+1 < len(kv); i += 2 {
				match = match && got[kv[i]] == kv[i+1]
			}
			if match {
				n += m.GetCounter().GetValue()
			}
		}
	}
	return n
}

// signLeaf signs an agent leaf of tmpl with ca, with the SAN of agent unless tmpl has URIs, and
// returns it with its key as a client cert.
func signLeaf(t *testing.T, ca *vpctest.CA, tmpl *x509.Certificate, agent string) []tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	}
	if agent != "" {
		tmpl.URIs = []*url.URL{identity.ID{Project: project, VPC: vpcUID, Agent: agent}.URI()}
	}
	tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	require.NoError(t, err)
	return []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
}

// relayCert returns a self-signed server cert for the relay side of a test handshake.
func relayCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{relayID},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a TLS handshake of an agent with the client certs certs against the relay
// config server, and returns the error of the relay side.
func handshake(t *testing.T, server *tls.Config, certs []tls.Certificate) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relayConn, agentConn := net.Pipe()
	defer agentConn.Close()
	agentDone := make(chan struct{})
	go func() {
		defer close(agentDone)
		// The test does not check the cert of the relay.
		c := tls.Client(agentConn, &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // The test checks only the agent cert.
			NextProtos:         []string{dpv1.ALPNRelay},
			Certificates:       certs,
			MinVersion:         tls.VersionTLS13,
		})
		// In TLS 1.3 the agent ends its handshake before the relay checks the agent cert. The
		// read takes the alert of a refusal, or the end of the connection.
		if c.HandshakeContext(ctx) == nil {
			_, _ = c.Read(make([]byte, 1))
		}
	}()
	err := tls.Server(relayConn, server).HandshakeContext(ctx)
	relayConn.Close()
	<-agentDone
	return err
}

// TestRefusedHandshakes checks the agent cert check of the TLS config of the relay in a TLS
// handshake: a cert that fails it, or no cert, must fail the handshake and add 1 to the refused
// handshake count of its reason only.
func TestRefusedHandshakes(t *testing.T) {
	ca, err := vpctest.NewCA()
	require.NoError(t, err)
	other, err := vpctest.NewCA()
	require.NoError(t, err)
	server := relayCert(t)
	client := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	good := func(t *testing.T) []tls.Certificate {
		return signLeaf(t, ca, &x509.Certificate{ExtKeyUsage: client}, "agent-a")
	}
	cases := []struct {
		name   string
		trust  relay.Trust // nil has no trust data.
		certs  func(t *testing.T) []tls.Certificate
		reason string // Empty: the check passes.
	}{
		{name: "good cert", trust: &stepTrust{pool: ca.Pool()}, certs: good},
		{name: "relay with no trust data", certs: good, reason: "no_trust"},
		{
			name: "no cert", trust: &stepTrust{pool: ca.Pool()},
			certs: func(*testing.T) []tls.Certificate { return nil }, reason: "no_cert",
		},
		{
			name: "cert with no agent ID", trust: &stepTrust{pool: ca.Pool()}, reason: "bad_san",
			certs: func(t *testing.T) []tls.Certificate {
				return signLeaf(t, ca, &x509.Certificate{ExtKeyUsage: client}, "")
			},
		},
		{
			name: "project that the relay does not serve", certs: good, reason: "bad_san",
			trust: &stepTrust{caErr: fmt.Errorf("%w: %s", identity.ErrWrongProject, project)},
		},
		{
			name: "VPC that the relay does not serve", certs: good, reason: "bad_san",
			trust: &stepTrust{pool: ca.Pool(), revErr: fmt.Errorf("%w: %s", identity.ErrWrongVPC, vpcUID)},
		},
		{name: "project with no agent CA", trust: &stepTrust{caErr: errors.New("no CA")}, certs: good, reason: "no_agent_ca"},
		{
			name: "VPC with no revocation list", trust: &stepTrust{pool: ca.Pool(), revErr: errors.New("old data")},
			certs: good, reason: "no_revocation_list",
		},
		{
			name: "expired cert", trust: &stepTrust{pool: ca.Pool()}, reason: "expired",
			certs: func(t *testing.T) []tls.Certificate {
				tmpl := &x509.Certificate{ExtKeyUsage: client, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}
				return signLeaf(t, ca, tmpl, "agent-a")
			},
		},
		{
			name: "cert of another CA", trust: &stepTrust{pool: ca.Pool()}, reason: "unknown_ca",
			certs: func(t *testing.T) []tls.Certificate {
				return signLeaf(t, other, &x509.Certificate{ExtKeyUsage: client}, "agent-a")
			},
		},
		{
			name: "cert for servers only", trust: &stepTrust{pool: ca.Pool()}, reason: "bad_chain",
			certs: func(t *testing.T) []tls.Certificate {
				return signLeaf(t, ca, &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, "agent-a")
			},
		},
		{
			name: "revoked agent", certs: good, reason: "revoked",
			trust: &stepTrust{pool: ca.Pool(), revoked: []vpcv1alpha1.RevokedAgent{{Name: "agent-a", RevokedAt: metav1.Now()}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := relay.NewRouter(relay.Config{
				Relay: &dpv1.RelayRef{Id: relayID}, Trust: tc.trust, Addresses: &addresses{}, Target: dp.New(noSend{}, aead.GCM{}),
			})
			require.NoError(t, err)
			before := map[string]float64{}
			for _, reason := range refusalReasons {
				before[reason] = registryValue(t, "apoxy_vpc_relay_refused_handshakes_total", "reason", reason)
			}

			err = handshake(t, r.TLSConfig(&tls.Config{Certificates: []tls.Certificate{server}}), tc.certs(t))
			if tc.reason == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			for _, reason := range refusalReasons {
				want := 0.0
				if reason == tc.reason {
					want = 1
				}
				got := registryValue(t, "apoxy_vpc_relay_refused_handshakes_total", "reason", reason) - before[reason]
				assert.Equal(t, want, got, "refused handshakes of reason %s", reason)
			}
		})
	}
}

// TestRekeyCallMetrics checks the metrics of the Rekey calls of agents: a failed call counts with
// its status code, and an SPI that the relay refused counts as a rekey refusal.
func TestRekeyCallMetrics(t *testing.T) {
	failures := func() float64 {
		return registryValue(t, "apoxy_vpc_relay_key_call_failures_total", "call", "rekey", "code", rpc.InvalidArgument.String())
	}
	refusals := func() float64 { return registryValue(t, "apoxy_vpc_relay_rekey_refusals_total", "call", "rekey") }

	e := newEnv(t)
	first := e.dial(t, "first-agent")
	first.open(dpv1.Mode_MODE_PSP)
	first.attach()
	first.toPSP(e, pspSocket(t), 1)

	before := failures()
	key := make([]byte, 16)
	_, err := first.rc.Rekey(context.Background(), offer(0x2001, key, netID+1, 2))
	require.Equal(t, rpc.InvalidArgument, rpc.CodeOf(err), "the Rekey call with the VNI of another VPC: %v", err)
	assert.Equal(t, 1.0, failures()-before, "failed Rekey calls with code InvalidArgument")

	// The relay holds the SPI of the first agent, so it refuses that SPI from the
	// second agent.
	second := e.dial(t, "second-agent")
	second.open(dpv1.Mode_MODE_PSP)
	second.attach()
	sock := pspSocket(t)
	second.probe(e, sock, 1)
	before = refusals()
	res, err := second.rc.Rekey(context.Background(), offer(first.rxSPI, key, netID, 1))
	require.NoError(t, err)
	require.Equal(t, []uint32{first.rxSPI}, res.GetRefusedSpis())
	assert.Equal(t, 1.0, refusals()-before, "SPIs that the relay refused in Rekey calls")
}

// TestTrunkKeysFailureMetric checks that a TrunkKeys call to a mesh member that fails counts with
// its status code. The fake member has no trunk, so it answers Unimplemented.
func TestTrunkKeysFailureMetric(t *testing.T) {
	failures := func() float64 {
		return registryValue(t, "apoxy_vpc_relay_key_call_failures_total", "call", "trunk_keys", "code", rpc.Unimplemented.String())
	}
	before := failures()
	ca, err := vpctest.NewCA()
	require.NoError(t, err)
	e := newEnvWith(t, envOpts{id: "relay-1", ca: ca, mesh: true})
	f := newFakeMember(t, ca, "relay-0")
	f.ack.Store(true)
	e.r.SetMembers([]relay.MeshMember{f.member()})
	f.open(e)
	require.Eventually(t, func() bool { return failures() > before }, wait, 10*time.Millisecond,
		"no failed TrunkKeys call with code Unimplemented")
}
