// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/vpc/identity"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// Trust is the agent trust data that the relay keeps locally. The cert check makes no apiserver
// call.
type Trust interface {
	// AgentCA returns the pool of the agent CA of a project. An error, for example for a project
	// with no CA or for data that is too old, rejects the cert. An error that wraps
	// identity.ErrWrongProject tells that the relay does not serve the project.
	AgentCA(project string) (*x509.CertPool, error)
	// Revoked returns the revocation list of a VPC. An error, for example for data that is too
	// old, rejects the cert. An error that wraps identity.ErrWrongVPC or identity.ErrWrongProject
	// tells that the relay does not serve the VPC or the project.
	Revoked(project, vpcUID string) ([]vpcv1alpha1.RevokedAgent, error)
}

// trustGen is the trust data value of one tenant. A new value comes at each Recheck, and each A
// of the tenant then checks its cert again.
type trustGen struct{ n uint64 }

// The reasons of a refused agent cert, as the reason label of the refused handshake metric. A
// client sets the cert, so any host on the internet can cause the reasons no_cert, bad_san,
// expired, unknown_ca, bad_chain and revoked. Only the relay data causes no_trust, no_agent_ca and
// no_revocation_list.
const (
	reasonNoTrust          = "no_trust"           // The relay has no trust data.
	reasonNoCert           = "no_cert"            // The agent sent no cert.
	reasonBadSAN           = "bad_san"            // The cert has no agent ID, or names a project or VPC that the relay does not serve.
	reasonNoAgentCA        = "no_agent_ca"        // The relay has no agent CA, or old data, for a project that it serves.
	reasonNoRevocationList = "no_revocation_list" // The relay has no revocation list, or old data, for a VPC that it serves.
	reasonExpired          = "expired"            // The cert is not valid at this time.
	reasonUnknownCA        = "unknown_ca"         // The agent CA of the project did not sign the cert.
	reasonBadChain         = "bad_chain"          // The chain fails the check for another cause.
	reasonRevoked          = "revoked"            // The revocation list has the agent.
)

var refusalReasons = []string{
	reasonNoTrust, reasonNoCert, reasonBadSAN, reasonNoAgentCA, reasonNoRevocationList,
	reasonExpired, reasonUnknownCA, reasonBadChain, reasonRevoked,
}

// certRefusal is the error of an agent cert that fails the check. Error and Unwrap give the cause.
type certRefusal struct {
	reason string
	id     identity.ID // The ID of the SAN. Zero when the cert has no agent ID.
	err    error
}

func (e *certRefusal) Error() string { return e.err.Error() }
func (e *certRefusal) Unwrap() error { return e.err }

// checkCert checks the agent cert chain (leaf first) at now: the agent CA of the SAN project, an
// agent ID SAN, and no revocation.
func checkCert(trust Trust, chain []*x509.Certificate, now time.Time) (identity.ID, error) {
	id, _, err := checkCertList(trust, chain, now)
	return id, err
}

// checkCertList is checkCert that also returns the revocation list of the check. Its error is a
// *certRefusal.
func checkCertList(trust Trust, chain []*x509.Certificate, now time.Time) (identity.ID, []vpcv1alpha1.RevokedAgent, error) {
	refuse := func(reason string, id identity.ID, err error) (identity.ID, []vpcv1alpha1.RevokedAgent, error) {
		return identity.ID{}, nil, &certRefusal{reason: reason, id: id, err: err}
	}
	if trust == nil {
		return refuse(reasonNoTrust, identity.ID{}, errors.New("relay has no trust data"))
	}
	if len(chain) == 0 {
		return refuse(reasonNoCert, identity.ID{}, errors.New("no agent cert"))
	}
	// The SAN only selects the CA and the revocation list here. Verify checks it.
	san, err := identity.IDFromCert(chain[0])
	if err != nil {
		return refuse(reasonBadSAN, identity.ID{}, err)
	}
	roots, err := trust.AgentCA(san.Project)
	if errors.Is(err, identity.ErrWrongProject) {
		return refuse(reasonBadSAN, san, err)
	}
	if err != nil {
		return refuse(reasonNoAgentCA, san, fmt.Errorf("no agent CA: %w", err))
	}
	revoked, err := trust.Revoked(san.Project, san.VPC)
	if errors.Is(err, identity.ErrWrongVPC) || errors.Is(err, identity.ErrWrongProject) {
		return refuse(reasonBadSAN, san, err)
	}
	if err != nil {
		return refuse(reasonNoRevocationList, san, fmt.Errorf("no revocation list: %w", err))
	}
	id, err := identity.Verify(chain, identity.VerifyOptions{
		Roots:   roots,
		Project: san.Project,
		VPC:     san.VPC,
		Revoked: revoked,
		Now:     now,
	})
	if err != nil {
		return identity.ID{}, revoked, &certRefusal{reason: verifyReason(err), id: san, err: err}
	}
	return id, revoked, nil
}

// verifyReason returns the refusal reason of an error of identity.Verify.
func verifyReason(err error) string {
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.Is(err, identity.ErrRevoked):
		return reasonRevoked
	case errors.Is(err, identity.ErrWrongProject), errors.Is(err, identity.ErrWrongVPC):
		return reasonBadSAN
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return reasonExpired
	case errors.As(err, &unknown):
		return reasonUnknownCA
	}
	return reasonBadChain
}

// TLSConfig returns a copy of base whose handshake fails for an agent cert that fails the check.
// With a mesh, a client that offers apoxy-mesh/1 gets the mesh config.
func (r *Router) TLSConfig(base *tls.Config) *tls.Config {
	c := base.Clone()
	if r.mesh != nil {
		next := c.GetConfigForClient
		c.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			if slices.Contains(chi.SupportedProtos, dpv1.ALPNMesh) {
				return r.mesh.tls, nil
			}
			if next != nil {
				return next(chi)
			}
			return nil, nil
		}
	}
	c.MinVersion = tls.VersionTLS13
	c.NextProtos = []string{dpv1.ALPNRelay}
	// ClientCAs does not check the SAN or revocations, so the relay checks. The TLS layer only
	// asks for a cert: with RequireAnyClientCert it refuses a handshake with no cert before
	// VerifyConnection, and that refusal has no count. VerifyConnection refuses it for each
	// protocol.
	c.ClientAuth = tls.RequestClientCert
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) > 0 && cs.NegotiatedProtocol != dpv1.ALPNRelay {
			return nil
		}
		now := time.Now()
		_, err := checkCert(r.cfg.Trust, cs.PeerCertificates, now)
		if err != nil {
			refused(err, now)
		}
		return err
	}
	return c
}

// logLimitInterval is the shortest time between two log lines of one kind of failure. The relay
// port is open to the internet, so a line for each refused handshake can fill the log.
const logLimitInterval = 10 * time.Second

// logLimit limits the log lines of a failure to one in each logLimitInterval for each reason of
// the failure.
type logLimit struct {
	mu   sync.Mutex
	last map[string]time.Time
	held map[string]int // The failures of each reason since its last line.
}

// refusals limits the lines of refused handshakes, rekeyFailures the lines of failed Rekey calls of
// agents, and tickFailures the lines of failed key tick steps. A step that fails at each tick of 1
// second, or a Write with many failed entries, gives one line in each interval.
var refusals, rekeyFailures, tickFailures logLimit

// take reports whether the failure of reason at now gets a log line. With a line, it also returns
// the earlier failures of reason that got no line.
func (l *logLimit) take(reason string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last, l.held = map[string]time.Time{}, map[string]int{}
	}
	if last, ok := l.last[reason]; ok && now.Sub(last) < logLimitInterval {
		l.held[reason]++
		return false, 0
	}
	n := l.held[reason]
	l.last[reason], l.held[reason] = now, 0
	return true, n
}

// refused counts the refused handshake of err, an error of checkCert, and logs it within the limit
// of refusals.
func refused(err error, now time.Time) {
	reason := reasonBadChain
	var refusal *certRefusal
	if errors.As(err, &refusal) {
		reason = refusal.reason
	}
	refusedHandshakes.WithLabelValues(reason).Inc()
	ok, unlogged := refusals.take(reason, now)
	if !ok {
		return
	}
	var id identity.ID
	if refusal != nil {
		id = refusal.id
	}
	slog.Info("Refused the cert of an agent in a handshake", "reason", reason, "project", id.Project, "vpc", id.VPC,
		"agent", id.Agent, "error", err, "unlogged", unlogged)
}
