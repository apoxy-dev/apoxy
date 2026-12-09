package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/sync/errgroup"

	vpcrelay "github.com/apoxy-dev/apoxy/pkg/vpc/relay"
	dp "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// Relay serves VPC relay sessions (ALPN apoxy-vpc/2) and the mesh sessions of
// the other relays (ALPN apoxy-mesh/1) on the QUIC socket of its data plane.
type Relay struct {
	mu         sync.Mutex
	name       string
	getCert    func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	onDraining func(ctx context.Context)
	onShutdown func(ctx context.Context)

	// lameDuck is how long the relay keeps forwarding after it tells the agents
	// to move. Zero means immediate shutdown.
	lameDuck time.Duration

	// vpc serves VPC relay sessions. It is nil until SetVPC.
	vpc *vpcrelay.Server

	// resetKey makes the stateless reset tokens, so a restart of this relay
	// closes the old connections. Nil sends no resets.
	resetKey *quic.StatelessResetKey

	// vpcConn is the QUIC socket of the VPC relay on its data plane, from SetVPC.
	vpcConn net.PacketConn

	// mesh is the mesh config of the VPC relay, from SetMesh. Nil has no mesh.
	mesh *vpcrelay.MeshConfig

	// serving is true while the QUIC listener of Start accepts connections.
	serving atomic.Bool
}

// NewRelay returns a relay with the name name that serves cert. Call SetVPC
// before Start.
func NewRelay(name string, cert tls.Certificate) *Relay {
	return &Relay{
		name:    name,
		getCert: staticCert(cert),
	}
}

// staticCert returns a GetCertificate func that always serves cert. Used by
// dev mode and tests, which supply an in-memory keypair with no file to watch.
func staticCert(cert tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
}

// SetCertProvider overrides the source of the relay's TLS server certificate,
// e.g. to enable hot-reload from disk via pkg/cert/reload. Must be called
// before Start.
func (r *Relay) SetCertProvider(getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.getCert = getCert
}

// Name is the name of the relay.
func (r *Relay) Name() string {
	return r.name
}

// SetOnDraining sets a callback invoked at the start of shutdown, before the
// agents are told to move and while the relay is still forwarding.
// Deregistration belongs here: it stops discovery from handing this relay out
// while its live sessions ride out the lame duck.
func (r *Relay) SetOnDraining(onDraining func(context.Context)) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.onDraining = onDraining
}

// SetOnShutdown sets a callback that is invoked when the relay is shutting down.
func (r *Relay) SetOnShutdown(onShutdown func(context.Context)) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.onShutdown = onShutdown
}

// SetLameDuckPeriod sets how long the relay keeps forwarding traffic after it
// tells the agents to move, so they can open replacement sessions before this
// one goes dark. Zero (the default) shuts down immediately. Must be called
// before Start.
func (r *Relay) SetLameDuckPeriod(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.lameDuck = d
}

// SetStatelessResetSecret derives the QUIC stateless reset key from secret and
// the relay name. Call it before Start.
func (r *Relay) SetStatelessResetSecret(secret []byte) error {
	key, err := statelessResetKey(secret, "relay", r.name)
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.resetKey = key
	return nil
}

// SetVPC serves VPC relay sessions on the data plane cfg.Target, with QUIC on
// quicConn, the QUIC socket of that data plane. The host adds the tenants and
// the VPCs to the returned Router. Call it before Start.
func (r *Relay) SetVPC(quicConn net.PacketConn, cfg vpcrelay.Config) (*vpcrelay.Router, error) {
	if quicConn == nil {
		return nil, errors.New("VPC relay has no QUIC socket")
	}
	rtr, err := vpcrelay.NewRouter(cfg)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.vpc = &vpcrelay.Server{R: rtr}
	r.vpcConn = quicConn
	return rtr, nil
}

// SetMesh makes the VPC relay keep a mesh session with each member that the
// host gives to the Router of SetVPC. The name of the relay is its name in the
// mesh. Call it after SetVPC and before Start.
func (r *Relay) SetMesh(cfg vpcrelay.MeshConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.vpc == nil {
		return errors.New("mesh needs the VPC relay")
	}
	r.mesh = &cfg
	return nil
}

// Serving reports whether the QUIC listener of Start accepts connections. It is
// false before Start opens the listener and after the listener stops. A planned
// drain keeps the listener open through the lame duck.
func (r *Relay) Serving() bool { return r.serving.Load() }

// relayQUICConfig is quicConfig with Not-ECT: tunnel data has no congestion
// control. 512 streams cover the 128 Attach calls of a VPC agent.
var relayQUICConfig = func() *quic.Config {
	c := quicConfig.Clone()
	c.DisableECN = true
	c.MaxIncomingStreams = 512
	return c
}()

// RelayQUICConfig returns a copy of the QUIC config of the relay listener.
func RelayQUICConfig() *quic.Config { return relayQUICConfig.Clone() }

// vpcListenConfig returns the QUIC config of the VPC listener: the liveness
// keep-alive for agents, and the mesh timers for a member.
func (r *Relay) vpcListenConfig() *quic.Config {
	c := relayQUICConfig.Clone()
	c.KeepAlivePeriod = vpcrelay.AgentKeepAlive
	if r.mesh == nil {
		return c
	}
	return r.vpc.R.ListenConfig(c)
}

// accept gives the connections of ln to serve until ln closes. It accepts
// during the drain too, so that new connections get a close and not a silent drop.
func accept(ln *quic.EarlyListener, serve func(*quic.Conn), wg *sync.WaitGroup) error {
	for {
		qc, err := ln.Accept(context.Background())
		if errors.Is(err, quic.ErrServerClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		wg.Go(func() { serve(qc) })
	}
}

// serveVPCConn gives an apoxy-vpc/2 or apoxy-mesh/1 connection to the VPC
// server. vpcCtx ends when Start returns.
func (r *Relay) serveVPCConn(qc *quic.Conn, vpcCtx context.Context) {
	// The checks of the agent cert and of the cert of another relay need the end
	// of the handshake.
	select {
	case <-qc.HandshakeComplete():
	case <-qc.Context().Done():
		return
	case <-vpcCtx.Done():
		return
	}
	if alpn := qc.ConnectionState().TLS.NegotiatedProtocol; alpn != dp.ALPNRelay && (r.mesh == nil || alpn != dp.ALPNMesh) {
		_ = qc.CloseWithError(0, "unknown protocol")
		return
	}
	r.vpc.ServeConn(vpcCtx, qc)
}

// listenVPC returns the listener of the QUIC socket of the VPC relay. The mesh
// dials from the same socket, so that the other relays see the address of this
// relay.
func (r *Relay) listenVPC(tr *quic.Transport) (*quic.EarlyListener, error) {
	if r.mesh != nil {
		if err := r.vpc.R.SetMesh(r.name, *r.mesh, tr, relayQUICConfig); err != nil {
			return nil, err
		}
	}
	ln, err := tr.ListenEarly(r.vpc.R.TLSConfig(&tls.Config{GetCertificate: r.getCert}), r.vpcListenConfig())
	if err != nil {
		return nil, fmt.Errorf("failed to create the VPC QUIC listener: %w", err)
	}
	return ln, nil
}

// Start serves VPC relay sessions until ctx ends. Then it drains: it tells the
// agents to move and keeps forwarding for the lame duck period.
func (r *Relay) Start(ctx context.Context) error {
	r.mu.Lock()
	vpcSet := r.vpc != nil
	r.mu.Unlock()
	if !vpcSet {
		return errors.New("relay has no VPC relay: call SetVPC before Start")
	}

	tr := &quic.Transport{Conn: r.vpcConn, StatelessResetKey: r.resetKey}
	defer func() { _ = tr.Close() }()
	// The connection goroutines end at vpcCancel.
	var conns sync.WaitGroup
	defer conns.Wait()
	// VPC relay sessions continue after ctx ends, until the drain ends: an agent
	// that did not move yet still gets its packets.
	vpcCtx, vpcCancel := context.WithCancel(context.Background())
	defer vpcCancel()
	ln, err := r.listenVPC(tr)
	if err != nil {
		return err
	}
	r.serving.Store(true)
	// Start waits for the root, so that its connections end first.
	conns.Go(func() { _ = r.vpc.R.Run(vpcCtx) })
	addr := ln.Addr().String()

	g, ctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		<-ctx.Done()

		r.mu.Lock()
		onDraining := r.onDraining
		lameDuck := r.lameDuck
		r.mu.Unlock()

		// Deregister first, while the relay still forwards: discovery must
		// stop handing this relay out before its agents are asked to move
		// elsewhere.
		if onDraining != nil {
			drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			onDraining(drainCtx)
			cancel()
		}

		// Tell VPC agents to move. The rest close when the lame duck ends.
		d := max(lameDuck, 5*time.Second)
		go func() {
			drainCtx, cancel := context.WithTimeout(context.Background(), d)
			defer cancel()
			r.vpc.Drain(drainCtx)
		}()

		if lameDuck > 0 {
			slog.Info("Relay draining; entering lame duck",
				slog.String("addr", addr),
				slog.Duration("lameDuck", lameDuck))
			// Keep forwarding until the lame duck expires so agents can bring
			// up replacement sessions while this relay still carries their
			// traffic.
			time.Sleep(lameDuck)
			slog.Info("Lame duck over; stopping relay", slog.String("addr", addr))
		} else {
			slog.Info("Stopping relay", slog.String("addr", addr))
		}
		r.serving.Store(false)
		return ln.Close()
	})

	g.Go(func() error {
		defer r.serving.Store(false)
		return accept(ln, func(qc *quic.Conn) { r.serveVPCConn(qc, vpcCtx) }, &conns)
	})
	slog.Info("Starting relay", slog.String("addr", addr))

	if err := g.Wait(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}

	// Invoke shutdown callback if set.
	r.mu.Lock()
	onShutdown := r.onShutdown
	r.mu.Unlock()

	if onShutdown != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		onShutdown(shutdownCtx)
	}

	return nil
}
