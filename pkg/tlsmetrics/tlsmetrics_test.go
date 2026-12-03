package tlsmetrics_test

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/cryptoutils"
	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics"
	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics/tlsmetricstest"
)

func TestGroupLabel(t *testing.T) {
	cases := []struct {
		name string
		id   tls.CurveID
		want string
	}{
		{name: "hybrid post-quantum", id: tls.X25519MLKEM768, want: "X25519MLKEM768"},
		{name: "classic X25519", id: tls.X25519, want: "X25519"},
		{name: "NIST P-256", id: tls.CurveP256, want: "CurveP256"},
		{name: "NIST P-384", id: tls.CurveP384, want: "CurveP384"},
		{name: "no group", id: 0, want: "none"},
		{name: "GREASE value", id: 0x0a0a, want: "other"},
		{name: "group with no name", id: 0xfe00, want: "other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tlsmetrics.GroupLabel(tc.id))
		})
	}
}

// serverConfig returns a server config with a self-signed cert and the key exchange groups.
func serverConfig(t *testing.T, groups []tls.CurveID) *tls.Config {
	t.Helper()
	_, cert, err := cryptoutils.GenerateSelfSignedTLSCert("localhost")
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"test"}, CurvePreferences: groups}
}

// clientConfig returns a client config with the key exchange groups.
func clientConfig(groups []tls.CurveID) *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}, CurvePreferences: groups}
}

// tlsHandshake does a TLS 1.3 handshake over a pipe and returns the states of the server and of
// the client.
func tlsHandshake(t *testing.T, srvGroups, cliGroups []tls.CurveID) (tls.ConnectionState, tls.ConnectionState) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cc, sc := net.Pipe()
	defer cc.Close()
	defer sc.Close()
	srv := tls.Server(sc, serverConfig(t, srvGroups))
	cfg := clientConfig(cliGroups)
	cfg.MinVersion = tls.VersionTLS13
	cli := tls.Client(cc, cfg)
	errc := make(chan error, 1)
	go func() { errc <- cli.HandshakeContext(ctx) }()
	require.NoError(t, srv.HandshakeContext(ctx))
	require.NoError(t, <-errc)
	return srv.ConnectionState(), cli.ConnectionState()
}

// quicHandshake does a QUIC handshake on the loopback and returns the TLS states of the server and
// of the client.
func quicHandshake(t *testing.T, srvGroups, cliGroups []tls.CurveID) (tls.ConnectionState, tls.ConnectionState) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ln, err := quic.ListenAddr("127.0.0.1:0", serverConfig(t, srvGroups), nil)
	require.NoError(t, err)
	defer ln.Close()
	cli, err := quic.DialAddr(ctx, ln.Addr().String(), clientConfig(cliGroups), nil)
	require.NoError(t, err)
	defer cli.CloseWithError(0, "")
	srv, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer srv.CloseWithError(0, "")
	return srv.ConnectionState().TLS, cli.ConnectionState().TLS
}

// TestRecord does real handshakes and checks the count of the group that the server got in the
// controller-runtime registry, and the Debug log of the handshake.
func TestRecord(t *testing.T) {
	hybrid := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	classic := []tls.CurveID{tls.X25519}
	cases := []struct {
		name      string
		handshake func(*testing.T, []tls.CurveID, []tls.CurveID) (tls.ConnectionState, tls.ConnectionState)
		srv, cli  []tls.CurveID
		want      string // Empty means the group that the client got.
	}{
		{name: "TLS with hybrid groups", handshake: tlsHandshake, srv: hybrid, cli: hybrid, want: "X25519MLKEM768"},
		{name: "QUIC with hybrid groups", handshake: quicHandshake, srv: hybrid, cli: hybrid, want: "X25519MLKEM768"},
		{name: "TLS client with only X25519", handshake: tlsHandshake, srv: hybrid, cli: classic, want: "X25519"},
		{name: "QUIC client with only X25519", handshake: quicHandshake, srv: hybrid, cli: classic, want: "X25519"},
		{name: "TLS with default groups", handshake: tlsHandshake},
		{name: "QUIC with default groups", handshake: quicHandshake},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, cli := tc.handshake(t, tc.srv, tc.cli)
			want := tc.want
			if want == "" {
				want = tlsmetrics.GroupLabel(cli.CurveID)
			}
			before := tlsmetricstest.Counts(t, tlsmetrics.ChannelTunnel)
			logs := tlsmetricstest.CaptureLogs(t)
			remote := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4433}
			tlsmetrics.Record(tlsmetrics.ChannelTunnel, srv, remote)

			added := tlsmetricstest.Added(before, tlsmetricstest.Counts(t, tlsmetrics.ChannelTunnel))
			assert.Equal(t, map[string]float64{want: 1}, added)
			assert.Equal(t, []tlsmetricstest.Log{{
				Level: slog.LevelDebug, Channel: tlsmetrics.ChannelTunnel, Group: want, Remote: "192.0.2.1:4433",
			}}, logs(tlsmetrics.ChannelTunnel))
		})
	}
}

// TestRecordRemote checks the remote of the handshake log, also with no address.
func TestRecordRemote(t *testing.T) {
	cases := []struct {
		name   string
		remote net.Addr
		want   string
	}{
		{name: "UDP address", remote: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4433}, want: "192.0.2.1:4433"},
		{name: "no address", remote: nil, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := tlsmetricstest.CaptureLogs(t)
			tlsmetrics.Record(tlsmetrics.ChannelRelayAgent, tls.ConnectionState{CurveID: tls.X25519}, tc.remote)
			got := logs(tlsmetrics.ChannelRelayAgent)
			require.Len(t, got, 1)
			assert.Equal(t, tc.want, got[0].Remote)
		})
	}
}
