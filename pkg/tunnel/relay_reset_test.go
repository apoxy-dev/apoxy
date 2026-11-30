package tunnel_test

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/tunnel"
)

// TestRelay_StatelessResetAfterRestart restarts a relay on the same address.
// Only the same secret, the same name and a packet over 42 bytes give a reset.
func TestRelay_StatelessResetAfterRestart(t *testing.T) {
	const (
		secret = "relay-id-secret"
		relay  = "relay-a"
	)
	cases := []struct {
		name        string
		secretAfter string
		relayAfter  string
		write       bool
		wantReset   bool
	}{
		{name: "same relay, packet over 42 bytes", secretAfter: secret, relayAfter: relay, write: true, wantReset: true},
		{name: "same relay, keepalive only", secretAfter: secret, relayAfter: relay},
		{name: "different secret", secretAfter: "other-relay-id-secret", relayAfter: relay, write: true},
		{name: "different relay name", secretAfter: secret, relayAfter: "relay-b", write: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			old := &crashConn{PacketConn: pc}
			v := startVPCRelay(t, vpcRelayOpts{id: relay, secret: secret, quic: old})

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := quic.DialAddr(ctx, pc.LocalAddr().String(), v.agentTLS(t, "agent"), &quic.Config{
				EnableDatagrams: true,
				MaxIdleTimeout:  2 * time.Second,
				KeepAlivePeriod: 500 * time.Millisecond,
				// A path MTU probe is larger than 42 bytes and gets a reset.
				DisablePathMTUDiscovery: true,
			})
			require.NoError(t, err)
			defer conn.CloseWithError(0, "")
			// After a reply, the client sends only short header packets. The relay
			// sends no reset for a long header packet.
			v.startSession(t, conn, "agent")

			old.crash()
			pc2, err := net.ListenPacket("udp", pc.LocalAddr().String())
			require.NoError(t, err)
			t.Cleanup(func() { _ = pc2.Close() })
			startVPCRelay(t, vpcRelayOpts{id: tc.relayAfter, secret: tc.secretAfter, quic: pc2})

			if tc.write {
				str, err := conn.OpenStream()
				require.NoError(t, err)
				_, err = str.Write(make([]byte, 200))
				require.NoError(t, err)
			}

			select {
			case <-conn.Context().Done():
			case <-ctx.Done():
				t.Fatal("client connection did not close")
			}
			cause := context.Cause(conn.Context())
			if tc.wantReset {
				var reset *quic.StatelessResetError
				require.ErrorAs(t, cause, &reset)
			} else {
				var idle *quic.IdleTimeoutError
				require.ErrorAs(t, cause, &idle)
			}
		})
	}
}

func TestRelay_StatelessResetSecretEmpty(t *testing.T) {
	r := tunnel.NewRelay("relay-a", tls.Certificate{})
	require.Error(t, r.SetStatelessResetSecret(nil))
}

// crashConn is a relay socket that sends nothing after crash.
type crashConn struct {
	net.PacketConn
	dead atomic.Bool
}

func (c *crashConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.dead.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *crashConn) crash() {
	c.dead.Store(true)
	_ = c.PacketConn.Close()
}
