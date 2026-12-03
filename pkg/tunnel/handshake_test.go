package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/cryptoutils"
	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics"
	"github.com/apoxy-dev/apoxy/pkg/tlsmetrics/tlsmetricstest"
)

// TestRecordHandshake checks recordHandshake on connections from the early listener. It waits for
// a handshake that is not complete, counts each completed handshake one time with the group of
// the client, also when the connection closed before the count, and returns with no count when
// the handshake fails.
func TestRecordHandshake(t *testing.T) {
	cases := []struct {
		name string
		// hold makes the client hold its check of the server until the recorder runs.
		hold bool
		// reject makes the held check fail, so the handshake fails.
		reject bool
		// closeBefore makes the client close the connection before the recorder runs.
		closeBefore bool
	}{
		{name: "handshake completes after the recorder starts", hold: true},
		{name: "connection closed after the handshake", closeBefore: true},
		{name: "failed handshake", hold: true, reject: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, cert, err := cryptoutils.GenerateSelfSignedTLSCert("localhost")
			require.NoError(t, err)
			ln, err := quic.ListenAddrEarly("127.0.0.1:0",
				&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"test"}}, nil)
			require.NoError(t, err)
			defer ln.Close()
			before := tlsmetricstest.Counts(t, tlsmetrics.ChannelTunnel)

			release := make(chan struct{})
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			cliConf := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}}
			if tc.hold {
				cliConf.VerifyConnection = func(tls.ConnectionState) error {
					<-release
					if tc.reject {
						return errors.New("server rejected by the test")
					}
					return nil
				}
			}
			type dialed struct {
				c   *quic.Conn
				err error
			}
			dialc := make(chan dialed, 1)
			go func() {
				c, err := quic.DialAddr(ctx, ln.Addr().String(), cliConf, nil)
				if err == nil {
					t.Cleanup(func() { _ = c.CloseWithError(0, "") })
				}
				dialc <- dialed{c, err}
			}()
			srv, err := ln.Accept(ctx)
			require.NoError(t, err)
			defer srv.CloseWithError(0, "")

			if tc.closeBefore {
				d := <-dialc
				require.NoError(t, d.err)
				dialc <- d
				select {
				case <-srv.HandshakeComplete():
				case <-ctx.Done():
					t.Fatal("no handshake")
				}
				require.NoError(t, d.c.CloseWithError(0, ""))
				select {
				case <-srv.Context().Done():
				case <-ctx.Done():
					t.Fatal("the server did not close")
				}
			}

			done := make(chan struct{})
			go func() {
				recordHandshake(srv)
				close(done)
			}()
			if tc.hold {
				time.Sleep(100 * time.Millisecond)
				select {
				case <-done:
					t.Fatal("recordHandshake returned before the end of the handshake")
				default:
				}
				assert.Empty(t, tlsmetricstest.Added(before, tlsmetricstest.Counts(t, tlsmetrics.ChannelTunnel)),
					"count before the end of the handshake")
				close(release)
			}
			want := map[string]float64{}
			d := <-dialc
			if tc.reject {
				require.Error(t, d.err)
			} else {
				require.NoError(t, d.err)
				want[tlsmetrics.GroupLabel(d.c.ConnectionState().TLS.CurveID)] = 1
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("recordHandshake did not return")
			}
			assert.Equal(t, want, tlsmetricstest.Added(before, tlsmetricstest.Counts(t, tlsmetrics.ChannelTunnel)))
		})
	}
}
