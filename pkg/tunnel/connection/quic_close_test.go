package connection

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"sync"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

// fakeCloseReason is the close reason that the peer sends.
const fakeCloseReason = "fake-close-reason-for-log-test"

// TestQUICCloseAttrs checks the log attributes of QUIC errors.
func TestQUICCloseAttrs(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "an application error",
			err:  fmt.Errorf("failed to serve: %w", &quic.ApplicationError{Remote: true, ErrorCode: 0x10c, ErrorMessage: fakeCloseReason}),
			want: "type=application code=268 remote=true",
		},
		{
			name: "a transport error",
			err:  fmt.Errorf("failed to serve: %w", &quic.TransportError{Remote: true, ErrorCode: quic.ProtocolViolation, ErrorMessage: fakeCloseReason}),
			want: "type=transport code=10 remote=true",
		},
		{
			name: "an HTTP/3 error",
			err:  fmt.Errorf("failed to serve: %w", &http3.Error{Remote: false, ErrorCode: http3.ErrCodeFrameError, ErrorMessage: fakeCloseReason}),
			want: "type=http3 code=262 remote=false",
		},
		{
			name: "an error of another type",
			err:  errors.New("server closed"),
			want: `error="server closed"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			slog.New(slog.NewTextHandler(&buf, nil)).Error("Failed to serve QUIC connection", QUICCloseAttrs(tc.err)...)
			require.Contains(t, buf.String(), tc.want)
			require.NotContains(t, buf.String(), fakeCloseReason)
		})
	}
}

// lockedBuffer is a bytes.Buffer that is safe for concurrent writes and reads.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (lb *lockedBuffer) Write(data []byte) (int, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.buf.Write(data)
}

func (lb *lockedBuffer) String() string {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.buf.String()
}

// closeReasonConn is a connection whose reads and writes fail with err.
type closeReasonConn struct{ err error }

func (conn *closeReasonConn) String() string                     { return "close-reason-conn" }
func (conn *closeReasonConn) Close() error                       { return nil }
func (conn *closeReasonConn) ReadPacket([]byte) (int, error)     { return 0, conn.err }
func (conn *closeReasonConn) WritePacket([]byte) ([]byte, error) { return nil, conn.err }

// TestConnLogsHaveNoCloseReason checks the logs of the mux read loop and of the send queue.
func TestConnLogsHaveNoCloseReason(t *testing.T) {
	cases := []struct {
		name string
		run  func(conn *closeReasonConn)
		want string
	}{
		{
			name: "a read that ends the connection",
			run: func(conn *closeReasonConn) {
				newMuxedConn().readFromConn(conn, newAsyncSendConn(conn, "fake-addr", nil))
			},
			want: "Connection closed, removing from mux",
		},
		{
			name: "a write from the send queue that fails",
			run: func(conn *closeReasonConn) {
				sender := newAsyncSendConn(conn, "fake-addr", nil)
				defer sender.Close()
				pkt := make([]byte, 20)
				sender.send(&pkt)
			},
			want: "WritePacket failed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuffer{}
			prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
			slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() {
				slog.SetDefault(prev)
				log.SetOutput(prevOut)
				log.SetFlags(prevFlags)
			})

			tc.run(&closeReasonConn{err: fmt.Errorf("stream closed: %w",
				&quic.ApplicationError{Remote: true, ErrorCode: 0x10c, ErrorMessage: fakeCloseReason})})

			out := logs.String()
			require.Contains(t, out, tc.want)
			require.Contains(t, out, "type=application code=268 remote=true")
			require.NotContains(t, out, fakeCloseReason)
		})
	}
}
