package envoy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/stretchr/testify/require"
)

func TestReadyCheckerCheck(t *testing.T) {
	listener := &Listener{Address: corev3.Address{Address: &corev3.Address_SocketAddress{
		SocketAddress: &corev3.SocketAddress{PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 8080}},
	}}}
	const open = `{"listener_statuses":[{"name":"http","local_address":{"socket_address":{"address":"0.0.0.0","port_value":8080}}}]}`

	for _, tc := range []struct {
		name string
		// body is the answer of the admin API. No body means no answer.
		body string
		// timeout is the time that the caller gives.
		timeout time.Duration
		want    bool
		wantErr bool
	}{
		{name: "listener is open", body: open, timeout: time.Minute, want: true},
		{name: "no listener", body: `{}`, timeout: time.Minute, wantErr: true},
		{name: "no answer and the request ends", timeout: 100 * time.Millisecond, wantErr: true},
		{name: "no answer and the request stays open", timeout: time.Minute, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stop := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.body == "" {
					<-stop
					return
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			defer close(stop)

			ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
			defer cancel()
			start := time.Now()
			got, err := NewReadyChecker(strings.TrimPrefix(srv.URL, "http://"), listener).Check(ctx)
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.wantErr, err != nil, "error: %v", err)
			require.Less(t, time.Since(start), min(tc.timeout, readyCheckTimeout)+time.Second)
		})
	}
}
