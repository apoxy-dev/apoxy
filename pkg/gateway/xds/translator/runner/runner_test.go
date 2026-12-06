package runner

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/envoyproxy/gateway/proto/extension"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	"github.com/apoxy-dev/apoxy/pkg/gateway/ir"
	"github.com/apoxy-dev/apoxy/pkg/gateway/message"
	"github.com/apoxy-dev/apoxy/pkg/gateway/xds/translator"
)

// hookedStatPrefix marks a listener that the listener hook changed.
const hookedStatPrefix = "hooked"

// fakeHooks is an extension client. The listener hook fails for the number
// of calls in fails (-1 makes all calls fail). Each call that does not fail
// sets the stat prefix of the listener to hookedStatPrefix. The other hooks
// change nothing.
type fakeHooks struct {
	extension.EnvoyGatewayExtensionClient

	mu    sync.Mutex
	fails int
	calls int
}

func (f *fakeHooks) setFails(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fails = n
	f.calls = 0
}

func (f *fakeHooks) listenerCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeHooks) PostHTTPListenerModify(
	_ context.Context,
	req *extension.PostHTTPListenerModifyRequest,
	_ ...grpc.CallOption,
) (*extension.PostHTTPListenerModifyResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fails != 0 {
		if f.fails > 0 {
			f.fails--
		}
		return nil, errors.New("deadline exceeded")
	}
	l := proto.Clone(req.Listener).(*listenerv3.Listener)
	l.StatPrefix = hookedStatPrefix
	return &extension.PostHTTPListenerModifyResponse{Listener: l}, nil
}

func (f *fakeHooks) PostRouteModify(
	context.Context, *extension.PostRouteModifyRequest, ...grpc.CallOption,
) (*extension.PostRouteModifyResponse, error) {
	return &extension.PostRouteModifyResponse{}, nil
}

func (f *fakeHooks) PostVirtualHostModify(
	context.Context, *extension.PostVirtualHostModifyRequest, ...grpc.CallOption,
) (*extension.PostVirtualHostModifyResponse, error) {
	return &extension.PostVirtualHostModifyResponse{}, nil
}

func (f *fakeHooks) PostTranslateModify(
	context.Context, *extension.PostTranslateModifyRequest, ...grpc.CallOption,
) (*extension.PostTranslateModifyResponse, error) {
	return &extension.PostTranslateModifyResponse{}, nil
}

// testIR returns an IR with one HTTP listener on port.
func testIR(port uint32) *ir.Xds {
	return &ir.Xds{
		HTTP: []*ir.HTTPListener{{
			CoreListenerDetails: ir.CoreListenerDetails{
				Name:    "default/http",
				Address: "0.0.0.0",
				Port:    port,
			},
			Hostnames: []string{"*"},
			Routes: []*ir.HTTPRoute{{
				Name:     "route",
				Hostname: "*",
				Destination: &ir.RouteDestination{
					Name: "route-dest",
					Settings: []*ir.DestinationSetting{{
						Endpoints: []*ir.DestinationEndpoint{{Host: "1.2.3.4", Port: 8080}},
					}},
				},
			}},
		}},
	}
}

// published returns the published listener of key, or nil when no snapshot
// is published.
func published(xds *message.Xds, key string) *listenerv3.Listener {
	res, ok := xds.Load(key)
	if !ok {
		return nil
	}
	listeners := res.XdsResources[resourcev3.ListenerType]
	if len(listeners) != 1 {
		return nil
	}
	return listeners[0].(*listenerv3.Listener)
}

func port(l *listenerv3.Listener) uint32 {
	return l.GetAddress().GetSocketAddress().GetPortValue()
}

func TestRunnerFailedHookKeepsLastSnapshot(t *testing.T) {
	const (
		key     = "default/default"
		oldPort = 10080
		newPort = 10081
	)

	cases := []struct {
		name string
		// publishOld publishes a snapshot for oldPort with a passing hook
		// before the IR for newPort arrives.
		publishOld bool
		// fails is the number of failed listener hook calls for the IR of
		// newPort. -1 makes all calls fail.
		fails int
		// wantPort is the port of the published listener at the end. 0
		// means that no snapshot is published.
		wantPort uint32
	}{
		{
			name:     "failing hook on the first run publishes no snapshot",
			fails:    -1,
			wantPort: 0,
		},
		{
			name:       "failing hook keeps the last good snapshot",
			publishOld: true,
			fails:      -1,
			wantPort:   oldPort,
		},
		{
			name:     "passing hook after a failure on the first run publishes the snapshot",
			fails:    1,
			wantPort: newPort,
		},
		{
			name:       "passing hook after a failure replaces the last good snapshot",
			publishOld: true,
			fails:      1,
			wantPort:   newPort,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			hooks := &fakeHooks{}
			xdsIR := new(message.XdsIR)
			xds := new(message.Xds)
			r := New(&Config{
				XdsIR:           xdsIR,
				Xds:             xds,
				ExtensionServer: &translator.ExtensionServer{EnvoyGatewayExtensionClient: hooks},
			})
			require.NoError(t, r.Start(ctx))

			if tc.publishOld {
				xdsIR.Store(key, testIR(oldPort))
				require.Eventually(t, func() bool {
					return port(published(xds, key)) == oldPort
				}, 5*time.Second, 10*time.Millisecond)
			}

			hooks.setFails(tc.fails)
			xdsIR.Store(key, testIR(newPort))

			if tc.fails < 0 {
				// Wait for the first call and one retry.
				require.Eventually(t, func() bool {
					return hooks.listenerCalls() >= 2
				}, 5*time.Second, 10*time.Millisecond)
			} else {
				require.Eventually(t, func() bool {
					return port(published(xds, key)) == tc.wantPort
				}, 5*time.Second, 10*time.Millisecond)
				require.Equal(t, tc.fails+1, hooks.listenerCalls())
			}

			l := published(xds, key)
			require.Equal(t, tc.wantPort, port(l))
			if l != nil {
				require.Equal(t, hookedStatPrefix, l.GetStatPrefix(), "published listener does not have the hook changes")
			}
		})
	}
}
