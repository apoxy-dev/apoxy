package runner

import (
	"context"
	"errors"
	"testing"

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

// fakeHooks is an extension client. Its listener hook fails when fail is set,
// and otherwise sets the stat prefix to hookedStatPrefix.
type fakeHooks struct {
	extension.EnvoyGatewayExtensionClient

	fail bool
}

func (f *fakeHooks) PostHTTPListenerModify(
	_ context.Context,
	req *extension.PostHTTPListenerModifyRequest,
	_ ...grpc.CallOption,
) (*extension.PostHTTPListenerModifyResponse, error) {
	if f.fail {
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
		// before the failed translation for newPort.
		publishOld bool
		// wantPort is the port of the published listener at the end. 0
		// means that no snapshot is published.
		wantPort uint32
	}{
		{
			name:     "failing hook on the first run publishes no snapshot",
			wantPort: 0,
		},
		{
			name:       "failing hook keeps the last good snapshot",
			publishOld: true,
			wantPort:   oldPort,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			hooks := &fakeHooks{}
			xds := new(message.Xds)
			r := New(&Config{
				Xds:             xds,
				ExtensionServer: &translator.ExtensionServer{EnvoyGatewayExtensionClient: hooks},
			})

			if tc.publishOld {
				require.NoError(t, r.translateAndStore(ctx, key, testIR(oldPort)))
			}
			hooks.fail = true
			require.Error(t, r.translateAndStore(ctx, key, testIR(newPort)))

			l := published(xds, key)
			require.Equal(t, tc.wantPort, port(l))
			if l != nil {
				require.Equal(t, hookedStatPrefix, l.GetStatPrefix(), "published listener does not have the hook changes")
			}
		})
	}
}
