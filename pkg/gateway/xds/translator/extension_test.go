// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package translator

import (
	"context"
	"testing"
	"time"

	"github.com/envoyproxy/gateway/proto/extension"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/apoxy-dev/apoxy/pkg/gateway/ir"
	"github.com/apoxy-dev/apoxy/pkg/gateway/xds/types"
)

// fakeExtensionClient returns a fixed set of clusters from the
// PostTranslateModify hook.
type fakeExtensionClient struct {
	extension.EnvoyGatewayExtensionClient

	clusters []*clusterv3.Cluster
}

func (c *fakeExtensionClient) PostTranslateModify(
	ctx context.Context,
	req *extension.PostTranslateModifyRequest,
	_ ...grpc.CallOption,
) (*extension.PostTranslateModifyResponse, error) {
	return &extension.PostTranslateModifyResponse{Clusters: c.clusters}, nil
}

func TestProcessExtensionPostTranslateHook(t *testing.T) {
	added := &clusterv3.Cluster{Name: "extension-added-cluster"}

	cases := []struct {
		name string
		tCtx *types.ResourceVersionTable
	}{
		{
			// The translation produced no resources, so the resource
			// map is nil. The hook must not panic on the assignment.
			name: "nil resource map",
			tCtx: &types.ResourceVersionTable{},
		},
		{
			name: "existing clusters",
			tCtx: &types.ResourceVersionTable{
				XdsResources: types.XdsResources{
					resourcev3.ClusterType: {&clusterv3.Cluster{Name: "existing"}},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &fakeExtensionClient{clusters: []*clusterv3.Cluster{added}}
			err := processExtensionPostTranslateHook(context.Background(), tc.tCtx, c)
			require.NoError(t, err)
			got := tc.tCtx.XdsResources[resourcev3.ClusterType]
			require.Len(t, got, 1)
			require.Equal(t, added.Name, got[0].(*clusterv3.Cluster).Name)
		})
	}
}

// deadlineClient records the deadline and the context error of each
// extension hook call.
type deadlineClient struct {
	extension.EnvoyGatewayExtensionClient

	deadlines []time.Time
	errs      []error
}

func (c *deadlineClient) record(ctx context.Context) {
	d, _ := ctx.Deadline()
	c.deadlines = append(c.deadlines, d)
	c.errs = append(c.errs, ctx.Err())
}

func (c *deadlineClient) PostHTTPListenerModify(
	ctx context.Context, _ *extension.PostHTTPListenerModifyRequest, _ ...grpc.CallOption,
) (*extension.PostHTTPListenerModifyResponse, error) {
	c.record(ctx)
	return &extension.PostHTTPListenerModifyResponse{}, nil
}

func (c *deadlineClient) PostRouteModify(
	ctx context.Context, _ *extension.PostRouteModifyRequest, _ ...grpc.CallOption,
) (*extension.PostRouteModifyResponse, error) {
	c.record(ctx)
	return &extension.PostRouteModifyResponse{}, nil
}

func (c *deadlineClient) PostVirtualHostModify(
	ctx context.Context, _ *extension.PostVirtualHostModifyRequest, _ ...grpc.CallOption,
) (*extension.PostVirtualHostModifyResponse, error) {
	c.record(ctx)
	return &extension.PostVirtualHostModifyResponse{}, nil
}

func (c *deadlineClient) PostTranslateModify(
	ctx context.Context, _ *extension.PostTranslateModifyRequest, _ ...grpc.CallOption,
) (*extension.PostTranslateModifyResponse, error) {
	c.record(ctx)
	return &extension.PostTranslateModifyResponse{}, nil
}

func TestTranslateHooksShareOneDeadline(t *testing.T) {
	c := &deadlineClient{}
	tr := &Translator{
		Ctx:             context.Background(),
		ExtensionServer: &ExtensionServer{EnvoyGatewayExtensionClient: c},
	}
	xdsIR := &ir.Xds{
		HTTP: []*ir.HTTPListener{{
			CoreListenerDetails: ir.CoreListenerDetails{
				Name:    "default/http",
				Address: "0.0.0.0",
				Port:    10080,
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

	start := time.Now()
	_, err := tr.Translate(xdsIR)
	require.NoError(t, err)
	end := time.Now()

	// Listener, route, virtual host and cluster hooks.
	require.Len(t, c.deadlines, 4)
	for i, d := range c.deadlines {
		require.True(t, d.Equal(c.deadlines[0]), "hook calls have different deadlines")
		require.NoError(t, c.errs[i], "hook call %d got a done context", i)
	}
	require.WithinRange(t, c.deadlines[0], start.Add(hookTimeout), end.Add(hookTimeout))
}
