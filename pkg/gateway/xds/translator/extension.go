// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

// Extension.go contains functions to encapsulate all of the logic in handling interacting with
// Extensions for Envoy Gateway when performing xDS translation

package translator

import (
	"context"
	"log/slog"
	"time"

	"github.com/apoxy-dev/apoxy/pkg/gateway/ir"
	"github.com/apoxy-dev/apoxy/pkg/gateway/xds/types"
	"github.com/apoxy-dev/apoxy/pkg/log"
	"github.com/envoyproxy/gateway/proto/extension"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// hookCallTimeout is the deadline of one extension hook call. The hook server
// runs in the same process, so a call is fast unless the process gets almost
// no CPU. A failed call delays the snapshot until the next try, so the
// deadline is long enough for a slow process and still ends a call that hangs.
const hookCallTimeout = 10 * time.Second

// ExtensionServer encapsulates the logic for interacting with Extensions for
// Envoy Gateway when performing xDS translation.
type ExtensionServer struct {
	extension.EnvoyGatewayExtensionClient

	// FailOpen indicates whether xDS translation should continue if an extension
	// fails to respond. When it is false, a failed hook call fails the
	// translation: the runner keeps the last snapshot and tries again.
	FailOpen bool
}

type ExtensionServerOption func(*extensionServerOptions)

type extensionServerOptions struct {
	FailOpen bool
	Creds    credentials.TransportCredentials
}

// WithExtensionFailOpen sets the fail open option for the extension server.
func WithExtensionFailOpen(failOpen bool) func(*extensionServerOptions) {
	return func(opts *extensionServerOptions) {
		opts.FailOpen = failOpen
	}
}

// WithExtensionCreds sets the credentials for the extension server.
func WithExtensionCreds(creds credentials.TransportCredentials) func(*extensionServerOptions) {
	return func(opts *extensionServerOptions) {
		opts.Creds = creds
	}
}

// NewExtensionServer dials the extension server at the given address and returns a new ExtensionServer instance.
func NewExtensionServer(addr string, opts ...ExtensionServerOption) (*ExtensionServer, error) {
	options := &extensionServerOptions{}
	for _, opt := range opts {
		opt(options)
	}
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(options.Creds),
		// Do not let the channel go idle. A translation can come many hours
		// after the last one. After the idle timeout, the first call must
		// resolve, connect and do the handshake again inside its deadline.
		grpc.WithIdleTimeout(0),
	)
	if err != nil {
		return nil, err
	}
	return &ExtensionServer{
		EnvoyGatewayExtensionClient: extension.NewEnvoyGatewayExtensionClient(conn),
		FailOpen:                    options.FailOpen,
	}, nil
}

func translateUnstructuredToUnstructuredBytes(e []*unstructured.Unstructured) ([]*extension.ExtensionResource, error) {
	extensionResourceBytes := []*extension.ExtensionResource{}
	for _, res := range e {
		if res != nil {
			unstructuredBytes, err := res.MarshalJSON()
			// This is probably a programming error, but just return the unmodified route if so.
			if err != nil {
				slog.Error("failed to marshal unstructured resource", "error", err)
				return nil, err
			}

			extensionResourceBytes = append(extensionResourceBytes,
				&extension.ExtensionResource{
					UnstructuredBytes: unstructuredBytes,
				},
			)
		}
	}
	return extensionResourceBytes, nil
}

func processExtensionPostListenerHook(
	ctx context.Context,
	tCtx *types.ResourceVersionTable,
	xdsListener *listenerv3.Listener,
	extensionRefs []*ir.UnstructuredRef,
	c extension.EnvoyGatewayExtensionClient,
) error {
	log := log.DefaultLogger

	unstructuredResources := make([]*unstructured.Unstructured, len(extensionRefs))
	for refIdx, ref := range extensionRefs {
		unstructuredResources[refIdx] = ref.Object
	}
	extensionResources, err := translateUnstructuredToUnstructuredBytes(unstructuredResources)
	if err != nil {
		return err
	}
	log.Debug("Processing extension post listener hook", "listener", xdsListener.Name)
	ctx, cancel := context.WithTimeout(ctx, hookCallTimeout)
	defer cancel()
	resp, err := c.PostHTTPListenerModify(ctx,
		&extension.PostHTTPListenerModifyRequest{
			Listener: xdsListener,
			PostListenerContext: &extension.PostHTTPListenerExtensionContext{
				ExtensionResources: extensionResources,
			},
		},
	)
	if err != nil {
		return err
	}
	if resp.Listener != nil {
		// Use the resource table to update the listener with the modified version returned by the extension
		// We're assuming that Listener names are unique.
		if err := tCtx.AddOrReplaceXdsResource(
			resourcev3.ListenerType,
			resp.Listener,
			func(existing, new cachetypes.Resource) bool {
				oldListener := existing.(*listenerv3.Listener)
				newListener := new.(*listenerv3.Listener)
				if newListener == nil || oldListener == nil {
					return false
				}
				if oldListener.Name == newListener.Name {
					return true
				}
				return false
			},
		); err != nil {
			return err
		}
	}

	return nil
}

// processExtensionPostRouteHook calls PostRouteModify on the extension server
// for each route in every RouteConfiguration, allowing the extension to inject
// per-route metadata (e.g., project_id into filter_metadata).
func processExtensionPostRouteHook(
	ctx context.Context,
	tCtx *types.ResourceVersionTable,
	c extension.EnvoyGatewayExtensionClient,
) error {
	log := log.DefaultLogger

	for _, r := range tCtx.XdsResources[resourcev3.RouteType] {
		routeCfg := r.(*routev3.RouteConfiguration)
		for vhIdx := range routeCfg.GetVirtualHosts() {
			vh := routeCfg.VirtualHosts[vhIdx]
			for i, route := range vh.GetRoutes() {
				log.Debug("Processing extension post route hook", "route", route.GetName())
				reqCtx, cancel := context.WithTimeout(ctx, hookCallTimeout)
				resp, err := c.PostRouteModify(reqCtx, &extension.PostRouteModifyRequest{
					Route: route,
				})
				cancel()
				if err != nil {
					return err
				}
				if resp.GetRoute() != nil {
					vh.Routes[i] = resp.GetRoute()
				}
			}

			log.Debug("Processing extension post virtual host hook", "virtualHost", vh.GetName())
			vhCtx, vhCancel := context.WithTimeout(ctx, hookCallTimeout)
			vhResp, err := c.PostVirtualHostModify(vhCtx, &extension.PostVirtualHostModifyRequest{
				VirtualHost: vh,
			})
			vhCancel()
			if err != nil {
				return err
			}
			if vhResp.GetVirtualHost() != nil {
				routeCfg.VirtualHosts[vhIdx] = vhResp.GetVirtualHost()
			}
		}
	}

	return nil
}

// processExtensionPostTranslateHook calls PostTranslateModify on the extension
// server with all translated xDS clusters, allowing the extension to modify
// or add clusters (e.g., to set per-project DNS resolver ports or inject an
// OTEL collector cluster for access logging).
func processExtensionPostTranslateHook(
	ctx context.Context,
	tCtx *types.ResourceVersionTable,
	c extension.EnvoyGatewayExtensionClient,
) error {
	clusters := tCtx.XdsResources[resourcev3.ClusterType]

	log.DefaultLogger.Info("Processing extension post translate hook", "clusters", len(clusters))

	clusterProtos := make([]*clusterv3.Cluster, len(clusters))
	for i, r := range clusters {
		clusterProtos[i] = r.(*clusterv3.Cluster)
	}

	reqCtx, cancel := context.WithTimeout(ctx, hookCallTimeout)
	defer cancel()
	resp, err := c.PostTranslateModify(reqCtx, &extension.PostTranslateModifyRequest{
		Clusters: clusterProtos,
	})
	if err != nil {
		return err
	}

	// Replace clusters with modified versions from the extension server.
	// The extension may add new clusters (e.g., OTEL collector) even when
	// the translation produced none.
	if resp.GetClusters() != nil {
		newClusters := make([]cachetypes.Resource, len(resp.GetClusters()))
		for i, c := range resp.GetClusters() {
			newClusters[i] = c
		}
		// The resource map is nil when the translation produced no
		// resources at all. Initialize it before the assignment.
		if tCtx.XdsResources == nil {
			tCtx.XdsResources = make(types.XdsResources)
		}
		tCtx.XdsResources[resourcev3.ClusterType] = newClusters
	}

	return nil
}
