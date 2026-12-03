// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package translator

import (
	"testing"
	"time"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	dfpclusterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/clusters/dynamic_forward_proxy/v3"
	dfpfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_forward_proxy/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/apoxy-dev/apoxy/pkg/gateway/ir"
	"github.com/apoxy-dev/apoxy/pkg/gateway/xds/types"
)

// dfpClusterArgs builds the xdsClusterArgs that the dynamic forward proxy http
// filter passes to createDynamicForwardProxyCluster for a single Backend, mirroring
// (*dynamicForwardProxy).patchResources.
func dfpClusterArgs(name string, protocol ir.AppProtocol, family ir.DNSLookupFamily, tls *ir.TLSUpstreamConfig) *xdsClusterArgs {
	return &xdsClusterArgs{
		name: name,
		settings: []*ir.DestinationSetting{
			{
				Protocol:    protocol,
				AddressType: ptr.To(ir.DYNAMIC_PROXY),
				TLS:         tls,
				DynamicForwardProxy: &ir.DynamicForwardProxy{
					Name:            name,
					DNSLookupFamily: family,
				},
			},
		},
	}
}

// TestCreateDynamicForwardProxyCluster_ProtocolOptions reproduces the
// NetworkingProd1 dfp-backend-0e058897 rejection and asserts the fix. A
// core.apoxy.dev Backend with
//
//	dynamicProxy: { dnsCacheConfig: { dnsLookupFamily: v4_only } }
//	protocol: h2
//
// translates (api/.../route.go) to a DestinationSetting with Protocol=HTTP2 and a
// system-trust-store upstream TLS config. Once v0.11.22 began emitting
// typed_extension_protocol_options on the DFP cluster (to speak HTTP/2 upstream),
// Envoy's dynamic_forward_proxy cluster factory rejected the cluster:
//
//	"dynamic_forward_proxy cluster must have auto_sni and auto_san_validation true
//	 unless allow_insecure_cluster_options is set."
//
// because Envoy stops auto-injecting those defaults once the cluster carries typed
// HttpProtocolOptions. The cluster must therefore set both fields itself, while
// still honoring HTTP/2 and keeping its TLS transport socket (SAN validation
// preserved, no allow_insecure_cluster_options).
func TestCreateDynamicForwardProxyCluster_ProtocolOptions(t *testing.T) {
	tests := []struct {
		name         string
		clusterName  string
		protocol     ir.AppProtocol
		family       ir.DNSLookupFamily
		tls          *ir.TLSUpstreamConfig
		wantTypedOps bool // expect typed_extension_protocol_options on the cluster
		wantHTTP2    bool
		wantTLS      bool
		wantCurves   []string
	}{
		{
			// Exact production repro: dfp-backend-0e058897, protocol h2, v4_only.
			name:         "h2-over-tls-v4only",
			clusterName:  "dfp-backend-0e058897",
			protocol:     ir.HTTP2,
			family:       ir.V4Only,
			tls:          &ir.TLSUpstreamConfig{UseSystemTrustStore: true},
			wantTypedOps: true,
			wantHTTP2:    true,
			wantTLS:      true,
			wantCurves:   []string{"X25519MLKEM768", "X25519", "P-256", "P-384"},
		},
		{
			// h2c (cleartext HTTP/2) is also rejected by the same Envoy check once
			// typed options are present, even without TLS. auto_sni/auto_san_validation
			// are no-ops over cleartext but must still be set.
			name:         "h2c-cleartext",
			clusterName:  "dfp-backend-h2c",
			protocol:     ir.HTTP2,
			family:       ir.Auto,
			tls:          nil,
			wantTypedOps: true,
			wantHTTP2:    true,
			wantTLS:      false,
		},
		{
			// Plain HTTP/1.1 DFP backend emits no typed options, so Envoy keeps its
			// HTTP/1.1 upstream default and auto-injects auto_sni/auto_san_validation.
			name:         "http1-no-typed-options",
			clusterName:  "dfp-backend-http1",
			protocol:     ir.HTTP,
			family:       ir.Auto,
			tls:          nil,
			wantTypedOps: false,
			wantHTTP2:    false,
			wantTLS:      false,
		},
		{
			// protocol: tls (BackendProtoTLS) -> ir.HTTP + system-trust TLS, no HTTP/2.
			// Still emits no typed options, so the cluster relies on Envoy's auto-inject
			// of auto_sni/auto_san_validation onto the legacy field and is not rejected.
			// The TLS transport socket must still be present.
			name:         "tls-http1-no-typed-options",
			clusterName:  "dfp-backend-tls",
			protocol:     ir.HTTP,
			family:       ir.Auto,
			tls:          &ir.TLSUpstreamConfig{UseSystemTrustStore: true},
			wantTypedOps: false,
			wantHTTP2:    false,
			wantTLS:      true,
			wantCurves:   []string{"X25519MLKEM768", "X25519", "P-256", "P-384"},
		},
		{
			// The DFP cluster of a Backend with spec.tls.keyExchange: Classical
			// must send only the classical groups.
			name:         "tls-classical-key-exchange",
			clusterName:  "dfp-backend-classical",
			protocol:     ir.HTTP,
			family:       ir.Auto,
			tls:          &ir.TLSUpstreamConfig{UseSystemTrustStore: true, ECDHCurves: ir.ClassicalTLSECDHCurves()},
			wantTypedOps: false,
			wantHTTP2:    false,
			wantTLS:      true,
			wantCurves:   []string{"X25519", "P-256", "P-384"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tCtx := new(types.ResourceVersionTable)
			args := dfpClusterArgs(tc.clusterName, tc.protocol, tc.family, tc.tls)

			require.NoError(t, createDynamicForwardProxyCluster(args, tCtx))

			cluster := findXdsCluster(tCtx, tc.clusterName)
			require.NotNil(t, cluster, "expected DFP cluster %q to be created", tc.clusterName)

			if tc.wantTLS {
				require.NotNil(t, cluster.TransportSocket, "expected upstream TLS transport socket")
				var tlsCtx tlsv3.UpstreamTlsContext
				require.NoError(t, cluster.TransportSocket.GetTypedConfig().UnmarshalTo(&tlsCtx))
				params := tlsCtx.GetCommonTlsContext().GetTlsParams()
				require.NotNil(t, params, "expected TLS parameters on the DFP TLS socket")
				assert.Equal(t, tlsv3.TlsParameters_TLSv1_3, params.GetTlsMaximumProtocolVersion())
				assert.Equal(t, tc.wantCurves, params.GetEcdhCurves())
			} else {
				assert.Nil(t, cluster.TransportSocket, "did not expect TLS transport socket")
			}

			if !tc.wantTypedOps {
				assert.Empty(t, cluster.TypedExtensionProtocolOptions,
					"expected no typed extension protocol options (Envoy auto-injects auto_sni/auto_san_validation)")
				return
			}

			anyOpts, ok := cluster.TypedExtensionProtocolOptions[extensionOptionsKey]
			require.True(t, ok, "expected %s in typed extension protocol options", extensionOptionsKey)

			var hpo httpv3.HttpProtocolOptions
			require.NoError(t, anyOpts.UnmarshalTo(&hpo))

			if tc.wantHTTP2 {
				require.NotNil(t, hpo.GetExplicitHttpConfig().GetHttp2ProtocolOptions(),
					"expected upstream HTTP/2 protocol options for %s backend", tc.protocol)
			}

			// The contract Envoy's dynamic_forward_proxy factory enforces.
			uhp := hpo.GetUpstreamHttpProtocolOptions()
			require.NotNil(t, uhp, "DFP cluster must set upstream_http_protocol_options")
			assert.True(t, uhp.GetAutoSni(), "auto_sni must be true on the DFP cluster")
			assert.True(t, uhp.GetAutoSanValidation(), "auto_san_validation must be true on the DFP cluster")
		})
	}
}

// TestDNSCacheConfigRendersSettings checks the settings the DNS cache carries.
// The default host limit and the optional durations must all reach the config.
func TestDNSCacheConfigRendersSettings(t *testing.T) {
	cases := []struct {
		name             string
		dfp              *ir.DynamicForwardProxy
		wantNil          bool
		wantMaxHosts     uint32
		wantMinRefresh   time.Duration
		wantQueryTimeout time.Duration
	}{
		{
			name:    "nil dynamic forward proxy",
			dfp:     nil,
			wantNil: true,
		},
		{
			name:         "backend sets no limit",
			dfp:          &ir.DynamicForwardProxy{Name: "dynamic-proxy"},
			wantMaxHosts: defaultDNSCacheMaxHosts,
		},
		{
			name:         "backend sets a limit",
			dfp:          &ir.DynamicForwardProxy{Name: "dynamic-proxy", MaxHosts: ptr.To(uint32(4096))},
			wantMaxHosts: 4096,
		},
		{
			name: "backend sets the optional durations",
			dfp: &ir.DynamicForwardProxy{
				Name:              "dynamic-proxy",
				DNSMinRefreshRate: &metav1.Duration{Duration: 10 * time.Second},
				DNSQueryTimeout:   &metav1.Duration{Duration: 3 * time.Second},
			},
			wantMaxHosts:     defaultDNSCacheMaxHosts,
			wantMinRefresh:   10 * time.Second,
			wantQueryTimeout: 3 * time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := dnsCacheConfig(tc.dfp)
			if tc.wantNil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got.GetMaxHosts())
			assert.Equal(t, tc.wantMaxHosts, got.GetMaxHosts().GetValue())

			if tc.wantMinRefresh == 0 {
				assert.Nil(t, got.GetDnsMinRefreshRate())
			} else {
				assert.Equal(t, tc.wantMinRefresh, got.GetDnsMinRefreshRate().AsDuration())
			}
			if tc.wantQueryTimeout == 0 {
				assert.Nil(t, got.GetDnsQueryTimeout())
			} else {
				assert.Equal(t, tc.wantQueryTimeout, got.GetDnsQueryTimeout().AsDuration())
			}
		})
	}
}

// TestDNSCacheName checks that the cache name carries a hash of the settings.
// An edited Backend must arrive under a new name.
func TestDNSCacheName(t *testing.T) {
	base := func() *ir.DynamicForwardProxy {
		return &ir.DynamicForwardProxy{
			Name:              "dfp-backend-0e058897",
			DNSLookupFamily:   ir.V4Only,
			DNSRefreshRate:    &metav1.Duration{Duration: 5 * time.Second},
			DNSMinRefreshRate: &metav1.Duration{Duration: 10 * time.Second},
			HostTTL:           &metav1.Duration{Duration: time.Minute},
			MaxHosts:          ptr.To(uint32(2048)),
			DNSQueryTimeout:   &metav1.Duration{Duration: 3 * time.Second},
		}
	}

	cases := []struct {
		name     string
		edit     func(*ir.DynamicForwardProxy)
		wantSame bool
	}{
		{
			name:     "same settings",
			edit:     func(*ir.DynamicForwardProxy) {},
			wantSame: true,
		},
		{
			name: "lookup family",
			edit: func(dfp *ir.DynamicForwardProxy) { dfp.DNSLookupFamily = ir.All },
		},
		{
			name: "refresh rate",
			edit: func(dfp *ir.DynamicForwardProxy) { dfp.DNSRefreshRate = &metav1.Duration{Duration: 6 * time.Second} },
		},
		{
			name: "minimum refresh rate",
			edit: func(dfp *ir.DynamicForwardProxy) { dfp.DNSMinRefreshRate = nil },
		},
		{
			name: "host ttl",
			edit: func(dfp *ir.DynamicForwardProxy) { dfp.HostTTL = &metav1.Duration{Duration: 2 * time.Minute} },
		},
		{
			name: "maximum hosts",
			edit: func(dfp *ir.DynamicForwardProxy) { dfp.MaxHosts = ptr.To(uint32(4096)) },
		},
		{
			name: "query timeout",
			edit: func(dfp *ir.DynamicForwardProxy) { dfp.DNSQueryTimeout = &metav1.Duration{Duration: 4 * time.Second} },
		},
	}

	want := dnsCacheConfig(base()).GetName()
	require.Regexp(t, `^dfp-backend-0e058897-[0-9a-f]{8}$`, want)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dfp := base()
			tc.edit(dfp)
			got := dnsCacheConfig(dfp).GetName()

			if tc.wantSame {
				assert.Equal(t, want, got)
				return
			}
			assert.NotEqual(t, want, got, "an edited setting must rename the cache")
			assert.Regexp(t, `^dfp-backend-0e058897-[0-9a-f]{8}$`, got)
		})
	}
}

// TestDNSCacheNameFilterAndClusterAgree checks that the http filter and the
// cluster name the same DNS cache.
func TestDNSCacheNameFilterAndClusterAgree(t *testing.T) {
	const clusterName = "dfp-backend-0e058897"

	dfp := &ir.DynamicForwardProxy{
		Name:            clusterName,
		DNSLookupFamily: ir.V4Only,
		HostTTL:         &metav1.Duration{Duration: time.Minute},
	}
	route := &ir.HTTPRoute{
		Name: "first-route",
		Destination: &ir.RouteDestination{
			Name: clusterName,
			Settings: []*ir.DestinationSetting{
				{
					Protocol:            ir.HTTP,
					AddressType:         ptr.To(ir.DYNAMIC_PROXY),
					DynamicForwardProxy: dfp,
				},
			},
		},
	}

	filter, err := buildHCMDynamicForwardProxyFilter(route, dfp)
	require.NoError(t, err)
	var filterCfg dfpfilterv3.FilterConfig
	require.NoError(t, filter.GetTypedConfig().UnmarshalTo(&filterCfg))

	tCtx := new(types.ResourceVersionTable)
	args := &xdsClusterArgs{name: clusterName, settings: route.Destination.Settings}
	require.NoError(t, createDynamicForwardProxyCluster(args, tCtx))

	cluster := findXdsCluster(tCtx, clusterName)
	require.NotNil(t, cluster, "expected DFP cluster %q to be created", clusterName)
	var clusterCfg dfpclusterv3.ClusterConfig
	require.NoError(t, cluster.GetClusterType().GetTypedConfig().UnmarshalTo(&clusterCfg))

	assert.Equal(t,
		filterCfg.GetDnsCacheConfig().GetName(),
		clusterCfg.GetDnsCacheConfig().GetName(),
		"the filter and the cluster must name the same DNS cache")
	// The cluster keeps its own name, which routes point at.
	assert.Equal(t, clusterName, cluster.GetName())
	assert.NotEqual(t, clusterName, clusterCfg.GetDnsCacheConfig().GetName())
}

// TestBuildTypedExtensionProtocolOptions_NonDFP_NoAutoSNI guards the scope of the
// fix: only dynamic forward proxy clusters get auto_sni/auto_san_validation forced
// on. A normal HTTP/2 cluster must be left untouched so its (possibly explicit) SNI
// handling is not silently overridden and SAN validation behavior is unchanged.
func TestBuildTypedExtensionProtocolOptions_NonDFP_NoAutoSNI(t *testing.T) {
	args := &xdsClusterArgs{
		name:     "static-h2",
		settings: []*ir.DestinationSetting{{Protocol: ir.HTTP2}},
	}

	epo := buildTypedExtensionProtocolOptions(args)
	require.Contains(t, epo, extensionOptionsKey)

	var hpo httpv3.HttpProtocolOptions
	require.NoError(t, epo[extensionOptionsKey].UnmarshalTo(&hpo))

	assert.Nil(t, hpo.GetUpstreamHttpProtocolOptions(),
		"non-DFP clusters must not have upstream_http_protocol_options forced on")
}

// TestDynamicForwardProxyPatchRoute checks that a DFP route with a hostname
// rewrite gives the rewrite to its DFP filter. The filter resolves the Host
// before the router applies the route's host_rewrite_literal.
func TestDynamicForwardProxyPatchRoute(t *testing.T) {
	dfpDestination := &ir.RouteDestination{
		Name: "dfp-backend",
		Settings: []*ir.DestinationSetting{{
			AddressType:         ptr.To(ir.DYNAMIC_PROXY),
			DynamicForwardProxy: &ir.DynamicForwardProxy{Name: "dfp-backend"},
		}},
	}
	staticDestination := &ir.RouteDestination{
		Name:     "static-backend",
		Settings: []*ir.DestinationSetting{{Endpoints: []*ir.DestinationEndpoint{{Host: "httpbin.dev", Port: 443}}}},
	}

	cases := []struct {
		name            string
		destination     *ir.RouteDestination
		urlRewrite      *ir.URLRewrite
		wantCluster     string
		wantHostRewrite string
	}{
		{
			name:            "dfp route with a hostname rewrite",
			destination:     dfpDestination,
			urlRewrite:      &ir.URLRewrite{Hostname: ptr.To("httpbin.dev")},
			wantCluster:     "dfp-backend",
			wantHostRewrite: "httpbin.dev",
		},
		{
			name:        "dfp route with only a path rewrite",
			destination: dfpDestination,
			urlRewrite:  &ir.URLRewrite{Path: &ir.HTTPPathModifier{PrefixMatchReplace: ptr.To("/anything")}},
			wantCluster: "dfp-backend",
		},
		{
			name:        "dfp route without a rewrite",
			destination: dfpDestination,
			wantCluster: "dfp-backend",
		},
		{
			name:        "static route with a hostname rewrite",
			destination: staticDestination,
			urlRewrite:  &ir.URLRewrite{Hostname: ptr.To("httpbin.dev")},
			wantCluster: "static-backend",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			irRoute := &ir.HTTPRoute{Name: "route", Destination: tc.destination, URLRewrite: tc.urlRewrite}
			route := &routev3.Route{Action: &routev3.Route_Route{Route: &routev3.RouteAction{
				ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: tc.destination.Name},
			}}}

			require.NoError(t, (&dynamicForwardProxy{}).patchRoute(route, irRoute))

			assert.Equal(t, tc.wantCluster, route.GetRoute().GetCluster())
			filterAny, ok := route.GetTypedPerFilterConfig()[dynamicForwardProxyFilterName(irRoute)]
			require.True(t, ok, "the route must enable its DFP filter")
			var filterCfg routev3.FilterConfig
			require.NoError(t, filterAny.UnmarshalTo(&filterCfg))
			assert.False(t, filterCfg.GetDisabled())

			if tc.wantHostRewrite == "" {
				assert.Empty(t, filterCfg.GetConfig().GetTypeUrl(), "no per-route config without a hostname rewrite")
				return
			}
			var perRoute dfpfilterv3.PerRouteConfig
			require.NoError(t, filterCfg.GetConfig().UnmarshalTo(&perRoute))
			assert.Equal(t, tc.wantHostRewrite, perRoute.GetHostRewriteLiteral())
		})
	}
}
