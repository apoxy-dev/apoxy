// Package dnscluster builds and reads Envoy clusters that find their
// endpoints with DNS through the envoy.cluster.dns extension.
//
// The DNS settings go in the DnsCluster config and not in the Cluster: Envoy
// logs a deprecation warning for each cluster that sets them in the Cluster,
// at each CDS push.
package dnscluster

import (
	"fmt"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	dnsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/clusters/dns/v3"
	caresv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/network/dns_resolver/cares/v3"
	"google.golang.org/protobuf/types/known/anypb"
)

const (
	// TypeName is the Envoy name of the DNS cluster extension.
	TypeName = "envoy.cluster.dns"
	// CaresResolverName is the Envoy name of the c-ares DNS resolver.
	CaresResolverName = "envoy.network.dns_resolver.cares"
)

// ClusterType returns the cluster discovery type that applies cfg.
func ClusterType(cfg *dnsv3.DnsCluster) (*clusterv3.Cluster_ClusterType, error) {
	typed, err := anypb.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal the DNS cluster config: %w", err)
	}
	return &clusterv3.Cluster_ClusterType{
		ClusterType: &clusterv3.Cluster_CustomClusterType{
			Name:        TypeName,
			TypedConfig: typed,
		},
	}, nil
}

// Config returns the DnsCluster config of c, or nil when c is not a DNS
// cluster.
func Config(c *clusterv3.Cluster) (*dnsv3.DnsCluster, error) {
	ct := c.GetClusterType()
	if ct.GetName() != TypeName {
		return nil, nil
	}
	cfg := &dnsv3.DnsCluster{}
	if err := ct.GetTypedConfig().UnmarshalTo(cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal the DNS cluster config: %w", err)
	}
	return cfg, nil
}

// CaresResolver returns the config of a c-ares resolver that sends its
// queries to the given servers.
func CaresResolver(servers ...*corev3.Address) (*corev3.TypedExtensionConfig, error) {
	typed, err := anypb.New(&caresv3.CaresDnsResolverConfig{Resolvers: servers})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal the c-ares resolver config: %w", err)
	}
	return &corev3.TypedExtensionConfig{
		Name:        CaresResolverName,
		TypedConfig: typed,
	}, nil
}
