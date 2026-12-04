package dnscluster

import (
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	dnsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/clusters/dns/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestConfig(t *testing.T) {
	cfg := &dnsv3.DnsCluster{DnsRefreshRate: durationpb.New(5 * time.Second)}
	dnsType, err := ClusterType(cfg)
	if err != nil {
		t.Fatal(err)
	}
	other, err := anypb.New(&dnsv3.DnsCluster{})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		cluster *clusterv3.Cluster
		want    *dnsv3.DnsCluster
	}{
		{
			name:    "dns cluster",
			cluster: &clusterv3.Cluster{ClusterDiscoveryType: dnsType},
			want:    cfg,
		},
		{
			name: "eds cluster",
			cluster: &clusterv3.Cluster{
				ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_EDS},
			},
		},
		{
			name: "other cluster type",
			cluster: &clusterv3.Cluster{
				ClusterDiscoveryType: &clusterv3.Cluster_ClusterType{
					ClusterType: &clusterv3.Cluster_CustomClusterType{
						Name:        "envoy.clusters.aggregate",
						TypedConfig: other,
					},
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Config(tc.cluster)
			if err != nil {
				t.Fatal(err)
			}
			if !proto.Equal(got, tc.want) {
				t.Errorf("Config() = %v, want %v", got, tc.want)
			}
		})
	}
}
