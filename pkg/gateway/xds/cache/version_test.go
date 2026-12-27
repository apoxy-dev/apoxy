package cache

import (
	"context"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/gateway/xds/types"
)

func TestNewSnapshotVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		last int64
		want string
	}{
		{name: "first", last: 0, want: "1"},
		{name: "next", last: 41, want: "42"},
		{name: "wraps at the maximum", last: math.MaxInt64, want: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := NewSnapshotCache(true, slog.Default(), nil).(*snapshotCache)
			sc.snapshotVersion = tc.last
			prefix, counter, ok := strings.Cut(sc.newSnapshotVersion(), "-")
			require.True(t, ok)
			require.NotEmpty(t, prefix)
			require.Equal(t, tc.want, counter)
		})
	}
}

// TestReconnectAfterRestart checks that a node that has the first version of an
// old process gets the first snapshot of the new process.
func TestReconnectAfterRestart(t *testing.T) {
	const irKey = "proxy"
	node := &corev3.Node{Id: "node", Cluster: irKey}
	for _, tc := range []struct {
		name string
		// early connects the node before the new process has a snapshot.
		early bool
		// clusterVersion changes the content of the new snapshot.
		clusterVersion int64
	}{
		{name: "changed content", clusterVersion: 1},
		{name: "equal content"},
		{name: "changed content, node connects first", early: true, clusterVersion: 1},
		{name: "equal content, node connects first", early: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			generate := func(sc *snapshotCache, clusterVersion int64) {
				changed, err := sc.GenerateNewSnapshot(irKey, types.XdsResources{
					resourcev3.ClusterType: []cachetypes.Resource{cluster("a", clusterVersion)},
				})
				require.NoError(t, err)
				require.True(t, changed)
			}

			before := NewSnapshotCache(true, slog.Default(), nil).(*snapshotCache)
			generate(before, 0)
			oldVersion := before.lastSnapshot[irKey].GetVersion(resourcev3.ClusterType)

			after := NewSnapshotCache(true, slog.Default(), nil).(*snapshotCache)
			str, err := serveCache(t, ctx, after).StreamAggregatedResources(ctx)
			require.NoError(t, err)
			connect := func() {
				require.NoError(t, str.Send(&discoveryv3.DiscoveryRequest{
					Node:        node,
					TypeUrl:     resourcev3.ClusterType,
					VersionInfo: oldVersion,
				}))
			}
			if tc.early {
				connect()
				require.Eventually(t, func() bool {
					info := after.GetStatusInfo(node.Id)
					return info != nil && info.GetNumWatches() == 1
				}, 3*time.Second, 5*time.Millisecond)
				generate(after, tc.clusterVersion)
			} else {
				generate(after, tc.clusterVersion)
				connect()
			}

			resp, err := str.Recv()
			require.NoError(t, err, "no answer from the new process")
			require.NotEqual(t, oldVersion, resp.GetVersionInfo())
			require.Len(t, resp.GetResources(), 1)
		})
	}
}
