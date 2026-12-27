package cache

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"github.com/stretchr/testify/require"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/apoxy-dev/apoxy/pkg/gateway/xds/types"
)

// xdsStream is the part of a stream that is the same for the two xDS types.
type xdsStream struct {
	// subscribe asks for all clusters.
	subscribe func() error
	// answer accepts or refuses the last response.
	answer func(refuse *rpcstatus.Status) error
	// recv waits for the next response.
	recv func() error
}

func openSotwStream(ctx context.Context, c discoveryv3.AggregatedDiscoveryServiceClient, node *corev3.Node) (*xdsStream, error) {
	str, err := c.StreamAggregatedResources(ctx)
	if err != nil {
		return nil, err
	}
	last := &discoveryv3.DiscoveryResponse{}
	return &xdsStream{
		subscribe: func() error {
			return str.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: resourcev3.ClusterType})
		},
		answer: func(refuse *rpcstatus.Status) error {
			return str.Send(&discoveryv3.DiscoveryRequest{
				VersionInfo:   last.GetVersionInfo(),
				TypeUrl:       resourcev3.ClusterType,
				ResponseNonce: last.GetNonce(),
				ErrorDetail:   refuse,
			})
		},
		recv: func() (err error) {
			last, err = str.Recv()
			return err
		},
	}, nil
}

func openDeltaStream(ctx context.Context, c discoveryv3.AggregatedDiscoveryServiceClient, node *corev3.Node) (*xdsStream, error) {
	str, err := c.DeltaAggregatedResources(ctx)
	if err != nil {
		return nil, err
	}
	last := &discoveryv3.DeltaDiscoveryResponse{}
	return &xdsStream{
		subscribe: func() error {
			return str.Send(&discoveryv3.DeltaDiscoveryRequest{Node: node, TypeUrl: resourcev3.ClusterType})
		},
		answer: func(refuse *rpcstatus.Status) error {
			return str.Send(&discoveryv3.DeltaDiscoveryRequest{
				TypeUrl:       resourcev3.ClusterType,
				ResponseNonce: last.GetNonce(),
				ErrorDetail:   refuse,
			})
		},
		recv: func() (err error) {
			last, err = str.Recv()
			return err
		},
	}, nil
}

// serveCache starts an xDS server for the cache and returns a client of it.
func serveCache(t *testing.T, ctx context.Context, sc *snapshotCache) discoveryv3.AggregatedDiscoveryServiceClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(srv, serverv3.NewServer(ctx, sc, sc))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///xds",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return discoveryv3.NewAggregatedDiscoveryServiceClient(conn)
}

// TestNackDoesNotStopOtherNodes checks that the backoff of a node that refuses
// its config does not delay the other nodes, and ends with the stream.
func TestNackDoesNotStopOtherNodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		open func(context.Context, discoveryv3.AggregatedDiscoveryServiceClient, *corev3.Node) (*xdsStream, error)
	}{
		{name: "state of the world", open: openSotwStream},
		{name: "delta", open: openDeltaStream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const irKey = "proxy"
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			sc := NewSnapshotCache(true, slog.Default(), nil).(*snapshotCache)
			// The first backoff of the bad node is longer than the test.
			started := time.Now()
			sc.nodeBackoffs["bad"] = &nodeBackoff{
				backoff:     wait.Backoff{Duration: time.Minute, Steps: 5, Cap: time.Minute},
				lastAttempt: started,
			}
			_, err := sc.GenerateNewSnapshot(irKey, types.XdsResources{
				resourcev3.ClusterType: []cachetypes.Resource{cluster("a", 0)},
			})
			require.NoError(t, err)

			client := serveCache(t, ctx, sc)

			badCtx, closeBad := context.WithCancel(ctx)
			defer closeBad()
			bad, err := tc.open(badCtx, client, &corev3.Node{Id: "bad", Cluster: irKey})
			require.NoError(t, err)
			good, err := tc.open(ctx, client, &corev3.Node{Id: "good", Cluster: irKey})
			require.NoError(t, err)
			for _, s := range []*xdsStream{good, bad} {
				require.NoError(t, s.subscribe())
				require.NoError(t, s.recv())
			}

			require.NoError(t, good.answer(nil))
			require.NoError(t, bad.answer(&rpcstatus.Status{Message: "refused"}))
			require.Eventually(t, func() bool {
				if !sc.mu.TryLock() {
					return false
				}
				defer sc.mu.Unlock()
				return sc.nodeBackoffs["bad"].lastAttempt.After(started)
			}, 5*time.Second, 5*time.Millisecond, "the backoff holds the lock")

			updated := time.Now()
			_, err = sc.GenerateNewSnapshot(irKey, types.XdsResources{
				resourcev3.ClusterType: []cachetypes.Resource{cluster("a", 1)},
			})
			require.NoError(t, err)
			require.NoError(t, good.recv())
			require.Less(t, time.Since(updated), time.Second)

			closeBad()
			require.Eventually(t, func() bool {
				sc.mu.Lock()
				defer sc.mu.Unlock()
				return len(sc.streamIDNodeInfo) == 1 && len(sc.streamDone) == 1
			}, 5*time.Second, 5*time.Millisecond, "the backoff continues after the stream closed")
		})
	}
}

// TestResponseWhileStreamsChange finds an access to the stream maps with no
// lock when it runs with the race detector.
func TestResponseWhileStreamsChange(t *testing.T) {
	sc := NewSnapshotCache(true, slog.Default(), nil).(*snapshotCache)
	ctx := context.Background()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range int64(200) {
			_ = sc.OnStreamOpen(ctx, i, "")
			sc.OnStreamClosed(i, &corev3.Node{})
			_ = sc.OnDeltaStreamOpen(ctx, i, "")
			sc.OnDeltaStreamClosed(i, &corev3.Node{})
		}
	}()
	for range 200 {
		sc.OnStreamResponse(ctx, 1000, nil, &discoveryv3.DiscoveryResponse{})
		sc.OnStreamDeltaResponse(1000, nil, nil)
	}
	<-done
}
