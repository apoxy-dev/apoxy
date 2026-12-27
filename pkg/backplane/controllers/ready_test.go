package controllers

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	"github.com/apoxy-dev/apoxy/pkg/backplane/envoy"
	"github.com/apoxy-dev/apoxy/pkg/backplane/healthchecker"
)

func TestEnvoyReadyChecker(t *testing.T) {
	now := time.Now()
	exit := &envoy.ExitInfo{Reason: envoy.ExitReasonExit, Code: "1"}

	for _, tc := range []struct {
		name    string
		status  envoy.RuntimeStatus
		noProxy bool
		getErr  error
		want    bool
	}{
		{name: "no Proxy", noProxy: true, want: true},
		{name: "Proxy exists and Envoy did not start"},
		{name: "Envoy download runs or failed", status: envoy.RuntimeStatus{Starting: true}},
		{name: "first start failed", status: envoy.RuntimeStatus{LastExit: &envoy.ExitInfo{Reason: envoy.ExitReasonStartFailed}}},
		{name: "Proxy is not known", getErr: errors.New("cache is not started")},
		{name: "first start", status: envoy.RuntimeStatus{Running: true, StartedAt: now}, want: true},
		{name: "running with no apiserver", status: envoy.RuntimeStatus{Running: true, StartedAt: now}, getErr: errors.New("no connection"), want: true},
		{name: "exited", status: envoy.RuntimeStatus{StartedAt: now, LastExit: exit}},
		{name: "exited after the Proxy was deleted", status: envoy.RuntimeStatus{StartedAt: now, LastExit: exit}, noProxy: true},
		{name: "restarted now", status: envoy.RuntimeStatus{Running: true, StartedAt: now, LastExit: exit}},
		{name: "restarted before", status: envoy.RuntimeStatus{Running: true, StartedAt: now.Add(-time.Minute), LastExit: exit}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			require.NoError(t, corev1alpha2.Install(scheme))
			b := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if tc.getErr != nil {
						return tc.getErr
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			if !tc.noProxy {
				b = b.WithObjects(&corev1alpha2.Proxy{ObjectMeta: metav1.ObjectMeta{Name: "proxy"}})
			}
			c := &envoyReadyChecker{
				reader:    b.Build(),
				proxyName: "proxy",
				status:    func() envoy.RuntimeStatus { return tc.status },
			}
			got, err := c.Check(context.Background())
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.want, err == nil, "error: %v", err)
		})
	}
}

// TestReadyCheckerFollowsEnvoy runs a process and checks that the replica is
// ready through the drain, and is not ready after the process exits.
func TestReadyCheckerFollowsEnvoy(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(gatewayTestScheme(t)).WithObjects(testGateway("gw", "proxy", gwapiv1.HTTPProtocolType), &corev1alpha2.Proxy{
		ObjectMeta: metav1.ObjectMeta{Name: "proxy"},
		Spec: corev1alpha2.ProxySpec{Shutdown: &corev1alpha2.ShutdownConfig{
			DrainTimeout:     &metav1.Duration{Duration: time.Second},
			MinimumDrainTime: &metav1.Duration{Duration: time.Second},
		}},
	}).Build()
	r := NewProxyReconciler(c, "proxy", "replica", netip.MustParseAddr("10.0.0.1"), "")
	r.Runtime.EnvoyPath = os.Args[0]
	t.Setenv(fakeEnvoyStartsEnv, filepath.Join(t.TempDir(), "starts"))
	t.Cleanup(func() { r.Runtime.KillEnvoy() })

	ctx := context.Background()
	hc := healthchecker.NewAggregatedHealthChecker()
	gwr := NewGatewayReconciler(c, "proxy", hc)
	ready := func() bool {
		envoyOK, _ := r.ReadyChecker().Check(ctx)
		gatewaysOK, _ := gwr.ReadyChecker().Check(ctx)
		return envoyOK && gatewaysOK
	}
	require.False(t, ready(), "ready before Envoy started")

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "proxy"}})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return r.RuntimeStatus().Running }, 5*time.Second, 5*time.Millisecond)
	require.False(t, ready(), "ready before the Gateway has a listener check")
	_, err = gwr.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "gw"}})
	require.NoError(t, err)
	require.Eventually(t, ready, 5*time.Second, 5*time.Millisecond)

	done := r.Runtime.BeginShutdown()
	time.Sleep(300 * time.Millisecond)
	require.True(t, ready(), "not ready during the drain")
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("The shutdown did not end.")
	}
	require.False(t, ready(), "ready after Envoy exited")
}
