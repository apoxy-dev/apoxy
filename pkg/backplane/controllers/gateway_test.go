package controllers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
	"github.com/apoxy-dev/apoxy/pkg/backplane/healthchecker"
)

// TestGatewayReconcilerProxyAfterGateway checks that the listener health check
// is registered when the Proxy is created after the Gateway.
func TestGatewayReconcilerProxyAfterGateway(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	require.NoError(t, corev1alpha2.Install(scheme))
	require.NoError(t, gatewayv1.Install(scheme))
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw"},
		Spec: gwapiv1.GatewaySpec{
			Infrastructure: &gwapiv1.GatewayInfrastructure{
				ParametersRef: &gwapiv1.LocalParametersReference{Kind: "Proxy", Name: "proxy"},
			},
			Listeners: []gwapiv1.Listener{{Name: "http", Port: 8080, Protocol: gwapiv1.HTTPProtocolType}},
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(gw).WithStatusSubresource(gw).Build()
	hc := healthchecker.NewAggregatedHealthChecker()
	r := NewGatewayReconciler(c, "proxy", hc)
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: "gw"}}
	// No Envoy runs in this test, so a registered listener check fails.
	readyz := func() int {
		w := httptest.NewRecorder()
		hc.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return w.Code
	}

	res, err := r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.Equal(t, proxyRetryInterval, res.RequeueAfter)
	require.Equal(t, http.StatusOK, readyz())

	require.NoError(t, c.Create(ctx, &corev1alpha2.Proxy{ObjectMeta: metav1.ObjectMeta{Name: "proxy"}}))
	res, err = r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.Zero(t, res.RequeueAfter)
	require.Equal(t, http.StatusServiceUnavailable, readyz())
}
