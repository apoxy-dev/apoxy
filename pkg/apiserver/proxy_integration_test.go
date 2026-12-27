package apiserver

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
)

// TestAPIServerIntegrationProxyListeners checks that the listener settings
// stay in the stored Proxy, and that only a spec edit increments the
// generation. The gateway translation runs again when the generation changes.
func TestAPIServerIntegrationProxyListeners(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "apiserver.db")
	srv := startTestServer(t, WithSQLitePath(dbPath), WithResource(&corev1alpha2.Proxy{}))
	t.Cleanup(srv.cancel)
	proxies := newClientset(t, srv.addr).CoreV1alpha2().Proxies()

	listeners := []corev1alpha2.ProxyListener{
		{Port: 80},
		{Port: 10443, HTTP2: &corev1alpha2.ListenerHTTP2{
			AllowConnect:     true,
			OnInvalidMessage: corev1alpha2.InvalidMessageTerminateStream,
		}},
	}
	created, err := proxies.Create(ctx, &corev1alpha2.Proxy{
		ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec:       corev1alpha2.ProxySpec{Provider: corev1alpha2.InfraProviderUnmanaged, Listeners: listeners},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	require.Equal(t, listeners, created.Spec.Listeners)
	require.EqualValues(t, 1, created.Generation)

	// A status write must keep the settings and the generation.
	created.Status.Addresses = []string{"192.0.2.1"}
	withStatus, err := proxies.UpdateStatus(ctx, created, metav1.UpdateOptions{})
	require.NoError(t, err)
	require.Equal(t, listeners, withStatus.Spec.Listeners)
	require.EqualValues(t, 1, withStatus.Generation)

	withStatus.Spec.Listeners[1].HTTP2.AllowConnect = false
	edited, err := proxies.Update(ctx, withStatus, metav1.UpdateOptions{})
	require.NoError(t, err)
	require.EqualValues(t, 2, edited.Generation)

	invalid := edited.DeepCopy()
	invalid.Spec.Listeners[1].HTTP2.OnInvalidMessage = "unknown"
	_, err = proxies.Update(ctx, invalid, metav1.UpdateOptions{})
	require.True(t, apierrors.IsInvalid(err), "error: %v", err)

	_, err = proxies.Create(ctx, &corev1alpha2.Proxy{
		ObjectMeta: metav1.ObjectMeta{Name: "invalid"},
		Spec: corev1alpha2.ProxySpec{Listeners: []corev1alpha2.ProxyListener{
			{Port: 443, HTTP2: &corev1alpha2.ListenerHTTP2{OnInvalidMessage: "unknown"}},
		}},
	}, metav1.CreateOptions{})
	require.True(t, apierrors.IsInvalid(err), "error: %v", err)

	// Read the Proxy again from the database.
	srv.cancel()
	restarted := startTestServer(t, WithSQLitePath(dbPath), WithResource(&corev1alpha2.Proxy{}))
	t.Cleanup(restarted.cancel)
	got, err := newClientset(t, restarted.addr).CoreV1alpha2().Proxies().Get(ctx, "default", metav1.GetOptions{})
	require.NoError(t, err)
	require.Equal(t, edited.Spec, got.Spec)
}
