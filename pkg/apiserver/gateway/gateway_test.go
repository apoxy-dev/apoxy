package gateway

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache/informertest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	corev1alpha "github.com/apoxy-dev/apoxy/api/core/v1alpha"
	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	extensionsv1alpha2 "github.com/apoxy-dev/apoxy/api/extensions/v1alpha2"
	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
	gatewayv1alpha2 "github.com/apoxy-dev/apoxy/api/gateway/v1alpha2"
	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
	"github.com/apoxy-dev/apoxy/pkg/gateway/gatewayapi"
	"github.com/apoxy-dev/apoxy/pkg/gateway/message"
)

// fakeCache gives each watch its own informer and hands the event handlers of
// the Proxy watch to the test.
type fakeCache struct {
	informertest.FakeInformers
	proxyHandlers chan toolscache.ResourceEventHandler
}

func (c *fakeCache) GetInformer(_ context.Context, obj client.Object, _ ...cache.InformerGetOption) (cache.Informer, error) {
	if _, ok := obj.(*corev1alpha2.Proxy); ok {
		return &proxyInformer{handlers: c.proxyHandlers}, nil
	}
	return &controllertest.FakeInformer{}, nil
}

type proxyInformer struct {
	controllertest.FakeInformer
	handlers chan toolscache.ResourceEventHandler
}

func (i *proxyInformer) AddEventHandlerWithOptions(h toolscache.ResourceEventHandler, _ toolscache.HandlerOptions) (toolscache.ResourceEventHandlerRegistration, error) {
	i.handlers <- h
	return nil, nil
}

// TestProxyWatch sends Proxy events through the watches of SetupWithManager
// and counts the reconciliations.
func TestProxyWatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	scheme := newScheme(t)
	proxyHandlers := make(chan toolscache.ResourceEventHandler, 1)
	mgr, err := ctrl.NewManager(&rest.Config{}, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		// The name check is per process and fails with -count.
		Controller: config.Controller{SkipNameValidation: ptr.To(true)},
		NewCache: func(*rest.Config, cache.Options) (cache.Cache, error) {
			return &fakeCache{proxyHandlers: proxyHandlers}, nil
		},
		MapperProvider: func(*rest.Config, *http.Client) (meta.RESTMapper, error) {
			return meta.NewDefaultRESTMapper(nil), nil
		},
	})
	require.NoError(t, err)

	// Each reconciliation lists the GatewayClasses one time.
	reconciled := make(chan struct{}, 10)
	c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*gatewayv1.GatewayClassList); ok {
				reconciled <- struct{}{}
			}
			return c.List(ctx, list, opts...)
		},
	}).Build()
	require.NoError(t, NewGatewayReconciler(c, new(message.ProviderResources)).SetupWithManager(ctx, mgr))

	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()
	defer func() {
		cancel()
		require.NoError(t, <-stopped)
	}()

	var proxies toolscache.ResourceEventHandler
	select {
	case proxies = <-proxyHandlers:
	case <-time.After(10 * time.Second):
		t.Fatal("The controller does not watch the Proxy.")
	}

	base := &corev1alpha2.Proxy{
		ObjectMeta: metav1.ObjectMeta{Name: "default", ResourceVersion: "1", Generation: 1},
		Spec: corev1alpha2.ProxySpec{Listeners: []corev1alpha2.ProxyListener{
			{Port: 10443, HTTP2: &corev1alpha2.ListenerHTTP2{}},
		}},
	}
	statusEdit := base.DeepCopy()
	statusEdit.ResourceVersion = "2"
	statusEdit.Status.Replicas = []*corev1alpha2.ProxyReplicaStatus{{Name: "replica-0"}}
	specEdit := statusEdit.DeepCopy()
	specEdit.ResourceVersion = "3"
	specEdit.Generation = 2
	specEdit.Spec.Listeners[0].HTTP2.AllowConnect = true

	waitReconciled := func(msg string) {
		t.Helper()
		select {
		case <-reconciled:
		case <-time.After(10 * time.Second):
			t.Fatal(msg)
		}
	}
	noReconcile := func(msg string) {
		t.Helper()
		select {
		case <-reconciled:
			t.Fatal(msg)
		case <-time.After(500 * time.Millisecond):
		}
	}

	proxies.OnAdd(base, false)
	waitReconciled("A new Proxy did not start a reconciliation.")

	proxies.OnUpdate(base, statusEdit)
	noReconcile("A status write started a reconciliation.")

	proxies.OnUpdate(statusEdit, specEdit)
	waitReconciled("A spec edit did not start a reconciliation.")

	proxies.OnDelete(specEdit)
	waitReconciled("A Proxy deletion did not start a reconciliation.")

	proxies.OnAdd(base, false)
	waitReconciled("A Proxy that was created again did not start a reconciliation.")
}

// TestReconcileGatewayWithoutProxy checks that a Gateway with a missing Proxy
// or with no reference does not remove other Gateways from the stored resources.
func TestReconcileGatewayWithoutProxy(t *testing.T) {
	ctx := context.Background()
	scheme := newScheme(t)

	gateway := func(name, proxy string) *gatewayv1.Gateway {
		return &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: gwapiv1.GatewaySpec{
				GatewayClassName: "apoxy",
				Infrastructure: &gwapiv1.GatewayInfrastructure{
					ParametersRef: &gwapiv1.LocalParametersReference{Kind: "Proxy", Name: proxy},
				},
			},
		}
	}
	noRef := gateway("gateway-0", "")
	noRef.Spec.Infrastructure.ParametersRef = nil
	proxyB := &corev1alpha2.Proxy{ObjectMeta: metav1.ObjectMeta{Name: "proxy-b"}}
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithObjects(
			&gatewayv1.GatewayClass{
				ObjectMeta: metav1.ObjectMeta{Name: "apoxy"},
				Spec:       gwapiv1.GatewayClassSpec{ControllerName: gatewayapi.StandaloneControllerName},
			},
			// The client lists the Gateways in the order of their names.
			noRef,
			gateway("gateway-a", "proxy-a"),
			gateway("gateway-b", "proxy-b"),
			proxyB,
		).
		WithIndex(&gatewayv1.Gateway{}, classGatewayIndex, func(obj client.Object) []string {
			return []string{string(obj.(*gatewayv1.Gateway).Spec.GatewayClassName)}
		}).
		WithIndex(&gatewayv1.HTTPRoute{}, gatewayHTTPRouteIndex, func(client.Object) []string { return nil }).
		WithIndex(&gatewayv1alpha2.TCPRoute{}, gatewayTCPRouteIndex, func(client.Object) []string { return nil }).
		WithIndex(&gatewayv1alpha2.UDPRoute{}, gatewayUDPRouteIndex, func(client.Object) []string { return nil }).
		WithIndex(&gatewayv1alpha2.TLSRoute{}, gatewayTLSRouteIndex, func(client.Object) []string { return nil }).
		WithIndex(&extensionsv1alpha2.EdgeFunction{}, edgeFunctionLiveIndex, func(client.Object) []string { return nil }).
		Build()

	pr := new(message.ProviderResources)
	r := NewGatewayReconciler(c, pr)
	reconcileOnce := func() *gatewayapi.Resources {
		t.Helper()
		_, err := r.Reconcile(ctx, reconcile.Request{})
		require.NoError(t, err)
		stored := pr.GetResources()
		require.Len(t, stored, 1)
		return stored[0]
	}
	reconcileOnce()

	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(proxyB), proxyB))
	proxyB.Spec.Listeners = []corev1alpha2.ProxyListener{
		{Port: 10443, HTTP2: &corev1alpha2.ListenerHTTP2{AllowConnect: true}},
	}
	require.NoError(t, c.Update(ctx, proxyB))
	res := reconcileOnce()

	require.Len(t, res.Gateways, 1)
	require.Equal(t, "gateway-b", res.Gateways[0].Name)
	require.Len(t, res.Proxies, 1)
	require.Equal(t, "proxy-b", res.Proxies[0].Name)
	require.Equal(t, proxyB.Spec, res.Proxies[0].Spec)

	// The translation reads parametersRef of each stored Gateway without a nil check.
	xdsIR := (&gatewayapi.Translator{GatewayClassName: "apoxy"}).Translate(res).XdsIR
	require.Len(t, xdsIR, 1)
	require.Contains(t, xdsIR, "proxy-b")
}

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, corev1alpha2.Install(scheme))
	require.NoError(t, corev1alpha.Install(scheme))
	require.NoError(t, extensionsv1alpha2.Install(scheme))
	require.NoError(t, gatewayv1.Install(scheme))
	require.NoError(t, gatewayv1alpha2.Install(scheme))
	require.NoError(t, vpcv1alpha1.Install(scheme))
	return scheme
}
