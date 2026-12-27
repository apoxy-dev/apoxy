package controllers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
	"github.com/apoxy-dev/apoxy/pkg/backplane/envoy"
	"github.com/apoxy-dev/apoxy/pkg/backplane/healthchecker"
)

func gatewayTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, corev1alpha2.Install(scheme))
	require.NoError(t, gatewayv1.Install(scheme))
	return scheme
}

func testGateway(name, proxy string, protocol gwapiv1.ProtocolType) *gatewayv1.Gateway {
	return &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: gwapiv1.GatewaySpec{
			Infrastructure: &gwapiv1.GatewayInfrastructure{
				ParametersRef: &gwapiv1.LocalParametersReference{Kind: "Proxy", Name: proxy},
			},
			Listeners: []gwapiv1.Listener{{Name: "http", Port: 8080, Protocol: protocol}},
		},
	}
}

// deleted returns an object that a finalizer keeps after its deletion.
func deleted[T client.Object](o T) T {
	now := metav1.Now()
	o.SetDeletionTimestamp(&now)
	o.SetFinalizers([]string{"apoxy.dev/test"})
	return o
}

func TestGatewayReadyChecker(t *testing.T) {
	proxy := func() *corev1alpha2.Proxy {
		return &corev1alpha2.Proxy{ObjectMeta: metav1.ObjectMeta{Name: "proxy"}}
	}
	gw := func() *gatewayv1.Gateway { return testGateway("gw", "proxy", gwapiv1.HTTPProtocolType) }

	for _, tc := range []struct {
		name string
		objs []client.Object
		// registered are the Gateways that have a listener check.
		registered []string
		listErr    error
		want       bool
	}{
		{name: "no Proxy", objs: []client.Object{gw()}, want: true},
		{name: "Proxy with no Gateway", objs: []client.Object{proxy()}, want: true},
		{name: "Gateway is not registered", objs: []client.Object{proxy(), gw()}},
		{name: "Gateway is registered", objs: []client.Object{proxy(), gw()}, registered: []string{"gw"}, want: true},
		{
			name:       "one of two Gateways is registered",
			objs:       []client.Object{proxy(), gw(), testGateway("gw2", "proxy", gwapiv1.HTTPProtocolType)},
			registered: []string{"gw"},
		},
		{name: "Gateway of a different Proxy", objs: []client.Object{proxy(), testGateway("gw", "other", gwapiv1.HTTPProtocolType)}, want: true},
		{name: "Gateway with no usable listener", objs: []client.Object{proxy(), testGateway("gw", "proxy", "example.com/custom")}, want: true},
		{name: "deleted Gateway", objs: []client.Object{proxy(), deleted(gw())}, want: true},
		{name: "deleted Proxy that drains", objs: []client.Object{deleted(proxy()), gw()}, registered: []string{"gw"}, want: true},
		{name: "Gateways are not known", objs: []client.Object{proxy()}, listErr: errors.New("cache is not synced")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(gatewayTestScheme(t)).WithObjects(tc.objs...).WithInterceptorFuncs(interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if tc.listErr != nil {
						return tc.listErr
					}
					return c.List(ctx, list, opts...)
				},
			}).Build()
			hc := healthchecker.NewAggregatedHealthChecker()
			for _, name := range tc.registered {
				hc.Register(listenerCheckName(name), envoy.NewReadyChecker(""))
			}
			got, err := NewGatewayReconciler(c, "proxy", hc).ReadyChecker().Check(context.Background())
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.want, err == nil, "error: %v", err)
		})
	}
}

// TestGatewayListenerCheck compares Gateway listeners with answers that Envoy
// 1.36.2 gave on /listeners. That answer has no protocol.
func TestGatewayListenerCheck(t *testing.T) {
	status := func(name, port string) string {
		return `{"name":"` + name + `","local_address":{"socket_address":{"address":"0.0.0.0","port_value":` + port + `}}}`
	}
	https := status("/gw/https-a", "443")
	http80 := status("/gw/http", "80")
	udp := status("/gw/dns/udp-route", "5353")
	listener := func(name string, port gwapiv1.PortNumber, protocol gwapiv1.ProtocolType) gwapiv1.Listener {
		return gwapiv1.Listener{Name: gwapiv1.SectionName(name), Port: port, Protocol: protocol}
	}
	httpsA := listener("https-a", 443, gwapiv1.HTTPSProtocolType)
	httpsB := listener("https-b", 443, gwapiv1.HTTPSProtocolType)
	httpL := listener("http", 80, gwapiv1.HTTPProtocolType)
	udpL := listener("dns", 5353, gwapiv1.UDPProtocolType)
	tcpL := listener("dns-tcp", 5353, gwapiv1.TCPProtocolType)

	for _, tc := range []struct {
		name      string
		gateway   string
		listeners []gwapiv1.Listener
		envoy     []string
		want      bool
	}{
		{name: "two HTTPS listeners on one port", listeners: []gwapiv1.Listener{httpsA, httpsB}, envoy: []string{https}, want: true},
		{name: "second Gateway on the same port", gateway: "gw2", listeners: []gwapiv1.Listener{httpsB}, envoy: []string{https}, want: true},
		{name: "HTTP and HTTPS on two ports", listeners: []gwapiv1.Listener{httpL, httpsA}, envoy: []string{https, http80}, want: true},
		{name: "UDP", listeners: []gwapiv1.Listener{udpL}, envoy: []string{https, http80, udp}, want: true},
		{name: "one port is missing", listeners: []gwapiv1.Listener{httpL, httpsA}, envoy: []string{https, udp}},
		{name: "UDP port is missing", listeners: []gwapiv1.Listener{udpL}, envoy: []string{https, http80}},
		{name: "TCP and UDP on one port", listeners: []gwapiv1.Listener{udpL, tcpL}, envoy: []string{udp, status("/gw/dns-tcp", "5353")}, want: true},
		{name: "TCP and UDP on one port and one is missing", listeners: []gwapiv1.Listener{udpL, tcpL}, envoy: []string{udp}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"listener_statuses":[` + strings.Join(tc.envoy, ",") + `]}`))
			}))
			defer srv.Close()
			gw := testGateway(tc.gateway, "proxy", "")
			gw.Spec.Listeners = tc.listeners
			listeners := NewGatewayReconciler(nil, "proxy", nil).extractEnvoyListeners(gw)
			got, err := envoy.NewReadyChecker(strings.TrimPrefix(srv.URL, "http://"), listeners...).Check(context.Background())
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.want, err == nil, "error: %v", err)
		})
	}
}

// TestGatewayReconcilerRemovesListenerCheck changes a Gateway that has a
// listener check, and checks that a Gateway with no listeners on this Proxy
// does not keep the replica unready.
func TestGatewayReconcilerRemovesListenerCheck(t *testing.T) {
	ctx := context.Background()
	update := func(change func(*gatewayv1.Gateway)) func(*testing.T, client.Client, *gatewayv1.Gateway) {
		return func(t *testing.T, c client.Client, gw *gatewayv1.Gateway) {
			change(gw)
			require.NoError(t, c.Update(ctx, gw))
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*testing.T, client.Client, *gatewayv1.Gateway)
		// second adds a Gateway that does not change.
		second bool
		// keep is true when the changed Gateway keeps its check.
		keep bool
	}{
		{name: "Gateway keeps its listeners", keep: true, change: update(func(gw *gatewayv1.Gateway) {
			gw.Labels = map[string]string{"a": "b"}
		})},
		{name: "Gateway is not found", change: func(t *testing.T, c client.Client, gw *gatewayv1.Gateway) {
			require.NoError(t, c.Delete(ctx, gw))
		}},
		{name: "Gateway is being deleted", change: func(t *testing.T, c client.Client, gw *gatewayv1.Gateway) {
			gw.Finalizers = []string{"apoxy.dev/test"}
			require.NoError(t, c.Update(ctx, gw))
			require.NoError(t, c.Delete(ctx, gw))
			require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(gw), gw))
			require.False(t, gw.DeletionTimestamp.IsZero())
		}},
		{name: "Gateway moves to a different Proxy", change: update(func(gw *gatewayv1.Gateway) {
			gw.Spec.Infrastructure.ParametersRef.Name = "other"
		})},
		{name: "Gateway has no parametersRef", change: update(func(gw *gatewayv1.Gateway) {
			gw.Spec.Infrastructure.ParametersRef = nil
		})},
		{name: "Proxy is not found", change: func(t *testing.T, c client.Client, _ *gatewayv1.Gateway) {
			require.NoError(t, c.Delete(ctx, &corev1alpha2.Proxy{ObjectMeta: metav1.ObjectMeta{Name: "proxy"}}))
		}},
		{name: "Gateway has no usable listener", change: update(func(gw *gatewayv1.Gateway) {
			gw.Spec.Listeners[0].Protocol = "example.com/custom"
		})},
		{name: "second Gateway keeps its check", second: true, change: update(func(gw *gatewayv1.Gateway) {
			gw.Spec.Infrastructure.ParametersRef.Name = "other"
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := []client.Object{
				&corev1alpha2.Proxy{ObjectMeta: metav1.ObjectMeta{Name: "proxy"}},
				testGateway("gw", "proxy", gwapiv1.HTTPProtocolType),
			}
			if tc.second {
				objs = append(objs, testGateway("gw2", "proxy", gwapiv1.HTTPProtocolType))
			}
			c := fake.NewClientBuilder().WithScheme(gatewayTestScheme(t)).WithObjects(objs...).Build()
			hc := healthchecker.NewAggregatedHealthChecker()
			r := NewGatewayReconciler(c, "proxy", hc)
			reconcileGateway := func(name string) {
				_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: name}})
				require.NoError(t, err)
			}
			reconcileGateway("gw")
			require.True(t, hc.Registered(listenerCheckName("gw")))
			if tc.second {
				reconcileGateway("gw2")
			}

			gw := &gatewayv1.Gateway{}
			require.NoError(t, c.Get(ctx, types.NamespacedName{Name: "gw"}, gw))
			tc.change(t, c, gw)
			reconcileGateway("gw")

			require.Equal(t, tc.keep, hc.Registered(listenerCheckName("gw")))
			require.Equal(t, tc.second, hc.Registered(listenerCheckName("gw2")))
			ok, err := r.ReadyChecker().Check(ctx)
			require.NoError(t, err)
			require.True(t, ok)
		})
	}
}

// TestGatewayReconcilerProxyAfterGateway runs the controller and checks that
// the Gateway gets its listener check when the Proxy is created after it.
func TestGatewayReconcilerProxyAfterGateway(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scheme := gatewayTestScheme(t)
	server := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		testGateway("gw", "proxy", gwapiv1.HTTPProtocolType),
		testGateway("other", "other", gwapiv1.HTTPProtocolType),
	).Build()

	// The cache of the manager reads from the fake client.
	proxyWatched := make(chan struct{})
	closeWatched := sync.OnceFunc(func() { close(proxyWatched) })
	newInformer := func(_ toolscache.ListerWatcher, obj runtime.Object, resync time.Duration, idx toolscache.Indexers) toolscache.SharedIndexInformer {
		newList := func() client.ObjectList { return &gatewayv1.GatewayList{} }
		_, isProxy := obj.(*corev1alpha2.Proxy)
		if isProxy {
			newList = func() client.ObjectList { return &corev1alpha2.ProxyList{} }
		}
		return toolscache.NewSharedIndexInformer(&toolscache.ListWatch{
			ListWithContextFunc: func(ctx context.Context, _ metav1.ListOptions) (runtime.Object, error) {
				list := newList()
				return list, server.List(ctx, list)
			},
			WatchFuncWithContext: func(ctx context.Context, _ metav1.ListOptions) (watch.Interface, error) {
				w, err := server.Watch(ctx, newList())
				if isProxy {
					closeWatched()
				}
				return w, err
			},
		}, obj, resync, idx)
	}
	mgr, err := ctrl.NewManager(&rest.Config{Host: "http://127.0.0.1:1"}, ctrl.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Cache:   cache.Options{NewInformer: newInformer},
		MapperProvider: func(*rest.Config, *http.Client) (meta.RESTMapper, error) {
			m := meta.NewDefaultRESTMapper(nil)
			for gvk := range scheme.AllKnownTypes() {
				m.Add(gvk, meta.RESTScopeRoot)
			}
			return m, nil
		},
	})
	require.NoError(t, err)

	hc := healthchecker.NewAggregatedHealthChecker()
	r := NewGatewayReconciler(mgr.GetClient(), "proxy", hc)
	require.NoError(t, r.SetupWithManager(mgr))
	hc.Register("gateways", r.ReadyChecker())
	// No Envoy runs in this test, so a registered listener check fails.
	readyz := func() int {
		w := httptest.NewRecorder()
		hc.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return w.Code
	}
	require.Equal(t, http.StatusServiceUnavailable, readyz(), "ready before the cache started")

	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()
	require.Eventually(t, func() bool { return readyz() == http.StatusOK }, 10*time.Second, 5*time.Millisecond, "not ready with no Proxy")
	select {
	case <-proxyWatched:
	case <-time.After(10 * time.Second):
		t.Fatal("The controller does not watch the Proxy.")
	}
	require.False(t, hc.Registered(listenerCheckName("gw")))

	require.NoError(t, server.Create(ctx, &corev1alpha2.Proxy{ObjectMeta: metav1.ObjectMeta{Name: "proxy"}}))
	require.Eventually(t, func() bool { return hc.Registered(listenerCheckName("gw")) }, 10*time.Second, 5*time.Millisecond)
	require.Equal(t, http.StatusServiceUnavailable, readyz())
	require.False(t, hc.Registered(listenerCheckName("other")))

	cancel()
	require.NoError(t, <-stopped)
}
