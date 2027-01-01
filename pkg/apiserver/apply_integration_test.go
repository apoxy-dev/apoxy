package apiserver

import (
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
)

// TestAPIServerIntegrationServerSideApply detects schema lookup errors
// that the API server can ignore on Create.
func TestAPIServerIntegrationServerSideApply(t *testing.T) {
	srv := startTestServer(t, WithResource(&corev1alpha2.Proxy{}), WithResource(&gatewayv1.Gateway{}), WithResource(&gatewayv1.HTTPRoute{}))
	t.Cleanup(srv.cancel)

	client, err := dynamic.NewForConfig(NewClientConfig(WithClientHost(srv.addr)))
	require.NoError(t, err)

	listener := func(name string, port int64, protocol string) map[string]any {
		return map[string]any{"name": name, "port": port, "protocol": protocol}
	}
	cases := []struct {
		name                    string
		gvr                     schema.GroupVersionResource
		kind                    string
		first, second, conflict map[string]any
		want                    map[string]any
	}{
		{
			name:     "kind with only our own types",
			gvr:      corev1alpha2.SchemeGroupVersion.WithResource("proxies"),
			kind:     "Proxy",
			first:    map[string]any{"provider": "unmanaged"},
			second:   map[string]any{"shutdown": map[string]any{"drainTimeout": "7s", "minimumDrainTime": "3s"}},
			conflict: map[string]any{"provider": "cloud"},
			want: map[string]any{
				"provider": "unmanaged",
				"shutdown": map[string]any{"drainTimeout": "7s", "minimumDrainTime": "3s"},
			},
		},
		{
			name:     "kind with a gateway-api spec",
			gvr:      gatewayv1.SchemeGroupVersion.WithResource("gateways"),
			kind:     "Gateway",
			first:    map[string]any{"gatewayClassName": "a", "listeners": []any{listener("http", 80, "HTTP")}},
			second:   map[string]any{"gatewayClassName": "a", "listeners": []any{listener("https", 443, "HTTPS")}},
			conflict: map[string]any{"gatewayClassName": "b"},
			want: map[string]any{
				"gatewayClassName": "a",
				"listeners":        []any{listener("http", 80, "HTTP"), listener("https", 443, "HTTPS")},
			},
		},
		{
			name:     "kind with a required gateway-api status field",
			gvr:      gatewayv1.SchemeGroupVersion.WithResource("httproutes"),
			kind:     "HTTPRoute",
			first:    map[string]any{"hostnames": []any{"a.example.com"}},
			second:   map[string]any{"parentRefs": []any{map[string]any{"name": "gw"}}},
			conflict: map[string]any{"hostnames": []any{"b.example.com"}},
			want: map[string]any{
				"hostnames":  []any{"a.example.com"},
				"parentRefs": []any{map[string]any{"name": "gw"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apply := func(manager string, spec map[string]any) (*unstructured.Unstructured, error) {
				obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
				obj.SetGroupVersionKind(tc.gvr.GroupVersion().WithKind(tc.kind))
				obj.SetName("apply")
				return client.Resource(tc.gvr).Apply(t.Context(), "apply", obj, metav1.ApplyOptions{FieldManager: manager})
			}

			_, err := apply("one", tc.first)
			require.NoError(t, err)
			got, err := apply("two", tc.second)
			require.NoError(t, err)
			require.Equal(t, tc.want, got.Object["spec"])
			_, err = apply("three", tc.conflict)
			require.True(t, apierrors.IsConflict(err), "want a conflict, got %v", err)
		})
	}
}
