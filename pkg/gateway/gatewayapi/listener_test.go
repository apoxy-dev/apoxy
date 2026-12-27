package gatewayapi

import (
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	"github.com/apoxy-dev/apoxy/pkg/gateway/ir"
)

func TestTranslateListenerHTTP2(t *testing.T) {
	proxyRef := func(name string) *gwapiv1.GatewayInfrastructure {
		return &gwapiv1.GatewayInfrastructure{
			ParametersRef: &gwapiv1.LocalParametersReference{
				Group: "core.apoxy.dev",
				Kind:  "Proxy",
				Name:  name,
			},
		}
	}

	for _, tc := range []struct {
		name      string
		infra     *gwapiv1.GatewayInfrastructure
		listeners []corev1alpha2.ProxyListener
		// want is keyed by the listener port.
		want map[uint32]*ir.HTTP2Settings
	}{
		{
			name: "no parametersRef",
			listeners: []corev1alpha2.ProxyListener{
				{Port: 10443, HTTP2: &corev1alpha2.ListenerHTTP2{AllowConnect: true}},
			},
			want: map[uint32]*ir.HTTP2Settings{10443: nil, 10444: nil},
		},
		{
			name:  "reference to a different proxy",
			infra: proxyRef("other"),
			listeners: []corev1alpha2.ProxyListener{
				{Port: 10443, HTTP2: &corev1alpha2.ListenerHTTP2{AllowConnect: true}},
			},
			want: map[uint32]*ir.HTTP2Settings{10443: nil, 10444: nil},
		},
		{
			name:  "proxy has no listeners",
			infra: proxyRef("default"),
			want:  map[uint32]*ir.HTTP2Settings{10443: nil, 10444: nil},
		},
		{
			name:      "entry has no http2 settings",
			infra:     proxyRef("default"),
			listeners: []corev1alpha2.ProxyListener{{Port: 10443}},
			want:      map[uint32]*ir.HTTP2Settings{10443: nil, 10444: nil},
		},
		{
			name:  "settings apply only to the port of the entry",
			infra: proxyRef("default"),
			listeners: []corev1alpha2.ProxyListener{
				{Port: 10443, HTTP2: &corev1alpha2.ListenerHTTP2{
					AllowConnect:     true,
					OnInvalidMessage: corev1alpha2.InvalidMessageTerminateStream,
				}},
			},
			want: map[uint32]*ir.HTTP2Settings{
				10443: {AllowConnect: true, ResetStreamOnError: ptr.To(true)},
				10444: nil,
			},
		},
		{
			name:  "terminate connection is the same as the default",
			infra: proxyRef("default"),
			listeners: []corev1alpha2.ProxyListener{
				{Port: 10444, HTTP2: &corev1alpha2.ListenerHTTP2{
					OnInvalidMessage: corev1alpha2.InvalidMessageTerminateConnection,
				}},
			},
			want: map[uint32]*ir.HTTP2Settings{10443: nil, 10444: {}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := NewResources()
			res.GatewayClass = &gwapiv1.GatewayClass{ObjectMeta: metav1.ObjectMeta{Name: "apoxy"}}
			res.Gateways = []*gwapiv1.Gateway{{
				ObjectMeta: metav1.ObjectMeta{Name: "gw"},
				Spec: gwapiv1.GatewaySpec{
					GatewayClassName: "apoxy",
					Infrastructure:   tc.infra,
					Listeners: []gwapiv1.Listener{
						{Name: "internal", Port: 10443, Protocol: gwapiv1.HTTPProtocolType},
						{Name: "public", Port: 10444, Protocol: gwapiv1.HTTPProtocolType},
					},
				},
			}}
			res.Proxies = []*corev1alpha2.Proxy{{
				ObjectMeta: metav1.ObjectMeta{Name: "default"},
				Spec:       corev1alpha2.ProxySpec{Listeners: tc.listeners},
			}}

			tr := &Translator{GatewayClassName: "apoxy"}
			got := map[uint32]*ir.HTTP2Settings{}
			for _, x := range tr.Translate(res).XdsIR {
				for _, l := range x.HTTP {
					got[l.Port] = l.HTTP2
				}
			}
			require.Equal(t, tc.want, got)
		})
	}
}
