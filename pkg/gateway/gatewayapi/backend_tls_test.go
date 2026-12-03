package gatewayapi

import (
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
)

// TestProcessBackendDestinationSettingKeyExchange checks how spec.tls.keyExchange
// of a Backend sets the key exchange groups of the upstream TLS config. Nil
// groups make the xDS translator use the default post-quantum groups.
func TestProcessBackendDestinationSettingKeyExchange(t *testing.T) {
	cases := []struct {
		name       string
		protocol   corev1alpha2.BackendProto
		dynamic    bool
		tls        *corev1alpha2.BackendTLS
		wantTLS    bool
		wantCurves []string
	}{
		{
			name:     "tls without spec.tls uses the default",
			protocol: corev1alpha2.BackendProtoTLS,
			wantTLS:  true,
		},
		{
			name:     "explicit post-quantum uses the default",
			protocol: corev1alpha2.BackendProtoTLS,
			tls:      &corev1alpha2.BackendTLS{KeyExchange: corev1alpha2.BackendTLSKeyExchangePostQuantum},
			wantTLS:  true,
		},
		{
			name:       "tls with classical",
			protocol:   corev1alpha2.BackendProtoTLS,
			tls:        &corev1alpha2.BackendTLS{KeyExchange: corev1alpha2.BackendTLSKeyExchangeClassical},
			wantTLS:    true,
			wantCurves: []string{"X25519", "P-256", "P-384"},
		},
		{
			name:       "h2 with classical",
			protocol:   corev1alpha2.BackendProtoH2,
			tls:        &corev1alpha2.BackendTLS{KeyExchange: corev1alpha2.BackendTLSKeyExchangeClassical},
			wantTLS:    true,
			wantCurves: []string{"X25519", "P-256", "P-384"},
		},
		{
			name:       "dynamic proxy with classical",
			protocol:   corev1alpha2.BackendProtoTLS,
			dynamic:    true,
			tls:        &corev1alpha2.BackendTLS{KeyExchange: corev1alpha2.BackendTLSKeyExchangeClassical},
			wantTLS:    true,
			wantCurves: []string{"X25519", "P-256", "P-384"},
		},
		{
			name:     "cleartext protocol has no tls",
			protocol: corev1alpha2.BackendProtoH2C,
			tls:      &corev1alpha2.BackendTLS{KeyExchange: corev1alpha2.BackendTLSKeyExchangeClassical},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend := &corev1alpha2.Backend{
				ObjectMeta: metav1.ObjectMeta{Name: "b"},
				Spec: corev1alpha2.BackendSpec{
					Endpoints: []corev1alpha2.BackendEndpoint{{FQDN: "api.example.com"}},
					Protocol:  tc.protocol,
					TLS:       tc.tls,
				},
			}
			if tc.dynamic {
				backend.Spec.DynamicProxy = &corev1alpha2.DynamicProxySpec{
					DnsCacheConfig: &corev1alpha2.DynamicProxyDnsCacheConfig{},
				}
			}
			tr := &Translator{}
			ds, err := tr.processBackendDestinationSetting(gwapiv1.BackendObjectReference{
				Name: "b",
				Port: ptr.To(gwapiv1.PortNumber(443)),
			}, &Resources{Backends: []*corev1alpha2.Backend{backend}})
			require.NoError(t, err)
			if !tc.wantTLS {
				require.Nil(t, ds.TLS)
				return
			}
			require.NotNil(t, ds.TLS)
			require.Equal(t, tc.wantCurves, ds.TLS.ECDHCurves)
		})
	}
}
