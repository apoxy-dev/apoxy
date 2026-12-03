package gatewayapi

import (
	"testing"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/apoxy-dev/apoxy/pkg/gateway/ir"
)

// TestIRTLSConfigsKeyExchange checks that each TLS listener prefers the
// post-quantum key exchange group, keeps the classical groups for older
// clients, and keeps the default TLS versions.
func TestIRTLSConfigsKeyExchange(t *testing.T) {
	secret := &v1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "cert"}}
	cases := []struct {
		name  string
		build func(*ListenerContext) *ir.TLSConfig
	}{
		{name: "https listener", build: irTLSConfigs},
		{name: "tls listener", build: irTLSConfigsForTCPListener},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.build(&ListenerContext{isTLS: true, tlsSecrets: []*v1.Secret{secret}})
			require.NotNil(t, cfg)
			require.Equal(t, []string{"X25519MLKEM768", "X25519", "P-256", "P-384"}, cfg.ECDHCurves)
			require.Nil(t, cfg.MinVersion)
			require.Nil(t, cfg.MaxVersion)

			require.Nil(t, tc.build(&ListenerContext{}))
		})
	}
}
