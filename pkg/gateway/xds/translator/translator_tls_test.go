package translator

import (
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/gateway/ir"
)

func TestBuildXdsUpstreamTLSSocketWthCert(t *testing.T) {
	cases := []struct {
		name       string
		cfg        *ir.TLSUpstreamConfig
		wantSNI    string
		wantSANs   int
		wantCurves []string
	}{
		{
			name: "ca certificate without sni",
			cfg: &ir.TLSUpstreamConfig{
				CACertificate: &ir.TLSCACertificate{Name: "ca"},
			},
			wantCurves: []string{"X25519MLKEM768", "X25519", "P-256", "P-384"},
		},
		{
			name: "ca certificate with sni",
			cfg: &ir.TLSUpstreamConfig{
				CACertificate: &ir.TLSCACertificate{Name: "ca"},
				SNI:           "api.example.com",
			},
			wantSNI:    "api.example.com",
			wantSANs:   1,
			wantCurves: []string{"X25519MLKEM768", "X25519", "P-256", "P-384"},
		},
		{
			name: "system trust store with sni",
			cfg: &ir.TLSUpstreamConfig{
				UseSystemTrustStore: true,
				SNI:                 "api.example.com",
			},
			wantSNI:    "api.example.com",
			wantSANs:   1,
			wantCurves: []string{"X25519MLKEM768", "X25519", "P-256", "P-384"},
		},
		{
			name: "system trust store with classical key exchange",
			cfg: &ir.TLSUpstreamConfig{
				UseSystemTrustStore: true,
				ECDHCurves:          ir.ClassicalTLSECDHCurves(),
			},
			wantCurves: []string{"X25519", "P-256", "P-384"},
		},
		{
			name: "ca certificate with classical key exchange",
			cfg: &ir.TLSUpstreamConfig{
				CACertificate: &ir.TLSCACertificate{Name: "ca"},
				ECDHCurves:    ir.ClassicalTLSECDHCurves(),
			},
			wantCurves: []string{"X25519", "P-256", "P-384"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			socket, err := buildXdsUpstreamTLSSocketWthCert(tc.cfg)
			require.NoError(t, err)

			var ctx tlsv3.UpstreamTlsContext
			require.NoError(t, socket.GetTypedConfig().UnmarshalTo(&ctx))
			require.Equal(t, tc.wantSNI, ctx.Sni)
			params := ctx.CommonTlsContext.GetTlsParams()
			require.NotNil(t, params)
			require.Equal(t, tlsv3.TlsParameters_TLSv1_3, params.TlsMaximumProtocolVersion)
			require.Equal(t, tlsv3.TlsParameters_TLS_AUTO, params.TlsMinimumProtocolVersion)
			require.Equal(t, tc.wantCurves, params.EcdhCurves)

			var sans []*tlsv3.SubjectAltNameMatcher
			switch v := ctx.CommonTlsContext.ValidationContextType.(type) {
			case *tlsv3.CommonTlsContext_CombinedValidationContext:
				require.NotNil(t, v.CombinedValidationContext.DefaultValidationContext)
				sans = v.CombinedValidationContext.DefaultValidationContext.MatchTypedSubjectAltNames
			case *tlsv3.CommonTlsContext_ValidationContext:
				sans = v.ValidationContext.MatchTypedSubjectAltNames
			default:
				t.Fatalf("unexpected validation context %T", v)
			}
			require.Len(t, sans, tc.wantSANs)
		})
	}
}

// TestServiceUpstreamTLSParams checks that the TLS sockets to the JWKS, OIDC
// and rate limit services use the default post-quantum groups. These
// services have no Backend, so they cannot select other groups.
func TestServiceUpstreamTLSParams(t *testing.T) {
	jwks, err := buildXdsUpstreamTLSSocket("idp.example.com")
	require.NoError(t, err)
	rateLimit, err := buildRateLimitTLSocket()
	require.NoError(t, err)

	cases := []struct {
		name   string
		socket *corev3.TransportSocket
	}{
		{name: "jwks and oidc", socket: jwks},
		{name: "rate limit", socket: rateLimit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ctx tlsv3.UpstreamTlsContext
			require.NoError(t, tc.socket.GetTypedConfig().UnmarshalTo(&ctx))
			params := ctx.CommonTlsContext.GetTlsParams()
			require.NotNil(t, params)
			require.Equal(t, tlsv3.TlsParameters_TLSv1_3, params.TlsMaximumProtocolVersion)
			require.Equal(t, []string{"X25519MLKEM768", "X25519", "P-256", "P-384"}, params.EcdhCurves)
		})
	}
}
