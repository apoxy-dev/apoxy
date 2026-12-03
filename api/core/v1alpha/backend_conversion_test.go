package v1alpha

import (
	"testing"

	"github.com/stretchr/testify/require"

	v1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
)

// TestBackendTLSConversion checks that spec.tls survives a round trip through
// the storage version. A loss here would turn the post-quantum key exchange
// back on for a backend that has opted out.
func TestBackendTLSConversion(t *testing.T) {
	cases := []struct {
		name string
		tls  *BackendTLS
	}{
		{name: "no tls", tls: nil},
		{name: "empty tls", tls: &BackendTLS{}},
		{name: "classical", tls: &BackendTLS{KeyExchange: BackendTLSKeyExchangeClassical}},
		{name: "post-quantum", tls: &BackendTLS{KeyExchange: BackendTLSKeyExchangePostQuantum}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := &Backend{Spec: BackendSpec{
				Endpoints: []BackendEndpoint{{FQDN: "example.com"}},
				Protocol:  BackendProtoTLS,
				TLS:       tc.tls,
			}}
			stored := &v1alpha2.Backend{}
			require.NoError(t, in.ConvertToStorageVersion(stored))
			if tc.tls == nil {
				require.Nil(t, stored.Spec.TLS)
			} else {
				require.Equal(t, v1alpha2.BackendTLSKeyExchange(tc.tls.KeyExchange), stored.Spec.TLS.KeyExchange)
			}

			out := &Backend{}
			require.NoError(t, out.ConvertFromStorageVersion(stored))
			require.Equal(t, in.Spec, out.Spec)
		})
	}
}
