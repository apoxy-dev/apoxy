package v1alpha

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

// TestBackend_ValidateTLS checks spec.tls validation, on create and on update.
// An update validates the new object, not the stored one.
func TestBackend_ValidateTLS(t *testing.T) {
	backend := func(proto BackendProto, kx BackendTLSKeyExchange) *Backend {
		return &Backend{Spec: BackendSpec{
			Endpoints: []BackendEndpoint{{FQDN: "example.com"}},
			Protocol:  proto,
			TLS:       &BackendTLS{KeyExchange: kx},
		}}
	}
	cases := []struct {
		name      string
		old, new  *Backend
		wantField string
		wantType  field.ErrorType
	}{
		{name: "classical on tls", new: backend(BackendProtoTLS, BackendTLSKeyExchangeClassical)},
		{name: "empty on h2", new: backend(BackendProtoH2, "")},
		{name: "unknown value", new: backend(BackendProtoTLS, "classical"), wantField: "spec.tls.keyExchange", wantType: field.ErrorTypeNotSupported},
		{name: "cleartext protocol", new: backend(BackendProtoH2C, BackendTLSKeyExchangeClassical), wantField: "spec.tls", wantType: field.ErrorTypeForbidden},
		{name: "update valid to invalid", old: backend(BackendProtoTLS, BackendTLSKeyExchangeClassical), new: backend(BackendProtoTLS, "classical"), wantField: "spec.tls.keyExchange", wantType: field.ErrorTypeNotSupported},
		{name: "update invalid to valid", old: backend(BackendProtoTLS, "classical"), new: backend(BackendProtoTLS, BackendTLSKeyExchangeClassical)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var errs field.ErrorList
			if tc.old != nil {
				errs = tc.new.ValidateUpdate(context.Background(), tc.old)
			} else {
				errs = tc.new.Validate(context.Background())
			}
			if tc.wantField == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1)
			assert.Equal(t, tc.wantField, errs[0].Field)
			assert.Equal(t, tc.wantType, errs[0].Type)
		})
	}
}
