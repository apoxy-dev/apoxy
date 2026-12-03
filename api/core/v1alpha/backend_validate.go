package v1alpha

import (
	"context"
	"fmt"
	"net"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
)

var (
	_ resourcestrategy.Defaulter       = &Backend{}
	_ resourcestrategy.Validater       = &Backend{}
	_ resourcestrategy.ValidateUpdater = &Backend{}
)

// Default normalizes user-supplied fields before validation. The xDS
// translator matches Spec.Protocol case-sensitively, so lowercase on
// write to keep "H2" from silently falling through to plaintext.
func (r *Backend) Default() {
	r.Spec.Protocol = BackendProto(strings.ToLower(string(r.Spec.Protocol)))
}

func (r *Backend) Validate(ctx context.Context) field.ErrorList {
	return r.validate()
}

// ValidateUpdate validates the new object. The API server calls it on the new
// object and gives the old object as the argument.
func (r *Backend) ValidateUpdate(ctx context.Context, _ runtime.Object) field.ErrorList {
	return r.validate()
}

func (r *Backend) validate() field.ErrorList {
	errs := field.ErrorList{}

	// Check that EITHER dynamic proxy OR endpoints set.
	if r.Spec.DynamicProxy == nil && len(r.Spec.Endpoints) == 0 {
		errs = append(errs, field.Required(field.NewPath("spec", "endpoints"), "endpoints cannot be empty"))
	}
	if r.Spec.DynamicProxy != nil && len(r.Spec.Endpoints) > 1 {
		errs = append(errs, field.Invalid(field.NewPath("spec", "endpoints"), r.Spec.Endpoints, "only one endpoint can be specified"))
	}

	for i, endpoint := range r.Spec.Endpoints {
		if endpoint.IP != "" && endpoint.FQDN != "" {
			errs = append(errs, field.Invalid(field.NewPath("spec", "endpoints", fmt.Sprintf("[%d]", i), "ip"), endpoint.IP, "ip and fqdn cannot be specified together"))
		}

		if endpoint.IP != "" {
			if net.ParseIP(endpoint.IP) == nil {
				errs = append(errs, field.Invalid(field.NewPath("spec", "endpoints", fmt.Sprintf("[%d]", i), "ip"), endpoint.IP, "invalid ip address"))
			}
		} else if endpoint.FQDN != "" {
			errs = append(errs, validation.IsFullyQualifiedDomainName(field.NewPath("spec", "endpoints", fmt.Sprintf("[%d]", i), "fqdn"), endpoint.FQDN)...)
		}
	}

	errs = append(errs, r.validateTLS()...)

	return errs
}

func (r *Backend) validateTLS() field.ErrorList {
	if r.Spec.TLS == nil {
		return nil
	}
	errs := field.ErrorList{}
	path := field.NewPath("spec", "tls")
	if r.Spec.Protocol != BackendProtoTLS && r.Spec.Protocol != BackendProtoH2 {
		errs = append(errs, field.Forbidden(path, `tls applies only when protocol is "tls" or "h2"`))
	}
	switch r.Spec.TLS.KeyExchange {
	case BackendTLSKeyExchangeDefault, BackendTLSKeyExchangePostQuantum, BackendTLSKeyExchangeClassical:
	default:
		errs = append(errs, field.NotSupported(path.Child("keyExchange"), r.Spec.TLS.KeyExchange,
			[]BackendTLSKeyExchange{BackendTLSKeyExchangeDefault, BackendTLSKeyExchangePostQuantum, BackendTLSKeyExchangeClassical}))
	}
	return errs
}
