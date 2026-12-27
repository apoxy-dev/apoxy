package v1alpha2

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
)

var _ resourcestrategy.Validater = &HTTPRouteFilter{}
var _ resourcestrategy.ValidateUpdater = &HTTPRouteFilter{}

func (h *HTTPRouteFilter) Validate(ctx context.Context) field.ErrorList {
	return h.validate()
}

// ValidateUpdate validates the receiver, which is the new object. The argument
// is the stored object. Status and finalizer writes do not change the spec, so
// they must continue to work on an object that was stored with an invalid spec.
func (h *HTTPRouteFilter) ValidateUpdate(ctx context.Context, old runtime.Object) field.ErrorList {
	if o, ok := old.(*HTTPRouteFilter); ok && equality.Semantic.DeepEqual(o.Spec, h.Spec) {
		return nil
	}
	return h.validate()
}

func (h *HTTPRouteFilter) validate() field.ErrorList {
	errs := field.ErrorList{}
	specPath := field.NewPath("spec")

	if h.Spec.Compressor != nil {
		errs = append(errs, validateCompressorSpec(h.Spec.Compressor, specPath.Child("compressor"))...)
	}

	return errs
}

func validateCompressorSpec(spec *CompressorSpec, fldPath *field.Path) field.ErrorList {
	errs := field.ErrorList{}

	if spec.Disabled != nil && *spec.Disabled {
		// When disabled, no other fields may be set.
		if len(spec.Algorithms) > 0 {
			errs = append(errs, field.Forbidden(fldPath.Child("algorithms"), "cannot be set when disabled is true"))
		}
		if spec.MinContentLength != nil {
			errs = append(errs, field.Forbidden(fldPath.Child("minContentLength"), "cannot be set when disabled is true"))
		}
		if len(spec.ContentType) > 0 {
			errs = append(errs, field.Forbidden(fldPath.Child("contentType"), "cannot be set when disabled is true"))
		}
		return errs
	}

	if spec.MinContentLength != nil && *spec.MinContentLength < 50 {
		errs = append(errs, field.Invalid(fldPath.Child("minContentLength"), *spec.MinContentLength, "must be at least 50"))
	}

	return errs
}
