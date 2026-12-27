package v1alpha1

import (
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	runtime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
)

var _ resourcestrategy.Defaulter = &Proxy{}

// Default sets the default values for a Proxy.
func (r *Proxy) Default() {
	if r.Status.Phase == "" {
		r.Status.Phase = ProxyPhasePending
	}
	if r.Spec.DrainTimeout == nil {
		r.Spec.DrainTimeout = &metav1.Duration{Duration: DefaultDrainTimeout}
	}
	if r.Spec.MinimumDrainTime == nil {
		r.Spec.MinimumDrainTime = &metav1.Duration{Duration: DefaultDrainTimeout}
	}
}

var _ resourcestrategy.Validater = &Proxy{}
var _ resourcestrategy.ValidateUpdater = &Proxy{}

func (r *Proxy) validate() field.ErrorList {
	errs := field.ErrorList{}
	spec := r.Spec

	if spec.MinimumDrainTime.Duration > spec.DrainTimeout.Duration {
		errs = append(errs, field.Invalid(field.NewPath("spec", "minimumDrainTime"), r.Spec.MinimumDrainTime, "minimumDrainTime must be less than or equal to drainTimeout"))
	}

	return errs
}

func (r *Proxy) Validate(ctx context.Context) field.ErrorList {
	return r.validate()
}

// ValidateUpdate validates the receiver, which is the new object. The argument
// is the stored object. Status and finalizer writes do not change the spec, so
// they must continue to work on an object that was stored with an invalid spec.
func (r *Proxy) ValidateUpdate(ctx context.Context, old runtime.Object) field.ErrorList {
	if o, ok := old.(*Proxy); ok && equality.Semantic.DeepEqual(o.Spec, r.Spec) {
		return nil
	}
	return r.validate()
}
