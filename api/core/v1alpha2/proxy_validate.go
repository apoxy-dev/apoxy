package v1alpha2

import (
	"context"
	"net/url"
	"regexp"

	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	runtime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
)

// envoyVersionRe matches an Envoy release tag such as "v1.35.13". The
// leading "v" is optional.
var envoyVersionRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

var _ resourcestrategy.Defaulter = &Proxy{}

// Default sets the default values for a Proxy.
func (r *Proxy) Default() {
	if r.Spec.Shutdown == nil {
		r.Spec.Shutdown = &ShutdownConfig{}
	}
	if r.Spec.Shutdown.DrainTimeout == nil {
		r.Spec.Shutdown.DrainTimeout = &metav1.Duration{Duration: DefaultDrainTimeout}
	}
	if r.Spec.Shutdown.MinimumDrainTime == nil {
		r.Spec.Shutdown.MinimumDrainTime = &metav1.Duration{Duration: DefaultDrainTimeout}
	}
}

var _ resourcestrategy.Validater = &Proxy{}
var _ resourcestrategy.ValidateUpdater = &Proxy{}

// isCloudProvider returns true if the proxy uses the cloud infrastructure provider.
func isCloudProvider(p InfraProvider) bool {
	return p == InfraProviderCloud || p == ""
}

func (r *Proxy) validate() field.ErrorList {
	errs := field.ErrorList{}
	spec := r.Spec

	if spec.Shutdown.MinimumDrainTime.Duration > spec.Shutdown.DrainTimeout.Duration {
		errs = append(errs,
			field.Forbidden(
				field.NewPath("spec", "shutdown", "minimumDrainTime"),
				"minimumDrainTime must be less than or equal to drainTimeout"))
	}

	errs = append(errs, validateListeners(spec.Listeners, field.NewPath("spec", "listeners"))...)

	// Telemetry settings are managed by CloudMonitoringIntegration for cloud proxies.
	if isCloudProvider(spec.Provider) && spec.Telemetry != nil {
		telPath := field.NewPath("spec", "telemetry")
		msg := "telemetry settings are not configurable for cloud proxies; use CloudMonitoringIntegration instead"
		if spec.Telemetry.AccessLogs != nil {
			errs = append(errs, field.Forbidden(telPath.Child("accessLogs"), msg))
		}
		if spec.Telemetry.ContentLogs != nil {
			errs = append(errs, field.Forbidden(telPath.Child("contentLogs"), msg))
		}
		if spec.Telemetry.Tracing != nil {
			errs = append(errs, field.Forbidden(telPath.Child("tracing"), msg))
		}
		if spec.Telemetry.OtelCollectorConfig != nil {
			errs = append(errs, field.Forbidden(telPath.Child("otelCollectorConfig"), msg))
		}
		if spec.Telemetry.ThirdPartySinks != nil {
			errs = append(errs, field.Forbidden(telPath.Child("thirdPartySinks"), msg))
		}
	}

	if spec.Envoy != nil {
		envoyPath := field.NewPath("spec", "envoy")
		// The Envoy binary of a cloud proxy is chosen by the platform.
		if isCloudProvider(spec.Provider) {
			errs = append(errs, field.Forbidden(envoyPath, "envoy settings are not configurable for cloud proxies"))
		}
		if v := spec.Envoy.Version; v != "" && !envoyVersionRe.MatchString(v) {
			errs = append(errs, field.Invalid(envoyPath.Child("version"), v,
				"must be a release tag such as v1.35.13"))
		}
		if u := spec.Envoy.ReleaseURL; u != "" {
			parsed, err := url.Parse(u)
			if err != nil {
				errs = append(errs, field.Invalid(envoyPath.Child("releaseURL"), u, "must be a valid URL"))
			} else if parsed.Scheme != "http" && parsed.Scheme != "https" {
				errs = append(errs, field.Invalid(envoyPath.Child("releaseURL"), u, "must be an http or https URL"))
			} else if parsed.Host == "" {
				errs = append(errs, field.Invalid(envoyPath.Child("releaseURL"), u, "must have a host"))
			}
		}
	}

	return errs
}

func validateListeners(listeners []ProxyListener, path *field.Path) field.ErrorList {
	errs := field.ErrorList{}
	ports := map[gwapiv1.PortNumber]bool{}
	for i, l := range listeners {
		for _, msg := range validation.IsValidPortNum(int(l.Port)) {
			errs = append(errs, field.Invalid(path.Index(i).Child("port"), l.Port, msg))
		}
		if ports[l.Port] {
			errs = append(errs, field.Duplicate(path.Index(i).Child("port"), l.Port))
		}
		ports[l.Port] = true
		if l.HTTP2 == nil {
			continue
		}
		switch l.HTTP2.OnInvalidMessage {
		case "", InvalidMessageTerminateConnection, InvalidMessageTerminateStream:
		default:
			errs = append(errs, field.NotSupported(
				path.Index(i).Child("http2", "onInvalidMessage"),
				l.HTTP2.OnInvalidMessage,
				[]InvalidMessageAction{InvalidMessageTerminateConnection, InvalidMessageTerminateStream},
			))
		}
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
