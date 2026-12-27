package builder

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	ctrlv1alpha1 "github.com/apoxy-dev/apoxy/api/controllers/v1alpha1"
	corev1alpha "github.com/apoxy-dev/apoxy/api/core/v1alpha"
	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	extensionsv1alpha2 "github.com/apoxy-dev/apoxy/api/extensions/v1alpha2"
	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
)

// TestValidateUpdateChecksNewObject goes through the strategy of the
// apiserver, which decides which object is the receiver.
func TestValidateUpdateChecksNewObject(t *testing.T) {
	kinds := []struct {
		name  string
		valid client.Object
		// breakSpec makes the spec invalid. editSpec changes a different field.
		breakSpec, editSpec func(client.Object)
	}{
		{
			name:  "core v1alpha2 Proxy",
			valid: &corev1alpha2.Proxy{},
			breakSpec: func(o client.Object) {
				o.(*corev1alpha2.Proxy).Spec.Shutdown.MinimumDrainTime.Duration = 2 * corev1alpha2.DefaultDrainTimeout
			},
			editSpec: func(o client.Object) {
				o.(*corev1alpha2.Proxy).Spec.Provider = corev1alpha2.InfraProviderUnmanaged
			},
		},
		{
			name:  "controllers v1alpha1 Proxy",
			valid: &ctrlv1alpha1.Proxy{},
			breakSpec: func(o client.Object) {
				o.(*ctrlv1alpha1.Proxy).Spec.MinimumDrainTime.Duration = 2 * ctrlv1alpha1.DefaultDrainTimeout
			},
			editSpec: func(o client.Object) {
				o.(*ctrlv1alpha1.Proxy).Spec.Provider = ctrlv1alpha1.InfraProviderUnmanaged
			},
		},
		{
			name: "core v1alpha CloudMonitoringIntegration",
			valid: &corev1alpha.CloudMonitoringIntegration{Spec: corev1alpha.CloudMonitoringIntegrationSpec{
				DatadogCredentials: &corev1alpha.DatadogCredentials{APIKey: "key"},
			}},
			breakSpec: func(o client.Object) {
				o.(*corev1alpha.CloudMonitoringIntegration).Spec.DatadogCredentials.APIKey = ""
			},
			editSpec: func(o client.Object) {
				o.(*corev1alpha.CloudMonitoringIntegration).Spec.DatadogCredentials.Site = "datadoghq.eu"
			},
		},
		{
			name: "core v1alpha2 CloudMonitoringIntegration",
			valid: &corev1alpha2.CloudMonitoringIntegration{Spec: corev1alpha2.CloudMonitoringIntegrationSpec{
				DatadogCredentials: &corev1alpha2.DatadogCredentials{APIKey: "key"},
			}},
			breakSpec: func(o client.Object) {
				o.(*corev1alpha2.CloudMonitoringIntegration).Spec.DatadogCredentials.APIKey = ""
			},
			editSpec: func(o client.Object) {
				o.(*corev1alpha2.CloudMonitoringIntegration).Spec.DatadogCredentials.Site = "datadoghq.eu"
			},
		},
		{
			name: "extensions v1alpha2 EdgeFunction",
			valid: &extensionsv1alpha2.EdgeFunction{Spec: extensionsv1alpha2.EdgeFunctionSpec{
				Template: extensionsv1alpha2.EdgeFunctionRevisionSpec{Code: extensionsv1alpha2.EdgeFunctionCodeSource{
					JsSource: &extensionsv1alpha2.JavaScriptSource{
						Assets: &extensionsv1alpha2.JavaScriptAssetsSource{
							Files: []extensionsv1alpha2.SourceFile{{Path: "index.js", Content: "export default {}"}},
						},
						Entrypoint: "index.js",
					},
				}},
			}},
			breakSpec: func(o client.Object) {
				o.(*extensionsv1alpha2.EdgeFunction).Spec.Template.Code.JsSource.Assets.Files[0].Content = ""
			},
			editSpec: func(o client.Object) {
				o.(*extensionsv1alpha2.EdgeFunction).Spec.RevisionHistoryLimit = ptr.To[int32](3)
			},
		},
		{
			name: "extensions v1alpha2 HTTPRouteFilter",
			valid: &extensionsv1alpha2.HTTPRouteFilter{Spec: extensionsv1alpha2.HTTPRouteFilterSpec{
				Compressor: &extensionsv1alpha2.CompressorSpec{MinContentLength: ptr.To[uint32](100)},
			}},
			breakSpec: func(o client.Object) {
				o.(*extensionsv1alpha2.HTTPRouteFilter).Spec.Compressor.MinContentLength = ptr.To[uint32](1)
			},
			editSpec: func(o client.Object) {
				o.(*extensionsv1alpha2.HTTPRouteFilter).Spec.Compressor.ContentType = []string{"text/html"}
			},
		},
	}

	edited := func(o client.Object, edit func(client.Object)) client.Object {
		out := o.DeepCopyObject().(client.Object)
		edit(out)
		return out
	}
	for _, k := range kinds {
		valid := k.valid
		if d, ok := valid.(resourcestrategy.Defaulter); ok {
			d.Default()
		}
		invalid := edited(valid, k.breakSpec)
		cases := []struct {
			name     string
			old, new runtime.Object
			wantErr  bool
		}{
			{name: "valid edit", old: valid, new: edited(valid, k.editSpec)},
			{name: "valid to invalid", old: valid, new: invalid, wantErr: true},
			{name: "invalid to valid", old: invalid, new: valid},
			{name: "invalid spec with a metadata write", old: invalid, new: edited(invalid, func(o client.Object) {
				o.SetFinalizers([]string{"apoxy.dev/test"})
			})},
			{name: "spec edit that stays invalid", old: invalid, new: edited(invalid, k.editSpec), wantErr: true},
		}
		for _, tc := range cases {
			t.Run(k.name+"/"+tc.name, func(t *testing.T) {
				errs := defaultStrategy{}.ValidateUpdate(context.Background(), tc.new, tc.old)
				require.Equal(t, tc.wantErr, len(errs) > 0, "errors: %v", errs)
			})
		}
	}
}
