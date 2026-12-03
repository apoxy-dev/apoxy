package runner

import (
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
)

func TestGatewayStatusMutator(t *testing.T) {
	ipType := gwapiv1.IPAddressType
	addrs := func(ips ...string) []gwapiv1.GatewayStatusAddress {
		out := make([]gwapiv1.GatewayStatusAddress, 0, len(ips))
		for _, ip := range ips {
			out = append(out, gwapiv1.GatewayStatusAddress{Type: &ipType, Value: ip})
		}
		return out
	}
	accepted := []metav1.Condition{{
		Type:   string(gwapiv1.GatewayConditionAccepted),
		Status: metav1.ConditionTrue,
		Reason: string(gwapiv1.GatewayReasonAccepted),
	}}
	listeners := []gwapiv1.ListenerStatus{{
		Name: "http",
		Conditions: []metav1.Condition{{
			Type:   string(gwapiv1.ListenerConditionProgrammed),
			Status: metav1.ConditionTrue,
			Reason: string(gwapiv1.ListenerReasonProgrammed),
		}},
	}}

	cases := []struct {
		name       string
		current    gwapiv1.GatewayStatus
		translated gwapiv1.GatewayStatus
		want       gwapiv1.GatewayStatus
	}{
		{
			name:       "result without addresses keeps current addresses",
			current:    gwapiv1.GatewayStatus{Addresses: addrs("192.0.2.1", "192.0.2.2")},
			translated: gwapiv1.GatewayStatus{Conditions: accepted, Listeners: listeners},
			want: gwapiv1.GatewayStatus{
				Addresses:  addrs("192.0.2.1", "192.0.2.2"),
				Conditions: accepted,
				Listeners:  listeners,
			},
		},
		{
			name:       "stale addresses in result do not replace current addresses",
			current:    gwapiv1.GatewayStatus{Addresses: addrs("192.0.2.1")},
			translated: gwapiv1.GatewayStatus{Addresses: addrs("198.51.100.1"), Conditions: accepted},
			want:       gwapiv1.GatewayStatus{Addresses: addrs("192.0.2.1"), Conditions: accepted},
		},
		{
			name:       "no addresses on either side",
			current:    gwapiv1.GatewayStatus{},
			translated: gwapiv1.GatewayStatus{Conditions: accepted},
			want:       gwapiv1.GatewayStatus{Conditions: accepted},
		},
		{
			name: "result replaces current conditions and listeners",
			current: gwapiv1.GatewayStatus{
				Addresses: addrs("192.0.2.1"),
				Conditions: []metav1.Condition{{
					Type:   string(gwapiv1.GatewayConditionAccepted),
					Status: metav1.ConditionFalse,
					Reason: string(gwapiv1.GatewayReasonInvalid),
				}},
				Listeners: []gwapiv1.ListenerStatus{{Name: "old"}},
			},
			translated: gwapiv1.GatewayStatus{Conditions: accepted, Listeners: listeners},
			want: gwapiv1.GatewayStatus{
				Addresses:  addrs("192.0.2.1"),
				Conditions: accepted,
				Listeners:  listeners,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "default"},
				Status:     gatewayv1.GatewayStatus{GatewayStatus: tc.current},
			}
			translated := tc.translated.DeepCopy()

			got := gatewayStatusMutator(translated).Mutate(gw).(*gatewayv1.Gateway)

			assert.Equal(t, tc.want, got.Status.GatewayStatus)
			// The translator result must not change.
			assert.Equal(t, &tc.translated, translated)
		})
	}
}
