package controllers

import (
	"context"
	"fmt"
	"strconv"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/apoxy-dev/apoxy/pkg/backplane/envoy"
	"github.com/apoxy-dev/apoxy/pkg/backplane/healthchecker"
	"github.com/apoxy-dev/apoxy/pkg/gateway/xds/bootstrap"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
)

var _ reconcile.Reconciler = &GatewayReconciler{}

// GatewayReconciler reconciles Gateway objects and validates their listeners
// against the associated Proxy's Envoy configuration.
type GatewayReconciler struct {
	client.Client

	// proxyName is the name of the Proxy resource managed by this Backplane.
	proxyName string

	// healthChecker is used to register health checks for Gateway listeners.
	healthChecker *healthchecker.AggregatedHealthChecker
}

// NewGatewayReconciler creates a new GatewayReconciler.
func NewGatewayReconciler(client client.Client, proxyName string, hc *healthchecker.AggregatedHealthChecker) *GatewayReconciler {
	return &GatewayReconciler{
		Client:        client,
		proxyName:     proxyName,
		healthChecker: hc,
	}
}

// Reconcile implements the reconcile.Reconciler interface.
func (r *GatewayReconciler) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	log := log.FromContext(ctx)

	gw := &gatewayv1.Gateway{}
	err := r.Get(ctx, request.NamespacedName, gw)
	if errors.IsNotFound(err) {
		r.setListenerCheck(request.Name, nil)
		return reconcile.Result{}, nil
	}
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("failed to get Gateway: %w", err)
	}

	if !r.isGatewayForProxy(gw) {
		log.Info("Gateway not associated with this proxy", "gateway", gw.Name, "proxy", r.proxyName)
		r.setListenerCheck(gw.Name, nil)
		return reconcile.Result{}, nil
	}

	log.Info("Reconciling Gateway", "gateway", gw.Name)

	// Fetch the associated Proxy to get admin endpoint information.
	proxy := &corev1alpha2.Proxy{}
	err = r.Get(ctx, types.NamespacedName{Name: r.proxyName}, proxy)
	if err != nil {
		if errors.IsNotFound(err) {
			// The watch on the Proxy starts this again when the Proxy exists.
			log.Info("Associated Proxy not found", "proxy", r.proxyName)
			r.setListenerCheck(gw.Name, nil)
			return reconcile.Result{}, nil
		}
		return reconcile.Result{}, fmt.Errorf("failed to get Proxy: %w", err)
	}

	// Envoy has no listeners for a Gateway that is being deleted.
	var listeners []*envoy.Listener
	if gw.DeletionTimestamp.IsZero() {
		listeners = r.extractEnvoyListeners(gw)
	}
	r.setListenerCheck(gw.Name, listeners)
	if len(listeners) > 0 {
		log.Info("Registered listener health checks", "gateway", gw.Name, "listeners", len(listeners))
	}

	err = r.updateGatewayStatus(ctx, gw, proxy)
	if err != nil {
		return reconcile.Result{}, fmt.Errorf("failed to update Gateway status: %w", err)
	}

	return reconcile.Result{}, nil
}

// listenerCheckName returns the name of the listener health check of a Gateway.
func listenerCheckName(gateway string) string {
	return fmt.Sprintf("gateway-%s-listeners", gateway)
}

// setListenerCheck registers the listener health check of a Gateway. With no
// listeners it removes the check, which would fail until the next restart.
func (r *GatewayReconciler) setListenerCheck(gateway string, listeners []*envoy.Listener) {
	if r.healthChecker == nil {
		return
	}
	if len(listeners) == 0 {
		r.healthChecker.Unregister(listenerCheckName(gateway))
		return
	}
	adminHost := bootstrap.EnvoyAdminAddress + ":" + strconv.Itoa(bootstrap.EnvoyAdminPort)
	r.healthChecker.Register(listenerCheckName(gateway), envoy.NewReadyChecker(adminHost, listeners...))
}

// gatewaysForProxy returns a request for each Gateway of the Proxy.
func (r *GatewayReconciler) gatewaysForProxy(ctx context.Context, _ client.Object) []reconcile.Request {
	var gws gatewayv1.GatewayList
	if err := r.List(ctx, &gws); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list the Gateways of the Proxy", "proxy", r.proxyName)
		return nil
	}
	var reqs []reconcile.Request
	for i := range gws.Items {
		if r.isGatewayForProxy(&gws.Items[i]) {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&gws.Items[i])})
		}
	}
	return reqs
}

// isGatewayForProxy checks if the Gateway is associated with the Proxy managed by this Backplane.
func (r *GatewayReconciler) isGatewayForProxy(gw *gatewayv1.Gateway) bool {
	if gw.Spec.Infrastructure == nil {
		return false
	}

	ref := gw.Spec.Infrastructure.ParametersRef
	if ref == nil {
		return false
	}

	return ref.Kind == "Proxy" && ref.Name == r.proxyName
}

// extractEnvoyListeners converts Gateway listeners to Envoy listener format for
// health checking. Envoy has one listener for all Gateway listeners that share a
// port and a protocol, and its name is not always the name of the Gateway
// listener. So the result has each port and protocol one time and no name.
func (r *GatewayReconciler) extractEnvoyListeners(gw *gatewayv1.Gateway) []*envoy.Listener {
	type portKey struct {
		port     gwapiv1.PortNumber
		protocol corev3.SocketAddress_Protocol
	}
	seen := map[portKey]bool{}
	listeners := make([]*envoy.Listener, 0, len(gw.Spec.Listeners))

	for _, l := range gw.Spec.Listeners {
		var protocol corev3.SocketAddress_Protocol
		switch l.Protocol {
		case gwapiv1.HTTPProtocolType, gwapiv1.HTTPSProtocolType, gwapiv1.TLSProtocolType, gwapiv1.TCPProtocolType:
			protocol = corev3.SocketAddress_TCP
		case gwapiv1.UDPProtocolType:
			protocol = corev3.SocketAddress_UDP
		default: // Skip unknown protocols.
			continue
		}

		key := portKey{port: l.Port, protocol: protocol}
		if seen[key] {
			continue
		}
		seen[key] = true

		listeners = append(listeners, &envoy.Listener{
			Address: corev3.Address{
				Address: &corev3.Address_SocketAddress{
					SocketAddress: &corev3.SocketAddress{
						Protocol: protocol,
						PortSpecifier: &corev3.SocketAddress_PortValue{
							PortValue: uint32(l.Port),
						},
					},
				},
			},
		})
	}

	return listeners
}

// updateGatewayStatus updates the Gateway status based on the Proxy state.
// Note: Gateway status conditions (Accepted, Programmed) are now managed by the
// apiserver's status runner which subscribes to translation pipeline status updates.
// This function is kept for potential future health-check based status updates.
func (r *GatewayReconciler) updateGatewayStatus(ctx context.Context, gw *gatewayv1.Gateway, proxy *corev1alpha2.Proxy) error {
	// Status conditions are managed by the apiserver status runner.
	// The backplane should only update status based on health checks or
	// runtime information that isn't available at translation time.
	return nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *GatewayReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&gatewayv1.Gateway{}).
		Watches(&corev1alpha2.Proxy{},
			handler.EnqueueRequestsFromMapFunc(r.gatewaysForProxy),
			builder.WithPredicates(namePredicate(r.proxyName)),
		).
		WithOptions(controller.Options{
			MaxConcurrentReconciles: 1,
		}).
		Complete(r)
}
