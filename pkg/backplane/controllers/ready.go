package controllers

import (
	"context"
	stderrors "errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/apoxy-dev/apoxy/pkg/backplane/envoy"
	"github.com/apoxy-dev/apoxy/pkg/backplane/healthchecker"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
)

// envoyRestartUptime is how long Envoy must run after a restart before the
// replica is ready. An Envoy that exits soon after each start is never ready.
const envoyRestartUptime = 5 * time.Second

// envoyReadyChecker reports whether the Envoy process runs. It does not call
// the Envoy admin API, which answers 503 on /ready during a drain. A replica
// that drains must stay ready until Envoy exits.
type envoyReadyChecker struct {
	reader    client.Reader
	proxyName string
	status    func() envoy.RuntimeStatus
}

// ReadyChecker returns a health checker that fails while no Envoy process runs
// for an existing Proxy.
func (r *ProxyReconciler) ReadyChecker() healthchecker.HealthChecker {
	return &envoyReadyChecker{
		reader:    r.Client,
		proxyName: r.proxyName,
		status:    r.RuntimeStatus,
	}
}

// Check implements healthchecker.HealthChecker.
func (c *envoyReadyChecker) Check(ctx context.Context) (bool, error) {
	s := c.status()
	if s.Running {
		if s.LastExit != nil && time.Since(s.StartedAt) < envoyRestartUptime {
			return false, stderrors.New("envoy restarted a short time ago")
		}
		return true, nil
	}

	if s.StartedAt.IsZero() {
		// Envoy starts only when the Proxy exists. An install that waits for
		// ready pods can create the Proxy only after the wait, so a missing
		// Proxy does not make the replica unready.
		err := c.reader.Get(ctx, types.NamespacedName{Name: c.proxyName}, &corev1alpha2.Proxy{})
		if errors.IsNotFound(err) {
			return true, nil
		}
		if err != nil {
			return false, fmt.Errorf("failed to get Proxy %s: %w", c.proxyName, err)
		}
	}

	return false, stderrors.New("envoy is not running")
}

// gatewayReadyChecker reports whether the listener check of each Gateway of the
// Proxy is registered. Envoy runs before it has listeners, so without this
// check a new replica is ready too early. The listener checks do the rest.
type gatewayReadyChecker struct {
	r *GatewayReconciler
}

// ReadyChecker returns a health checker that fails while a Gateway of an
// existing Proxy has no listener check.
func (r *GatewayReconciler) ReadyChecker() healthchecker.HealthChecker {
	return &gatewayReadyChecker{r: r}
}

// Check implements healthchecker.HealthChecker. Before the manager starts, the
// reads fail at once. After that they wait for the cache sync until the request
// ends. The replica is not ready in both cases.
func (c *gatewayReadyChecker) Check(ctx context.Context) (bool, error) {
	err := c.r.Get(ctx, types.NamespacedName{Name: c.r.proxyName}, &corev1alpha2.Proxy{})
	if errors.IsNotFound(err) {
		// See envoyReadyChecker for the reason.
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to get Proxy %s: %w", c.r.proxyName, err)
	}

	var gws gatewayv1.GatewayList
	if err := c.r.List(ctx, &gws); err != nil {
		return false, fmt.Errorf("failed to list Gateways: %w", err)
	}
	for i := range gws.Items {
		gw := &gws.Items[i]
		if !gw.DeletionTimestamp.IsZero() || !c.r.isGatewayForProxy(gw) || len(c.r.extractEnvoyListeners(gw)) == 0 {
			continue
		}
		if !c.r.healthChecker.Registered(listenerCheckName(gw.Name)) {
			return false, fmt.Errorf("gateway %s has no listener check yet", gw.Name)
		}
	}
	return true, nil
}
