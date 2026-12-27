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
