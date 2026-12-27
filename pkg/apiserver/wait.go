package apiserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/apoxy-dev/apoxy/api/resource"
)

const (
	// apiWaitTimeout is the time for all served APIs together.
	apiWaitTimeout  = 2 * time.Minute
	apiWaitInterval = 500 * time.Millisecond
	// apiCheckTimeout is the time for one check of one group version, and for
	// one discovery request of the RESTMapper.
	apiCheckTimeout = 10 * time.Second
)

// restMapperProvider returns a provider of a RESTMapper whose discovery
// requests end after timeout. The client of the manager has no timeout,
// because its watches stay open, and the RESTMapper calls take no context.
func restMapperProvider(timeout time.Duration) func(*rest.Config, *http.Client) (meta.RESTMapper, error) {
	return func(cfg *rest.Config, _ *http.Client) (meta.RESTMapper, error) {
		cfg = rest.CopyConfig(cfg)
		cfg.Timeout = timeout
		httpClient, err := rest.HTTPClientFor(cfg)
		if err != nil {
			return nil, fmt.Errorf("failed to create discovery HTTP client: %w", err)
		}
		return apiutil.NewDynamicRESTMapper(cfg, httpClient)
	}
}

// waitForAPIs waits until a client of cfg can use each of the resources. In a
// cluster that client goes through the Kubernetes API aggregator, which makes
// each group version available at a different time.
//
// mapper must be the RESTMapper of the controllers. Its first lookup reads a
// discovery document that can be older than the state of the aggregator, so an
// answer from the group version alone does not show that the mapper is ready.
// That document can also list a group version that does not answer yet.
func waitForAPIs(
	ctx context.Context,
	cfg *rest.Config,
	mapper meta.RESTMapper,
	resources []resource.Object,
	timeout time.Duration,
) error {
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return fmt.Errorf("failed to create discovery client: %w", err)
	}

	var pending []schema.GroupVersion
	byVersion := map[schema.GroupVersion][]schema.GroupVersionResource{}
	for _, r := range resources {
		gvr := r.GetGroupVersionResource()
		gv := gvr.GroupVersion()
		if byVersion[gv] == nil {
			pending = append(pending, gv)
		}
		byVersion[gv] = append(byVersion[gv], gvr)
	}
	check := func(ctx context.Context, gv schema.GroupVersion) error {
		if err := dc.RESTClient().Get().AbsPath("/apis", gv.Group, gv.Version).Do(ctx).Error(); err != nil {
			return err
		}
		for _, gvr := range byVersion[gv] {
			if _, err := mapper.ResourceFor(gvr); err != nil {
				return err
			}
		}
		return nil
	}
	// The RESTMapper takes no context, so wait for the check in a goroutine.
	// The goroutine ends when the requests of the RESTMapper time out.
	checkWithTimeout := func(ctx context.Context, gv schema.GroupVersion) error {
		ctx, cancel := context.WithTimeout(ctx, apiCheckTimeout)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- check(ctx, gv) }()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	slog.Info("Waiting for the served APIs", "groupVersions", pending)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		// Check every group version each time. One that never comes must not
		// hide the others.
		var errs []error
		var next []schema.GroupVersion
		for _, gv := range pending {
			err := ctx.Err()
			if err == nil {
				err = checkWithTimeout(ctx, gv)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", gv, err))
				next = append(next, gv)
			}
		}
		if len(next) == 0 {
			return nil
		}
		pending = next

		select {
		case <-ctx.Done():
			return fmt.Errorf("APIs are not available: %w", errors.Join(errs...))
		case <-time.After(apiWaitInterval):
		}
	}
}
