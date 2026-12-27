package apiserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"

	"github.com/apoxy-dev/apoxy/api/resource"
)

const (
	// apiWaitTimeout is the time for all served APIs together.
	apiWaitTimeout  = 2 * time.Minute
	apiWaitInterval = 500 * time.Millisecond
)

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
	check := func(gv schema.GroupVersion) error {
		if _, err := dc.ServerResourcesForGroupVersion(gv.String()); err != nil {
			return err
		}
		for _, gvr := range byVersion[gv] {
			if _, err := mapper.ResourceFor(gvr); err != nil {
				return err
			}
		}
		return nil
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
			if err := check(gv); err != nil {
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
