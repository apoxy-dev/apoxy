package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apidiscoveryv2 "k8s.io/api/apidiscovery/v2"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	policyv1alpha1 "github.com/apoxy-dev/apoxy/api/policy/v1alpha1"
	"github.com/apoxy-dev/apoxy/api/resource"
	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
)

// fakeAggregator answers discovery requests as the Kubernetes API aggregator
// does. Each group version starts to answer after its own delay.
type fakeAggregator struct {
	start     time.Time
	resources []resource.Object
	delay     map[schema.GroupVersion]time.Duration
	// aggregated turns on the aggregated discovery document.
	aggregated bool
	// listEarly puts the group versions in the document before they answer.
	listEarly bool
}

func (f *fakeAggregator) ready(gv schema.GroupVersion) bool {
	return time.Since(f.start) >= f.delay[gv]
}

func (f *fakeAggregator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	write := func(contentType string, v any) {
		w.Header().Set("Content-Type", contentType)
		_ = json.NewEncoder(w).Encode(v)
	}
	const aggregatedType = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
	switch {
	case r.URL.Path == "/api" && f.aggregated:
		write(aggregatedType, &apidiscoveryv2.APIGroupDiscoveryList{})
	case r.URL.Path == "/api":
		write("application/json", &metav1.APIVersions{})
	case r.URL.Path == "/apis":
		var groups []apidiscoveryv2.APIGroupDiscovery
		list := &metav1.APIGroupList{}
		for _, o := range f.resources {
			gvr := o.GetGroupVersionResource()
			if !f.listEarly && !f.ready(gvr.GroupVersion()) {
				continue
			}
			groups = append(groups, apidiscoveryv2.APIGroupDiscovery{
				ObjectMeta: metav1.ObjectMeta{Name: gvr.Group},
				Versions: []apidiscoveryv2.APIVersionDiscovery{{
					Version:   gvr.Version,
					Freshness: apidiscoveryv2.DiscoveryFreshnessCurrent,
					Resources: []apidiscoveryv2.APIResourceDiscovery{{
						Resource:     gvr.Resource,
						ResponseKind: &metav1.GroupVersionKind{Group: gvr.Group, Version: gvr.Version, Kind: "Test"},
						Scope:        apidiscoveryv2.ScopeCluster,
						Verbs:        []string{"get"},
					}},
				}},
			})
			v := metav1.GroupVersionForDiscovery{GroupVersion: gvr.GroupVersion().String(), Version: gvr.Version}
			list.Groups = append(list.Groups, metav1.APIGroup{
				Name: gvr.Group, Versions: []metav1.GroupVersionForDiscovery{v}, PreferredVersion: v,
			})
		}
		if f.aggregated {
			write(aggregatedType, &apidiscoveryv2.APIGroupDiscoveryList{Items: groups})
			return
		}
		write("application/json", list)
	default:
		for _, o := range f.resources {
			gvr := o.GetGroupVersionResource()
			if strings.TrimPrefix(r.URL.Path, "/apis/") != gvr.GroupVersion().String() || !f.ready(gvr.GroupVersion()) {
				continue
			}
			write("application/json", &metav1.APIResourceList{
				GroupVersion: gvr.GroupVersion().String(),
				APIResources: []metav1.APIResource{{Name: gvr.Resource, Kind: "Test", Verbs: []string{"get"}}},
			})
			return
		}
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}
}

func TestWaitForAPIs(t *testing.T) {
	proxy, policy, network := &corev1alpha2.Proxy{}, &policyv1alpha1.RateLimit{}, &vpcv1alpha1.VPCNetwork{}
	policyGV, networkGV := policyv1alpha1.SchemeGroupVersion, vpcv1alpha1.SchemeGroupVersion
	const late, never = 2 * time.Second, time.Hour

	for _, tc := range []struct {
		name                  string
		aggregated, listEarly bool
		delay                 map[schema.GroupVersion]time.Duration
		timeout               time.Duration
		wantMissing           string
		wantWait              time.Duration
	}{
		{name: "all available", aggregated: true, timeout: time.Minute},
		{
			name:       "vpc is later than core",
			aggregated: true,
			delay:      map[schema.GroupVersion]time.Duration{networkGV: late},
			timeout:    time.Minute,
			wantWait:   late,
		},
		{
			name:     "vpc is later than core with no aggregated discovery",
			delay:    map[schema.GroupVersion]time.Duration{networkGV: late},
			timeout:  time.Minute,
			wantWait: late,
		},
		{
			name:       "discovery lists vpc before it answers",
			aggregated: true,
			listEarly:  true,
			delay:      map[schema.GroupVersion]time.Duration{networkGV: late},
			timeout:    time.Minute,
			wantWait:   late,
		},
		{
			name:        "one group never comes and does not hide a later one",
			aggregated:  true,
			delay:       map[schema.GroupVersion]time.Duration{policyGV: never, networkGV: late},
			timeout:     2 * late,
			wantMissing: policyGV.String(),
			wantWait:    2 * late,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			resources := []resource.Object{proxy, policy, network}
			srv := httptest.NewServer(&fakeAggregator{
				start: time.Now(), resources: resources, delay: tc.delay,
				aggregated: tc.aggregated, listEarly: tc.listEarly,
			})
			defer srv.Close()

			cfg := &rest.Config{Host: srv.URL}
			mapper, err := apiutil.NewDynamicRESTMapper(cfg, srv.Client())
			require.NoError(t, err)

			start := time.Now()
			err = waitForAPIs(context.Background(), cfg, mapper, resources, tc.timeout, apiCheckTimeout)
			require.GreaterOrEqual(t, time.Since(start)+100*time.Millisecond, tc.wantWait)
			require.Less(t, time.Since(start), tc.wantWait+5*time.Second)
			require.Equal(t, &rest.Config{Host: srv.URL}, cfg, "the shared config changed")
			if tc.wantMissing != "" {
				require.ErrorContains(t, err, tc.wantMissing)
				require.NotContains(t, err.Error(), networkGV.String())
			} else {
				require.NoError(t, err)
			}

			// The mapper of the controllers must know the late group.
			_, err = mapper.ResourceFor(network.GetGroupVersionResource())
			require.NoError(t, err)
		})
	}
}

// TestWaitForAPIsWithStalledServer uses a server that accepts a request and
// never answers it.
func TestWaitForAPIsWithStalledServer(t *testing.T) {
	resources := []resource.Object{&vpcv1alpha1.VPCNetwork{}, &corev1alpha2.Proxy{}}
	isGroupVersion := func(path string) bool { return strings.HasPrefix(path, "/apis/") }
	// The first lookup of the mapper reads these two documents.
	isMapperStart := func(path string) bool { return path == "/api" || path == "/apis" }
	for _, tc := range []struct {
		name    string
		stalled func(path string) bool
		timeout time.Duration
		cancel  bool
	}{
		{name: "group version at the deadline", stalled: isGroupVersion, timeout: 500 * time.Millisecond},
		{name: "group version on cancel", stalled: isGroupVersion, timeout: time.Hour, cancel: true},
		{name: "mapper at the deadline", stalled: isMapperStart, timeout: 500 * time.Millisecond},
		{name: "mapper on cancel", stalled: isMapperStart, timeout: time.Hour, cancel: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newStalledServer(t, resources, tc.stalled)
			cfg := &rest.Config{Host: srv.URL}
			// This client has no timeout, as the client of the manager.
			mapper, err := apiutil.NewDynamicRESTMapper(cfg, srv.Client())
			require.NoError(t, err)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				time.AfterFunc(500*time.Millisecond, cancel)
			}
			start := time.Now()
			err = waitForAPIs(ctx, cfg, mapper, resources, tc.timeout, apiCheckTimeout)
			require.Error(t, err)
			for _, r := range resources {
				require.ErrorContains(t, err, r.GetGroupVersionResource().GroupVersion().String())
			}
			require.Less(t, time.Since(start), 3*time.Second)
		})
	}
}

// blockedMapper answers a lookup only after release closes.
type blockedMapper struct {
	meta.RESTMapper
	release         chan struct{}
	inFlight, calls atomic.Int32
	maxInFlight     atomic.Int32
}

func (m *blockedMapper) ResourceFor(gvr schema.GroupVersionResource) (schema.GroupVersionResource, error) {
	m.calls.Add(1)
	if n := m.inFlight.Add(1); n > m.maxInFlight.Load() {
		m.maxInFlight.Store(n)
	}
	defer m.inFlight.Add(-1)
	<-m.release
	return gvr, nil
}

// TestWaitForAPIsUsesOneMapperLookup checks that a mapper that does not answer
// gets no second lookup, and that the wait continues when it answers again.
func TestWaitForAPIsUsesOneMapperLookup(t *testing.T) {
	resources := []resource.Object{&vpcv1alpha1.VPCNetwork{}, &corev1alpha2.Proxy{}, &policyv1alpha1.RateLimit{}}
	for _, tc := range []struct {
		name string
		// answerAfter is when the mapper starts to answer. Zero means never.
		answerAfter time.Duration
		timeout     time.Duration
		wantCalls   int32
		wantErr     bool
	}{
		{name: "never answers", timeout: 2 * time.Second, wantCalls: 1, wantErr: true},
		// The first lookup is abandoned, so its group version is read again.
		{name: "answers late", answerAfter: 700 * time.Millisecond, timeout: 30 * time.Second, wantCalls: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := newStalledServer(t, resources, func(string) bool { return false })
			mapper := &blockedMapper{release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(mapper.release) })
			defer release()
			if tc.answerAfter > 0 {
				time.AfterFunc(tc.answerAfter, release)
			}

			err := waitForAPIs(context.Background(), &rest.Config{Host: srv.URL}, mapper, resources, tc.timeout, 100*time.Millisecond)
			require.Equal(t, tc.wantErr, err != nil, "error: %v", err)
			if tc.wantErr {
				for _, r := range resources {
					require.ErrorContains(t, err, r.GetGroupVersionResource().GroupVersion().String())
				}
			}
			require.Equal(t, tc.wantCalls, mapper.calls.Load())
			require.Equal(t, int32(1), mapper.maxInFlight.Load())
		})
	}
}

func TestRESTMapperProviderHasTimeout(t *testing.T) {
	network := &vpcv1alpha1.VPCNetwork{}
	srv := newStalledServer(t, []resource.Object{network}, func(string) bool { return true })
	cfg := &rest.Config{Host: srv.URL}
	mapper, err := restMapperProvider(200*time.Millisecond)(cfg, srv.Client())
	require.NoError(t, err)

	start := time.Now()
	_, err = mapper.ResourceFor(network.GetGroupVersionResource())
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
	require.Zero(t, cfg.Timeout, "the shared config changed")
}

// newStalledServer returns a fake aggregator that never answers the paths that
// stalled selects.
func newStalledServer(t *testing.T, resources []resource.Object, stalled func(path string) bool) *httptest.Server {
	t.Helper()
	aggregator := &fakeAggregator{start: time.Now(), resources: resources, aggregated: true}
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stalled(r.URL.Path) {
			<-stop
			return
		}
		aggregator.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		close(stop)
		srv.Close()
	})
	return srv
}

// TestAPIServerIntegrationWaitForAPIs checks that the server makes every
// default resource available to the wait. If not, each start would take the
// full timeout.
func TestAPIServerIntegrationWaitForAPIs(t *testing.T) {
	resources := defaultResources()
	srv := startTestServer(t, func(o *options) { o.resources = resources })
	t.Cleanup(srv.cancel)

	cfg := NewClientConfig(WithClientHost(srv.addr))
	mapper, err := restMapperProvider(apiCheckTimeout)(cfg, nil)
	require.NoError(t, err)
	require.NoError(t, waitForAPIs(context.Background(), cfg, mapper, resources, 10*time.Second, apiCheckTimeout))
}
