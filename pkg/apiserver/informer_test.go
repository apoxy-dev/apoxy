package apiserver

import (
	"context"
	"database/sql"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/storage"
	etcdfeature "k8s.io/apiserver/pkg/storage/feature"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	clientfeatures "k8s.io/client-go/features"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	ctrlcache "sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	corev1alpha "github.com/apoxy-dev/apoxy/api/core/v1alpha"
	corev1alpha3 "github.com/apoxy-dev/apoxy/api/core/v1alpha3"
	"github.com/apoxy-dev/apoxy/api/resource"
	"github.com/apoxy-dev/apoxy/client/informers"
	a3yclient "github.com/apoxy-dev/apoxy/client/versioned"
)

type requestLog struct {
	next http.RoundTripper

	mu      sync.Mutex
	streams map[string]int
	lists   map[string]int
	failed  int
}

func newRequestLog(cfg *rest.Config) *requestLog {
	l := &requestLog{streams: map[string]int{}, lists: map[string]int{}}
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper {
		l.next = next
		return l
	})
	return l
}

func (l *requestLog) RoundTrip(r *http.Request) (*http.Response, error) {
	query := r.URL.Query()
	l.mu.Lock()
	switch {
	case query.Get("watch") == "":
		l.lists[r.URL.Path]++
	case query.Get("sendInitialEvents") == "true":
		l.streams[r.URL.Path]++
	}
	l.mu.Unlock()
	resp, err := l.next.RoundTrip(r)
	if err != nil {
		l.mu.Lock()
		l.failed++
		l.mu.Unlock()
	}
	return resp, err
}

func (l *requestLog) counts(path string) (streams, lists, failed int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.streams[path], l.lists[path], l.failed
}

type testInformer interface{ HasSynced() bool }

var informerStarters = map[string]func(t *testing.T, ctx context.Context, cfg *rest.Config, kinds []resource.Object) []testInformer{
	"typed": func(t *testing.T, ctx context.Context, cfg *rest.Config, kinds []resource.Object) []testInformer {
		clientset, err := a3yclient.NewForConfig(cfg)
		require.NoError(t, err)
		factory := informers.NewSharedInformerFactory(clientset, 0)
		var out []testInformer
		for _, kind := range kinds {
			informer, err := factory.ForResource(kind.GetGroupVersionResource())
			require.NoError(t, err)
			out = append(out, informer.Informer())
		}
		factory.Start(ctx.Done())
		return out
	},
	"dynamic": func(t *testing.T, ctx context.Context, cfg *rest.Config, kinds []resource.Object) []testInformer {
		dynamicClient, err := dynamic.NewForConfig(cfg)
		require.NoError(t, err)
		factory := dynamicinformer.NewDynamicSharedInformerFactory(dynamicClient, 0)
		var out []testInformer
		for _, kind := range kinds {
			out = append(out, factory.ForResource(kind.GetGroupVersionResource()).Informer())
		}
		factory.Start(ctx.Done())
		return out
	},
	"controller-runtime": func(t *testing.T, ctx context.Context, cfg *rest.Config, kinds []resource.Object) []testInformer {
		c, err := ctrlcache.New(cfg, ctrlcache.Options{Scheme: scheme})
		require.NoError(t, err)
		go func() { _ = c.Start(ctx) }()
		var out []testInformer
		for _, kind := range kinds {
			informer, err := c.GetInformer(ctx, kind.(client.Object), ctrlcache.BlockUntilSynced(false))
			require.NoError(t, err)
			out = append(out, informer)
		}
		return out
	},
}

func collectionPath(kind resource.Object) string {
	gvr := kind.GetGroupVersionResource()
	return strings.Join([]string{"/apis", gvr.Group, gvr.Version, gvr.Resource}, "/")
}

// waitForStreaming avoids a race with the etcd version check.
// The API server rejects WatchList requests until the check succeeds.
// Kine must read the database size from dbstat to report the etcd version.
func waitForStreaming(t *testing.T) bool {
	db, err := sql.Open("sqlite3", ":memory:")
	require.NoError(t, err)
	defer db.Close()
	if _, err := db.Exec("SELECT name FROM dbstat"); err != nil {
		t.Logf("This server refuses WatchList streaming: %v", err)
		return false
	}
	require.Eventually(t, func() bool {
		return etcdfeature.DefaultFeatureSupportChecker.Supports(storage.RequestWatchProgress)
	}, 10*time.Second, 10*time.Millisecond, "the server does not support WatchList streaming")
	return true
}

// TestAPIServerIntegrationInformersSync counts requests because HasSynced
// can return true even if WatchList fails. If the server refuses to send
// the initial objects on the watch, client-go sends a separate List request.
func TestAPIServerIntegrationInformersSync(t *testing.T) {
	require.True(t, clientfeatures.FeatureGates().Enabled(clientfeatures.WatchListClient))
	kinds := defaultResources()
	srv := startTestServer(t, func(o *options) { o.resources = kinds })
	t.Cleanup(srv.cancel)

	clientset := newClientset(t, srv.addr)
	_, err := clientset.CoreV1alpha3().DomainRecords().Create(t.Context(), testDomainRecord("one"), metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = clientset.CoreV1alpha().SecretStores().Create(t.Context(),
		&corev1alpha.SecretStore{ObjectMeta: metav1.ObjectMeta{Name: "one"}}, metav1.CreateOptions{})
	require.NoError(t, err)

	wantLists := 1
	if waitForStreaming(t) {
		wantLists = 0
	}
	for name, start := range informerStarters {
		t.Run(name, func(t *testing.T) {
			cfg := NewClientConfig(WithClientHost(srv.addr))
			requests := newRequestLog(cfg)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			started := start(t, ctx, cfg, kinds)
			for i, kind := range kinds {
				path := collectionPath(kind)
				require.Eventually(t, started[i].HasSynced, 20*time.Second, 20*time.Millisecond, "%s did not sync", path)
				streams, lists, _ := requests.counts(path)
				require.Equal(t, 1, streams, "WatchList requests of %s", path)
				require.Equal(t, wantLists, lists, "List requests of %s", path)
			}
		})
	}
}

// tcpProxy lets the test close connections without changing the address
// that the informers use. Server shutdown can leave active watches open.
type tcpProxy struct {
	addr string

	mu       sync.Mutex
	listener net.Listener
	conns    []net.Conn
}

func (p *tcpProxy) up(t *testing.T, target string) {
	t.Helper()
	listener, err := net.Listen("tcp", p.addr)
	require.NoError(t, err)
	p.mu.Lock()
	p.listener = listener
	p.mu.Unlock()
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			p.mu.Lock()
			if p.listener != listener {
				p.mu.Unlock()
				_ = in.Close()
				_ = out.Close()
				return
			}
			p.conns = append(p.conns, in, out)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
}

func (p *tcpProxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.listener.Close()
	p.listener = nil
	for _, conn := range p.conns {
		_ = conn.Close()
	}
	p.conns = nil
}

// The reflector doubles the base delay from 800 ms to 30 s. Jitter can add up to 100%.
// Allow one wait of up to 60 s for the first sync. After a restart, allow a second wait
// if the resource version expires and the reflector must list the objects again.
// Add 30 s for a slow machine. The limits are 60 + 30 = 90 s and 2 × 60 + 30 = 150 s.
const (
	syncLimit   = 90 * time.Second
	changeLimit = 150 * time.Second
)

// TestAPIServerIntegrationInformersSurviveDownServer omits controller-runtime.
// Its default cache must contact the API server to find the resource path
// before it can start the informer.
func TestAPIServerIntegrationInformersSurviveDownServer(t *testing.T) {
	proxy := &tcpProxy{addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(reserveTCPPort(t)))}
	database := WithSQLitePath(filepath.Join(t.TempDir(), "apiserver.db"))
	kinds := []resource.Object{&corev1alpha3.DomainRecord{}}

	started := map[string]toolscache.SharedIndexInformer{}
	for _, name := range []string{"typed", "dynamic"} {
		cfg := NewClientConfig(WithClientHost(proxy.addr))
		requests := newRequestLog(cfg)
		started[name] = informerStarters[name](t, t.Context(), cfg, kinds)[0].(toolscache.SharedIndexInformer)
		require.Eventually(t, func() bool {
			_, _, failed := requests.counts("")
			return failed > 0
		}, 10*time.Second, 10*time.Millisecond, "the %s informer had no refused connection", name)
	}

	srv := startTestServer(t, database)
	proxy.up(t, srv.addr)
	for name, informer := range started {
		require.Eventually(t, informer.HasSynced, syncLimit, 20*time.Millisecond, "the %s informer did not sync", name)
	}

	proxy.cut()
	srv.cancel()
	srv = startTestServer(t, database)
	t.Cleanup(srv.cancel)
	_, err := newClientset(t, srv.addr).CoreV1alpha3().DomainRecords().Create(t.Context(), testDomainRecord("later"), metav1.CreateOptions{})
	require.NoError(t, err)
	proxy.up(t, srv.addr)
	t.Cleanup(proxy.cut)
	for name, informer := range started {
		require.Eventually(t, func() bool {
			_, ok, _ := informer.GetStore().GetByKey("later.example.com--a")
			return ok
		}, changeLimit, 50*time.Millisecond, "the %s informer did not get the object that was made while it had no connection", name)
	}
}

func testDomainRecord(name string) *corev1alpha3.DomainRecord {
	return &corev1alpha3.DomainRecord{
		ObjectMeta: metav1.ObjectMeta{Name: name + ".example.com--a"},
		Spec: corev1alpha3.DomainRecordSpec{
			Name:   name + ".example.com",
			Target: corev1alpha3.DomainRecordTarget{DNS: &corev1alpha3.DomainRecordTargetDNS{A: []string{"192.0.2.10"}}},
		},
	}
}
