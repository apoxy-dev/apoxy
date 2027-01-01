package apiserver

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/sirupsen/logrus"

	driversgeneric "github.com/k3s-io/kine/pkg/drivers/generic"
	"github.com/k3s-io/kine/pkg/endpoint"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apiserver/pkg/features"
	"k8s.io/apiserver/pkg/registry/generic"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"
	"k8s.io/apiserver/pkg/storage/storagebackend"
	utilfeature "k8s.io/apiserver/pkg/util/feature"
	"k8s.io/apiserver/pkg/util/flowcontrol/request"
	zpagesfeatures "k8s.io/component-base/zpages/features"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	serverbuilder "github.com/apoxy-dev/apoxy/pkg/apiserver/server/builder"
)

// SQLite auto_vacuum modes: https://www.sqlite.org/pragma.html#pragma_auto_vacuum
const sqliteAutoVacuumIncremental = 2

// Kine can log the full request when a write fails, even if the client
// cancels the write. This can expose secrets in the API server log.
func init() { logrus.AddHook(hideKineValues{}) }

type hideKineValues struct{}

// Protobuf text uses value:"...". A backslash can escape a quote or
// another backslash. Only an unescaped quote ends the value.
var kineValue = regexp.MustCompile(`value:\s*"(?:[^"\\]|\\.)*"`)

func (hideKineValues) Levels() []logrus.Level { return logrus.AllLevels }

func (hideKineValues) Fire(entry *logrus.Entry) error {
	// Other packages can share the standard logrus logger with Kine.
	// Kine uses "error in put" and "error in txn" for write errors.
	if strings.HasPrefix(entry.Message, "error in ") {
		entry.Message = kineValue.ReplaceAllString(entry.Message, "value:hidden")
	}
	return nil
}

// encodeSQLiteConnArgs encodes connection arguments as a query string.
func encodeSQLiteConnArgs(args map[string]string) string {
	var buf strings.Builder
	for k, v := range args {
		if buf.Len() > 0 {
			buf.WriteString("&")
		}
		buf.WriteString(k)
		buf.WriteString("=")
		buf.WriteString(v)
	}
	return buf.String()
}

// enableAutoVacuum enables incremental auto_vacuum on a SQLite database.
// This must be called before kine opens the database. If auto_vacuum is already
// set to incremental (2), this is a no-op. Otherwise it sets the pragma and runs
// a full VACUUM to convert the database (one-time cost).
func enableAutoVacuum(path string) error {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return fmt.Errorf("opening database for auto_vacuum: %w", err)
	}
	defer db.Close()

	// Drop litestream recovery artifacts (lost_and_found tables from sqlite3 .recover).
	// This runs unconditionally so cleanup happens even when auto_vacuum is already set.
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'lost_and_found%'")
	if err != nil {
		return fmt.Errorf("querying lost_and_found tables: %w", err)
	}
	var toDrop []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("scanning table name: %w", err)
		}
		toDrop = append(toDrop, name)
	}
	rows.Close()
	for _, name := range toDrop {
		slog.Info("Dropping litestream recovery artifact", "table", name)
		if _, err := db.Exec("DROP TABLE IF EXISTS " + name); err != nil {
			return fmt.Errorf("dropping table %s: %w", name, err)
		}
	}

	var mode int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		return fmt.Errorf("querying auto_vacuum mode: %w", err)
	}

	if mode == sqliteAutoVacuumIncremental {
		if len(toDrop) == 0 {
			slog.Info("SQLite auto_vacuum already set to incremental")
			return nil
		}
		// Tables were dropped; VACUUM to reclaim space.
		slog.Info("SQLite auto_vacuum already set, vacuuming to reclaim dropped tables", "dropped", len(toDrop))
		if _, err := db.Exec("VACUUM"); err != nil {
			return fmt.Errorf("vacuuming database: %w", err)
		}
		return nil
	}

	slog.Info("Setting SQLite auto_vacuum to incremental", "current_mode", mode)
	if _, err := db.Exec("PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
		return fmt.Errorf("setting auto_vacuum: %w", err)
	}

	// VACUUM is required to convert the database to the new auto_vacuum mode.
	if _, err := db.Exec("VACUUM"); err != nil {
		return fmt.Errorf("vacuuming database: %w", err)
	}
	slog.Info("SQLite auto_vacuum enabled successfully")
	return nil
}

// startIncrementalVacuum runs PRAGMA incremental_vacuum periodically to reclaim
// freelist pages. It opens a separate connection and stops on context cancellation.
func startIncrementalVacuum(ctx context.Context, path string, interval time.Duration) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		slog.Error("Failed to open database for incremental vacuum", "error", err)
		return
	}

	go func() {
		defer db.Close()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				var freePages int
				if err := db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freePages); err != nil {
					if ctx.Err() != nil {
						return
					}
					slog.Error("Failed to query freelist_count", "error", err)
					continue
				}
				if freePages == 0 {
					continue
				}
				slog.Info("Running incremental vacuum", "freelist_pages", freePages)
				if _, err := db.ExecContext(ctx, "PRAGMA incremental_vacuum"); err != nil {
					if ctx.Err() != nil {
						return
					}
					slog.Error("Incremental vacuum failed", "error", err)
				}
			}
		}
	}()
}

// NewKineStorage creates a new kine storage.
// dbPath is the SQLite database file path (or "file::memory:" for in-memory).
// connArgs are SQLite connection parameters (e.g. {"cache": "shared", "_journal_mode": "WAL"}).
// logFormat should be "json" for production or "plain" for development.
func NewKineStorage(ctx context.Context, dbPath string, connArgs map[string]string, logFormat string) (serverbuilder.StoreFn, endpoint.ETCDConfig, error) {
	// Skipped for in-memory DBs where there are no file pages to reclaim.
	if !strings.Contains(dbPath, ":memory:") {
		// Enable incremental auto_vacuum before kine opens the database.
		if err := enableAutoVacuum(dbPath); err != nil {
			return nil, endpoint.ETCDConfig{}, fmt.Errorf("enabling auto_vacuum: %w", err)
		}
	}

	// Kine's default VACUUM copies the entire database at each startup.
	// We already run incremental vacuum to reclaim space.
	// Kine checks only the option name, so the value can be empty.
	// Kine decodes URL escapes in the path. It reads "%20" as a space.
	// If decoding fails, Kine ignores the error and uses its default file.
	dsn := dbPath + "?_kine_disable_startup_vacuum="
	if args := encodeSQLiteConnArgs(connArgs); args != "" {
		dsn += "&" + args
	}
	// Kine also decodes URL escapes in the arguments. It turns "%25" back
	// into "%", so the SQLite driver receives the original escapes.
	dsn = "sqlite://" + strings.ReplaceAll(dsn, "%", "%25")
	slog.Debug("Using SQLite connection", "dsn", dsn)

	tmpDir := os.Getenv("KINE_TMPDIR")
	if tmpDir == "" {
		tmpDir = os.TempDir()
	}
	listenerDir, err := os.MkdirTemp(tmpDir, "apiserver-kine-*")
	if err != nil {
		return nil, endpoint.ETCDConfig{}, fmt.Errorf("creating kine listener dir: %w", err)
	}
	go func() {
		<-ctx.Done()
		_ = os.RemoveAll(listenerDir)
	}()
	metricsRegisterer := prometheus.WrapRegistererWith(
		prometheus.Labels{"kine_listener": filepath.Base(listenerDir)},
		metrics.Registry,
	)
	if err := utilfeature.DefaultMutableFeatureGate.SetFromMap(map[string]bool{
		// When a streamed list has more items than the limit, Kine counts them
		// after it reads the page. The header can then report a newer revision.
		// A watch from that revision misses writes between the read and the count.
		string(features.EtcdRangeStream): false,
		// Our default authorizer allows unsafe-delete-ignore-read-errors.
		// This feature would let callers delete unreadable objects without
		// admission checks or preconditions.
		string(features.AllowUnsafeMalformedObjectDeletion): false,
		// With this feature, Kubernetes can try other verbs first.
		// Simple auth allows those verbs if a custom authorizer denies only
		// "impersonate". Kubernetes then skips the "impersonate" check.
		string(features.ConstrainedImpersonation): false,
		// Kubernetes grants the system:monitoring role access to /statusz.
		// With simple auth, our default authorizer would let any caller see
		// the process start time, uptime, and list of other server paths.
		string(zpagesfeatures.ComponentStatusz): false,
	}); err != nil {
		return nil, endpoint.ETCDConfig{}, fmt.Errorf("disabling Kubernetes features: %w", err)
	}
	etcdConfig, err := endpoint.Listen(ctx, endpoint.Config{
		Endpoint: dsn,
		Listener: "unix://" + filepath.Join(listenerDir, "kine.sock"),
		ConnectionPoolConfig: driversgeneric.ConnectionPoolConfig{
			// Kine's watch loop keeps one SQL connection for its prepared
			// statement. If the pool has only one connection, API reads
			// and writes can time out.
			// The extra connection leaves one per CPU for API requests.
			MaxOpen: goruntime.NumCPU() + 1,
		},
		MetricsRegisterer: metricsRegisterer,
		// Default are defined in kine: https://github.com/k3s-io/kine/blob/0dc5b174a18cf13b299a2b597afe0608cd769663/pkg/app/app.go#L27
		NotifyInterval:      5 * time.Second,
		EmulatedETCDVersion: "3.5.13",
		CompactInterval:     5 * time.Minute,
		CompactTimeout:      5 * time.Second,
		CompactMinRetain:    1000,
		CompactBatchSize:    1000,
		// The Kine command sets PollInterval to one second by default.
		// If we omit it here, endpoint.Listen passes zero to the SQLite
		// driver and Kine cannot start a watch.
		PollInterval:  time.Second,
		PollBatchSize: 500,
		LogFormat:     logFormat,
	})
	if err != nil {
		return nil, endpoint.ETCDConfig{}, err
	}

	// Start periodic incremental vacuum to reclaim freelist pages.
	// Skipped for in-memory DBs where there are no file pages to reclaim.
	if !strings.Contains(dbPath, ":memory:") {
		startIncrementalVacuum(ctx, dbPath, 5*time.Minute)
	}

	return func(scheme *runtime.Scheme, s *genericregistry.Store, options *generic.StoreOptions) {
		options.RESTOptions = &kineRESTOptionsGetter{
			scheme:         scheme,
			etcdConfig:     etcdConfig,
			groupVersioner: s.StorageVersioner,
		}
		options.AttrFunc = customGetAttrs
	}, etcdConfig, nil
}

type kineRESTOptionsGetter struct {
	scheme         *runtime.Scheme
	etcdConfig     endpoint.ETCDConfig
	groupVersioner runtime.GroupVersioner
}

type resourcePrefixRESTOptionsGetter struct {
	delegate generic.RESTOptionsGetter
	prefix   string
}

func (g resourcePrefixRESTOptionsGetter) GetRESTOptions(resource schema.GroupResource, obj runtime.Object) (generic.RESTOptions, error) {
	opts, err := g.delegate.GetRESTOptions(resource, obj)
	if err != nil {
		return generic.RESTOptions{}, err
	}
	opts.ResourcePrefix = g.prefix
	return opts, nil
}

func withResourceStoragePrefix(base serverbuilder.StoreFn, prefix string) serverbuilder.StoreFn {
	return func(scheme *runtime.Scheme, store *genericregistry.Store, options *generic.StoreOptions) {
		base(scheme, store, options)
		options.RESTOptions = resourcePrefixRESTOptionsGetter{
			delegate: options.RESTOptions,
			prefix:   prefix,
		}
	}
}

// GetRESTOptions implements generic.RESTOptionsGetter.
func (g *kineRESTOptionsGetter) GetRESTOptions(resource schema.GroupResource, _ runtime.Object) (generic.RESTOptions, error) {
	s := json.NewSerializer(json.DefaultMetaFactory, g.scheme, g.scheme, false)
	codec := serializer.NewCodecFactory(g.scheme).
		CodecForVersions(s, s, g.groupVersioner, g.groupVersioner)
	return generic.RESTOptions{
		ResourcePrefix:            resource.String(),
		Decorator:                 genericregistry.StorageWithCacher(),
		EnableGarbageCollection:   true,
		DeleteCollectionWorkers:   1,
		CountMetricPollPeriod:     time.Minute,
		StorageObjectCountTracker: request.NewStorageObjectCountTracker(),
		StorageConfig: &storagebackend.ConfigForResource{
			GroupResource: resource,
			Config: storagebackend.Config{
				Prefix:              "/kine/",
				Codec:               codec,
				EventsHistoryWindow: storagebackend.DefaultEventsHistoryWindow,
				Transport: storagebackend.TransportConfig{
					ServerList:    g.etcdConfig.Endpoints,
					TrustedCAFile: g.etcdConfig.TLSConfig.CAFile,
					CertFile:      g.etcdConfig.TLSConfig.CertFile,
					KeyFile:       g.etcdConfig.TLSConfig.KeyFile,
				},
			},
		},
	}, nil
}
