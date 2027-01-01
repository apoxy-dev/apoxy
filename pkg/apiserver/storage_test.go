package apiserver

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/sirupsen/logrus"
	clientv3 "go.etcd.io/etcd/client/v3"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/registry/generic"
	genericregistry "k8s.io/apiserver/pkg/registry/generic/registry"

	serverbuilder "github.com/apoxy-dev/apoxy/pkg/apiserver/server/builder"
)

type fixedRESTOptionsGetter struct {
	opts generic.RESTOptions
}

func (g fixedRESTOptionsGetter) GetRESTOptions(schema.GroupResource, runtime.Object) (generic.RESTOptions, error) {
	return g.opts, nil
}

func TestWithResourceStoragePrefix(t *testing.T) {
	const (
		defaultPrefix  = "networks.infra.apoxy.dev"
		isolatedPrefix = "networks-v2.infra.apoxy.dev"
	)

	base := serverbuilder.StoreFn(func(_ *runtime.Scheme, _ *genericregistry.Store, options *generic.StoreOptions) {
		options.RESTOptions = fixedRESTOptionsGetter{opts: generic.RESTOptions{
			ResourcePrefix:          defaultPrefix,
			EnableGarbageCollection: true,
		}}
	})
	options := &generic.StoreOptions{}
	withResourceStoragePrefix(base, isolatedPrefix)(runtime.NewScheme(), &genericregistry.Store{}, options)

	got, err := options.RESTOptions.GetRESTOptions(schema.GroupResource{
		Group: "infra.apoxy.dev", Resource: "networks",
	}, nil)
	if err != nil {
		t.Fatalf("GetRESTOptions() error = %v", err)
	}
	if got.ResourcePrefix != isolatedPrefix {
		t.Errorf("ResourcePrefix = %q, want %q", got.ResourcePrefix, isolatedPrefix)
	}
	if !got.EnableGarbageCollection {
		t.Error("Storage prefix wrapper did not preserve REST options")
	}
}

func createBloatedDB(t *testing.T, path string) int64 {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.Exec("CREATE TABLE t(k TEXT, v BLOB)"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		if _, err := db.Exec("INSERT INTO t VALUES (?, randomblob(4096))", i); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("DELETE FROM t WHERE k != '0'"); err != nil {
		t.Fatal(err)
	}

	// Simulate litestream recovery artifacts (sqlite3 .recover output).
	if _, err := db.Exec("CREATE TABLE lost_and_found(rootpgno INT, pgno INT, nfield INT, id INT, c0, c1, c2, c3)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE lost_and_found_0(rootpgno INT, pgno INT, nfield INT, id INT, c0)"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		if _, err := db.Exec("INSERT INTO lost_and_found VALUES (?, ?, 4, ?, randomblob(1024), randomblob(1024), randomblob(1024), randomblob(1024))", i, i, i); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO lost_and_found_0 VALUES (?, ?, 1, ?, randomblob(2048))", i, i, i); err != nil {
			t.Fatal(err)
		}
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

func TestEnableAutoVacuum_AlreadyEnabled(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")

	// Create a DB with auto_vacuum already set to incremental, then add lost_and_found tables.
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("VACUUM"); err != nil {
		t.Fatal(err)
	}
	// Verify auto_vacuum is set.
	var mode int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != sqliteAutoVacuumIncremental {
		t.Fatalf("setup: auto_vacuum = %d, want %d", mode, sqliteAutoVacuumIncremental)
	}

	// Add data and lost_and_found artifacts.
	if _, err := db.Exec("CREATE TABLE t(k TEXT, v BLOB)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE lost_and_found(rootpgno INT, pgno INT, nfield INT, id INT, c0, c1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE lost_and_found_0(rootpgno INT, pgno INT, nfield INT, id INT, c0)"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		if _, err := db.Exec("INSERT INTO lost_and_found VALUES (?, ?, 2, ?, randomblob(1024), randomblob(1024))", i, i, i); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO lost_and_found_0 VALUES (?, ?, 1, ?, randomblob(2048))", i, i, i); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	before, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("before: %d bytes", before.Size())

	if err := enableAutoVacuum(dbPath); err != nil {
		t.Fatalf("enableAutoVacuum: %v", err)
	}

	db, err = sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Verify auto_vacuum is still set.
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != sqliteAutoVacuumIncremental {
		t.Errorf("auto_vacuum = %d, want %d", mode, sqliteAutoVacuumIncremental)
	}

	// Verify lost_and_found tables were dropped.
	var lostCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'lost_and_found%'").Scan(&lostCount); err != nil {
		t.Fatal(err)
	}
	if lostCount != 0 {
		t.Errorf("lost_and_found tables remain: %d", lostCount)
	}

	after, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("after: %d bytes", after.Size())

	if after.Size() >= before.Size() {
		t.Errorf("DB did not shrink: before=%d after=%d", before.Size(), after.Size())
	}
}

func TestEnableAutoVacuum(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	before := createBloatedDB(t, dbPath)
	t.Logf("before: %d bytes", before)

	if err := enableAutoVacuum(dbPath); err != nil {
		t.Fatalf("enableAutoVacuum: %v", err)
	}

	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var mode int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != sqliteAutoVacuumIncremental {
		t.Errorf("auto_vacuum = %d, want %d", mode, sqliteAutoVacuumIncremental)
	}

	// Verify lost_and_found tables were dropped.
	var lostCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'lost_and_found%'").Scan(&lostCount); err != nil {
		t.Fatal(err)
	}
	if lostCount != 0 {
		t.Errorf("lost_and_found tables remain: %d", lostCount)
	}

	fi, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	after := fi.Size()
	t.Logf("after: %d bytes", after)

	if after >= before {
		t.Errorf("DB did not shrink: before=%d after=%d", before, after)
	}
}

func TestNewKineStoragePercentSign(t *testing.T) {
	cases := []struct {
		name string
		file string
		args map[string]string
	}{
		{name: "no percent sign", file: "api.db"},
		{name: "valid escape", file: "customer%20one.db"},
		{name: "invalid escape", file: "100%.db"},
		// If Kine decodes "%2B" first, the SQLite driver reads "+" as a space.
		// The driver then rejects "Etc/GMT 5" as an unknown time zone.
		{name: "escape in an argument", file: "args.db", args: map[string]string{"_loc": "Etc%2FGMT%2B5"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Kine closes the database in a goroutine. After we call cancel,
			// SQLite can still write files. The cleanup for t.TempDir fails
			// the test if it cannot remove the directory.
			dir, err := os.MkdirTemp("", "kine-*")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			// If the SQLite driver rejects _loc, Kine can make 300 attempts
			// to open the database. It waits one second between attempts.
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			path := filepath.Join(dir, tc.file)
			if _, _, err := NewKineStorage(ctx, path, tc.args, "plain"); err != nil {
				t.Fatal(err)
			}

			db, err := sql.Open("sqlite3", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			// enableAutoVacuum opens this file before Kine starts.
			// The file can exist even if Kine uses a different database.
			var tables int
			if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'kine'").Scan(&tables); err != nil {
				t.Fatal(err)
			}
			if tables != 1 {
				t.Errorf("Kine did not open %q", path)
			}
		})
	}
}

func TestKineLogHidesValues(t *testing.T) {
	dir, err := os.MkdirTemp("", "kine-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	path := filepath.Join(dir, "api.db")
	_, etcdConfig, err := NewKineStorage(ctx, path, nil, "plain")
	if err != nil {
		t.Fatal(err)
	}
	kv, err := clientv3.New(clientv3.Config{Context: ctx, Endpoints: etcdConfig.Endpoints, DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer kv.Close()
	// A direct Put would test a different log message. In this transaction,
	// Kine calls Create for revision zero and Update for any other revision.
	put := func(key string, revision int64, value string) (*clientv3.TxnResponse, error) {
		return kv.Txn(ctx).
			If(clientv3.Compare(clientv3.ModRevision(key), "=", revision)).
			Then(clientv3.OpPut(key, value)).
			Else(clientv3.OpGet(key)).
			Commit()
	}
	created, err := put("/kine/old", 0, "{}")
	if err != nil {
		t.Fatal(err)
	}

	db, err := sql.Open("sqlite3", path+"?_busy_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Kine inserts a new row even when it updates an existing key.
	// One INSERT trigger can make both writes fail.
	if _, err := db.Exec("CREATE TRIGGER fail BEFORE INSERT ON kine BEGIN SELECT RAISE(ABORT, 'disk is full'); END"); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		key      string
		revision int64
	}{
		{name: "create", key: "/kine/new"},
		{name: "update", key: "/kine/old", revision: created.Header.Revision},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			out := logrus.StandardLogger().Out
			logrus.SetOutput(&buf)
			// Protobuf escapes the quotes, backslash and newline. A match
			// that stops at the first escaped quote leaves "secret" in the log.
			_, err := put(tc.key, tc.revision, "{\"data\": \"top\\secret\"}\n")
			logrus.SetOutput(out)
			if err == nil {
				t.Fatal("the write did not fail")
			}
			got := buf.String()
			if !strings.Contains(got, "error in txn") || !strings.Contains(got, tc.key) {
				t.Errorf("the log does not name the failed write: %s", got)
			}
			if strings.Contains(got, "secret") {
				t.Errorf("the log shows the value: %s", got)
			}
		})
	}
}
