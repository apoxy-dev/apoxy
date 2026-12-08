package metrics

import (
	"bytes"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

func fakeFamily(name string, mtype dto.MetricType, value float64, labels ...[2]string) *dto.MetricFamily {
	lps := make([]*dto.LabelPair, 0, len(labels))
	for _, kv := range labels {
		lps = append(lps, &dto.LabelPair{
			Name:  proto.String(kv[0]),
			Value: proto.String(kv[1]),
		})
	}
	m := &dto.Metric{Label: lps}
	switch mtype {
	case dto.MetricType_GAUGE:
		m.Gauge = &dto.Gauge{Value: proto.Float64(value)}
	case dto.MetricType_COUNTER:
		m.Counter = &dto.Counter{Value: proto.Float64(value)}
	}
	return &dto.MetricFamily{
		Name:   proto.String(name),
		Type:   mtype.Enum(),
		Metric: []*dto.Metric{m},
	}
}

func TestReexportCollector_InjectsLabels(t *testing.T) {
	cases := []struct {
		name      string
		opts      []ReexportOption
		wantExtra map[string]string
	}{
		{name: "fixed labels only"},
		{
			name: "a target label from an option",
			opts: []ReexportOption{
				WithTargetLabel("tunnel_uid", func(t StoreTarget) string { return t.TunnelUID }),
			},
			wantExtra: map[string]string{"tunnel_uid": "uid-abc"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMetricsStore()

			// Inject a fake result directly.
			store.results["conn-1"] = &StoreResult{
				Target: StoreTarget{
					ConnID:         "conn-1",
					TunnelNode:     "my-laptop",
					AgentName:      "conn-1",
					AgentProcessID: "proc-xyz",
					TunnelUID:      "uid-abc",
				},
				RegisteredAt: time.Now(),
				Families: map[string]*dto.MetricFamily{
					"tunnel_connections_active": fakeFamily("tunnel_connections_active", dto.MetricType_GAUGE, 1),
					"tunnel_bytes_sent_total":   fakeFamily("tunnel_bytes_sent_total", dto.MetricType_COUNTER, 4096),
				},
				PushedAt: time.Now(),
			}

			collector := NewReexportCollector(store, tc.opts...)

			// Collect into a channel.
			ch := make(chan prometheus.Metric, 100)
			collector.Collect(ch)
			close(ch)

			var collected []prometheus.Metric
			for m := range ch {
				collected = append(collected, m)
			}

			// 2 re-exported agent metrics + 1 first-party connection uptime metric.
			require.Len(t, collected, 3, "expected 2 re-exported metrics + 1 conn uptime")

			want := map[string]string{
				"tunnel_node":      "my-laptop",
				"agent":            "conn-1",
				"conn_id":          "conn-1",
				"agent_process_id": "proc-xyz",
			}
			maps.Copy(want, tc.wantExtra)
			for _, m := range collected {
				d := &dto.Metric{}
				require.NoError(t, m.Write(d))

				labelMap := make(map[string]string)
				for _, lp := range d.GetLabel() {
					labelMap[lp.GetName()] = lp.GetValue()
				}
				assert.Equal(t, want, labelMap, m.Desc().String())
			}
		})
	}
}

func TestReexportCollector_SkipsStaleResults(t *testing.T) {
	store := NewMetricsStore()

	// Inject a stale result.
	store.results["conn-stale"] = &StoreResult{
		Target: StoreTarget{
			ConnID:     "conn-stale",
			TunnelNode: "stale-node",
		},
		RegisteredAt: time.Now().Add(-2 * StaleResultTimeout),
		Families: map[string]*dto.MetricFamily{
			"tunnel_connections_active": fakeFamily("tunnel_connections_active", dto.MetricType_GAUGE, 1),
		},
		PushedAt: time.Now().Add(-2 * StaleResultTimeout),
	}

	// Inject a fresh result.
	store.results["conn-fresh"] = &StoreResult{
		Target: StoreTarget{
			ConnID:     "conn-fresh",
			TunnelNode: "fresh-node",
		},
		RegisteredAt: time.Now(),
		Families: map[string]*dto.MetricFamily{
			"tunnel_connections_active": fakeFamily("tunnel_connections_active", dto.MetricType_GAUGE, 1),
		},
		PushedAt: time.Now(),
	}

	collector := NewReexportCollector(store)

	ch := make(chan prometheus.Metric, 100)
	collector.Collect(ch)
	close(ch)

	// Re-exported agent metrics are skipped when the push is stale, but
	// conn-uptime is still emitted for every registered connection.
	reexported := 0
	uptimes := map[string]float64{}
	for m := range ch {
		d := &dto.Metric{}
		require.NoError(t, m.Write(d))
		labels := map[string]string{}
		for _, lp := range d.GetLabel() {
			labels[lp.GetName()] = lp.GetValue()
		}
		if strings.Contains(m.Desc().String(), connUptimeMetric) {
			uptimes[labels["tunnel_node"]] = d.GetGauge().GetValue()
			continue
		}
		reexported++
		assert.Equal(t, "fresh-node", labels["tunnel_node"],
			"only the fresh result should be re-exported")
	}
	assert.Equal(t, 1, reexported, "exactly one re-exported metric expected")
	assert.Len(t, uptimes, 2, "uptime should be emitted for both conns")
	assert.InDelta(t, (2 * StaleResultTimeout).Seconds(), uptimes["stale-node"], 1.0)
}

func TestReexportCollector_PrefixesMetricNames(t *testing.T) {
	store := NewMetricsStore()

	store.results["conn-1"] = &StoreResult{
		Target: StoreTarget{
			ConnID:     "conn-1",
			TunnelNode: "node-1",
		},
		RegisteredAt: time.Now(),
		Families: map[string]*dto.MetricFamily{
			"tunnel_test_metric": fakeFamily("tunnel_test_metric", dto.MetricType_GAUGE, 42),
		},
		PushedAt: time.Now(),
	}

	collector := NewReexportCollector(store)

	ch := make(chan prometheus.Metric, 100)
	collector.Collect(ch)
	close(ch)

	sawReexport := false
	for m := range ch {
		if strings.Contains(m.Desc().String(), "apoxy_tunnel_test_metric") {
			sawReexport = true
		}
	}
	assert.True(t, sawReexport, "re-exported metric should be prefixed with apoxy_")
}

// TestAgentMetricsNotRegisteredByInit verifies that init() does not register
// the agent-only metrics (tunnel_agent_info, tunnel_agent_uptime_seconds) with
// the controller-runtime metrics registry. These must only be registered via
// the explicit RegisterAgentMetrics() call from agent processes.
func TestAgentMetricsNotRegisteredByInit(t *testing.T) {
	// Gather all metrics from the controller-runtime registry (where init() registers).
	gatherer, ok := crmetrics.Registry.(prometheus.Gatherer)
	require.True(t, ok, "crmetrics.Registry must implement prometheus.Gatherer")

	families, err := gatherer.Gather()
	require.NoError(t, err)

	registered := make(map[string]bool)
	for _, f := range families {
		registered[f.GetName()] = true
	}

	// Agent-only metrics must NOT be present from init() alone.
	assert.False(t, registered["tunnel_agent_info"],
		"tunnel_agent_info should not be registered by init()")
	assert.False(t, registered["tunnel_agent_uptime_seconds"],
		"tunnel_agent_uptime_seconds should not be registered by init()")

	// Shared metrics should be present.
	assert.True(t, registered["tunnel_connections_active"],
		"tunnel_connections_active should be registered by init()")
	assert.True(t, registered["tunnel_packets_sent_total"],
		"tunnel_packets_sent_total should be registered by init()")
}

func TestReexportCollector_NoMetricsAfterUnregister(t *testing.T) {
	store := NewMetricsStore()

	store.results["conn-1"] = &StoreResult{
		Target: StoreTarget{
			ConnID:     "conn-1",
			TunnelNode: "node-1",
		},
		RegisteredAt: time.Now(),
		Families: map[string]*dto.MetricFamily{
			"tunnel_connections_active": fakeFamily("tunnel_connections_active", dto.MetricType_GAUGE, 1),
		},
		PushedAt: time.Now(),
	}

	// Unregister should remove the result.
	store.Unregister("conn-1")

	collector := NewReexportCollector(store)

	ch := make(chan prometheus.Metric, 100)
	collector.Collect(ch)
	close(ch)

	var collected []prometheus.Metric
	for m := range ch {
		collected = append(collected, m)
	}
	assert.Empty(t, collected, "no metrics should be emitted after unregister")
}

func TestMetricsStore_PushAndResults(t *testing.T) {
	store := NewMetricsStore()

	store.Register(StoreTarget{
		ConnID:     "conn-1",
		TunnelNode: "node-1",
		AgentName:  "agent-1",
		TunnelUID:  "uid-1",
	})

	// Push metrics.
	families := map[string]*dto.MetricFamily{
		"test_gauge": fakeFamily("test_gauge", dto.MetricType_GAUGE, 42),
	}
	store.Push("conn-1", families)

	// Verify.
	results := store.Results()
	require.Len(t, results, 1)
	require.Contains(t, results, "conn-1")
	assert.Equal(t, "node-1", results["conn-1"].Target.TunnelNode)
	assert.Contains(t, results["conn-1"].Families, "test_gauge")
	assert.False(t, results["conn-1"].PushedAt.IsZero())
	assert.False(t, results["conn-1"].RegisteredAt.IsZero(),
		"Register must populate RegisteredAt for per-conn uptime")
}

// TestReexportCollector_ConnUptime verifies the first-party
// tunnel_connection_uptime_seconds metric reflects time since Register,
// independent of agent push state.
func TestReexportCollector_ConnUptime(t *testing.T) {
	store := NewMetricsStore()

	start := time.Now().Add(-42 * time.Second)
	store.results["conn-1"] = &StoreResult{
		Target: StoreTarget{
			ConnID:         "conn-1",
			TunnelNode:     "node-1",
			AgentName:      "conn-1",
			AgentProcessID: "proc-xyz",
			TunnelUID:      "uid-1",
		},
		RegisteredAt: start,
		// No Push yet — conn just registered.
	}

	collector := NewReexportCollector(store)

	ch := make(chan prometheus.Metric, 100)
	collector.Collect(ch)
	close(ch)

	var found *dto.Metric
	var foundDesc string
	for m := range ch {
		if !strings.Contains(m.Desc().String(), connUptimeMetric) {
			continue
		}
		d := &dto.Metric{}
		require.NoError(t, m.Write(d))
		found = d
		foundDesc = m.Desc().String()
	}
	require.NotNil(t, found, "conn-uptime metric must be emitted even without a push")
	assert.Contains(t, foundDesc, "apoxy_"+connUptimeMetric)

	labels := map[string]string{}
	for _, lp := range found.GetLabel() {
		labels[lp.GetName()] = lp.GetValue()
	}
	assert.Equal(t, "node-1", labels[labelTunnelNode])
	assert.Equal(t, "conn-1", labels[labelAgent], "legacy label equals conn_id")
	assert.Equal(t, "conn-1", labels[labelConnID])
	assert.Equal(t, "proc-xyz", labels[labelAgentProcessID])
	assert.InDelta(t, 42.0, found.GetGauge().GetValue(), 2.0,
		"uptime should reflect seconds since RegisteredAt")
}

// TestReexportCollector_DistinguishesProcesses verifies that two conns from
// the same agent process share agent_process_id, and the label is present
// on both re-exported metrics and the per-conn uptime metric.
func TestReexportCollector_DistinguishesProcesses(t *testing.T) {
	store := NewMetricsStore()

	// Two conns, same agent process.
	for _, cid := range []string{"conn-a", "conn-b"} {
		store.results[cid] = &StoreResult{
			Target: StoreTarget{
				ConnID:         cid,
				TunnelNode:     "laptop-1",
				AgentName:      cid,
				AgentProcessID: "same-proc-uuid",
				TunnelUID:      "uid-1",
			},
			RegisteredAt: time.Now(),
			Families: map[string]*dto.MetricFamily{
				"tunnel_agent_uptime_seconds": fakeFamily(
					"tunnel_agent_uptime_seconds", dto.MetricType_GAUGE, 99),
			},
			PushedAt: time.Now(),
		}
	}

	collector := NewReexportCollector(store)
	ch := make(chan prometheus.Metric, 100)
	collector.Collect(ch)
	close(ch)

	procIDs := map[string]struct{}{}
	connIDs := map[string]struct{}{}
	for m := range ch {
		d := &dto.Metric{}
		require.NoError(t, m.Write(d))
		for _, lp := range d.GetLabel() {
			if lp.GetName() == labelAgentProcessID {
				procIDs[lp.GetValue()] = struct{}{}
			}
			if lp.GetName() == labelConnID {
				connIDs[lp.GetValue()] = struct{}{}
			}
		}
	}
	assert.Equal(t, map[string]struct{}{"same-proc-uuid": {}}, procIDs,
		"both conns must share the same agent_process_id")
	assert.Equal(t, map[string]struct{}{"conn-a": {}, "conn-b": {}}, connIDs,
		"conn_id must differ per connection")
}

func TestMetricsStore_PushUnknownConnID(t *testing.T) {
	store := NewMetricsStore()

	// Push to unknown connection — should be a no-op.
	store.Push("unknown", map[string]*dto.MetricFamily{
		"test": fakeFamily("test", dto.MetricType_GAUGE, 1),
	})

	assert.Empty(t, store.Results())
}

// TestReexportCollector_FiltersFamilies pins which pushed families reach the scrape
// and their names there, in a registry that also has the process family of the server.
func TestReexportCollector_FiltersFamilies(t *testing.T) {
	cases := []struct {
		name string
		// family is the family name the agent pushed.
		family string
		// wantName is the family name on the scrape. Empty means it is dropped.
		wantName string
	}{
		{
			name:     "a tunnel family keeps its name",
			family:   "tunnel_connections_active",
			wantName: "apoxy_tunnel_connections_active",
		},
		{
			name:     "the agent info family keeps its name",
			family:   "tunnel_agent_info",
			wantName: "apoxy_tunnel_agent_info",
		},
		{
			name:     "the resident memory of the agent is re-exported",
			family:   "process_resident_memory_bytes",
			wantName: "apoxy_tunnel_agent_process_resident_memory_bytes",
		},
		{
			name:     "the start time of the agent is re-exported",
			family:   "process_start_time_seconds",
			wantName: "apoxy_tunnel_agent_process_start_time_seconds",
		},
		{
			name:     "the heap in use of the agent is re-exported",
			family:   "go_memstats_heap_inuse_bytes",
			wantName: "apoxy_tunnel_agent_go_memstats_heap_inuse_bytes",
		},
		{
			name:     "the goroutine count of the agent is re-exported",
			family:   "go_goroutines",
			wantName: "apoxy_tunnel_agent_go_goroutines",
		},
		{
			name:   "other process families are dropped",
			family: "process_open_fds",
		},
		{
			name:   "other Go runtime families are dropped",
			family: "go_memstats_alloc_bytes",
		},
		{
			name:   "a name that only begins with a re-exported runtime name is dropped",
			family: "go_goroutines_peak",
		},
		{
			name:   "the client-go families are dropped",
			family: "rest_client_requests_total",
		},
		{
			name:   "the workqueue families are dropped",
			family: "workqueue_depth",
		},
		{
			name:   "the controller-runtime families are dropped",
			family: "controller_runtime_reconcile_total",
		},
		{
			name:   "a name that only begins with tunnel is dropped",
			family: "tunnelish_metric",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMetricsStore()
			store.Register(StoreTarget{
				ConnID:         "conn-1",
				TunnelNode:     "node-1",
				AgentName:      "conn-1",
				AgentProcessID: "proc-1",
				TunnelUID:      "uid-1",
			})
			store.Push("conn-1", map[string]*dto.MetricFamily{
				tc.family: fakeFamily(tc.family, dto.MetricType_GAUGE, 7),
			})

			// The server registry has its own process_resident_memory_bytes family.
			server := prometheus.NewGauge(prometheus.GaugeOpts{
				Name: "process_resident_memory_bytes",
				Help: "Resident memory of the server.",
			})
			server.Set(1)
			reg := prometheus.NewRegistry()
			reg.MustRegister(server, NewReexportCollector(store))
			families, err := reg.Gather()
			require.NoError(t, err)

			got := map[string]*dto.MetricFamily{}
			for _, family := range families {
				got[family.GetName()] = family
			}
			assert.Contains(t, got, "apoxy_"+connUptimeMetric,
				"the first-party conn uptime metric is emitted whatever the agent pushed")
			require.Contains(t, got, "process_resident_memory_bytes")
			require.Len(t, got["process_resident_memory_bytes"].GetMetric(), 1)
			assert.Len(t, got["process_resident_memory_bytes"].GetMetric()[0].GetLabel(), 0)
			assert.Equal(t, 1.0, got["process_resident_memory_bytes"].GetMetric()[0].GetGauge().GetValue())
			delete(got, "apoxy_"+connUptimeMetric)
			delete(got, "process_resident_memory_bytes")

			assert.Equal(t, tc.wantName != "", ReexportsFamily(tc.family))
			if tc.wantName == "" {
				assert.Empty(t, got, "a dropped family is not on the scrape")
				return
			}
			require.Len(t, got, 1)
			require.Contains(t, got, tc.wantName)
			samples := got[tc.wantName].GetMetric()
			require.Len(t, samples, 1)
			assert.Equal(t, 7.0, samples[0].GetGauge().GetValue())
			labels := map[string]string{}
			for _, lp := range samples[0].GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			assert.Equal(t, map[string]string{
				"tunnel_node":      "node-1",
				"agent":            "conn-1",
				"conn_id":          "conn-1",
				"agent_process_id": "proc-1",
			}, labels)
		})
	}
}

// TestReexportCollector_PushIsNotBlockedByCollect pins that a scrape does not
// hold agent pushes off. The collector copies the results out and converts the
// copy with no lock held, so a consumer that reads the channel slowly stalls
// only itself. Converting under the read lock made every push on the relay
// wait for the whole scrape.
func TestReexportCollector_PushIsNotBlockedByCollect(t *testing.T) {
	store := NewMetricsStore()
	store.Register(StoreTarget{ConnID: "conn-1", TunnelNode: "node-1"})

	// Many families, so the collector is still mid-iteration when the push
	// arrives.
	families := make(map[string]*dto.MetricFamily, 200)
	for i := 0; i < 200; i++ {
		name := fmt.Sprintf("tunnel_family_%d", i)
		families[name] = fakeFamily(name, dto.MetricType_GAUGE, float64(i))
	}
	store.Push("conn-1", families)

	// Unbuffered: every send waits for this test to read.
	ch := make(chan prometheus.Metric)
	collectDone := make(chan struct{})
	go func() {
		defer close(collectDone)
		collector := NewReexportCollector(store)
		collector.Collect(ch)
		close(ch)
	}()
	// Unblock the collector even if an assertion below ends the test early.
	t.Cleanup(func() {
		for range ch {
		}
		<-collectDone
	})

	// Take one metric: the collector now waits to send the next one.
	first := <-ch
	require.NotNil(t, first)

	pushDone := make(chan struct{})
	go func() {
		defer close(pushDone)
		store.Push("conn-1", map[string]*dto.MetricFamily{
			"tunnel_late_push": fakeFamily("tunnel_late_push", dto.MetricType_GAUGE, 1),
		})
	}()

	select {
	case <-pushDone:
	case <-time.After(5 * time.Second):
		t.Fatal("an agent push waited on a scrape that is still mid-iteration")
	}

	// Draining the rest walks the copy the collector took, so the late push is
	// not part of this scrape and the collector never reads a map another
	// goroutine is replacing.
	sawLatePush := false
	drained := 1
	for m := range ch {
		drained++
		if strings.Contains(m.Desc().String(), "apoxy_tunnel_late_push") {
			sawLatePush = true
		}
	}
	<-collectDone

	assert.False(t, sawLatePush, "a push during a scrape must not change the scrape")
	assert.Equal(t, len(families)+1, drained,
		"every family in the copy plus the conn uptime metric")
}

// TestMetricsStore_SnapshotIsNotChangedByPush pins the property the collector
// depends on: a push replaces the whole family map, so a copy taken earlier
// keeps reading the map it was given.
func TestMetricsStore_SnapshotIsNotChangedByPush(t *testing.T) {
	store := NewMetricsStore()
	store.Register(StoreTarget{ConnID: "conn-1", TunnelNode: "node-1"})
	store.Push("conn-1", map[string]*dto.MetricFamily{
		"tunnel_first": fakeFamily("tunnel_first", dto.MetricType_GAUGE, 1),
	})

	snapshot := store.Snapshot()
	require.Len(t, snapshot, 1)
	require.Equal(t, "conn-1", snapshot[0].Target.ConnID)

	store.Push("conn-1", map[string]*dto.MetricFamily{
		"tunnel_second": fakeFamily("tunnel_second", dto.MetricType_GAUGE, 2),
	})

	assert.Contains(t, snapshot[0].Families, "tunnel_first",
		"a push must replace the map, not write into the one a reader holds")
	assert.NotContains(t, snapshot[0].Families, "tunnel_second")
	assert.Contains(t, store.Snapshot()[0].Families, "tunnel_second",
		"a later copy sees the newer push")
}

// TestReexportCollector_SkipLogHasNoPushedText checks the log of a pushed metric that the collector skips.
func TestReexportCollector_SkipLogHasNoPushedText(t *testing.T) {
	const (
		fakeFamilyName = "tunnel_fake_family_for_log_test"
		fakeLabelValue = "fake-label-value-for-log-test"
	)
	var buf bytes.Buffer
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})

	store := NewMetricsStore()
	store.Register(StoreTarget{ConnID: "conn-1", TunnelNode: "node-1"})
	store.Push("conn-1", map[string]*dto.MetricFamily{
		fakeFamilyName: fakeFamily(fakeFamilyName, dto.MetricType_GAUGE, 1, [2]string{labelConnID, fakeLabelValue}),
	})

	ch := make(chan prometheus.Metric, 10)
	NewReexportCollector(store).Collect(ch)
	close(ch)
	for metric := range ch {
		assert.NotContains(t, metric.Desc().String(), fakeFamilyName, "the skipped metric is not collected")
	}

	out := buf.String()
	var skipLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, `msg="Skipping a pushed metric that is not valid"`) {
			skipLine = line
		}
	}
	require.NotEmpty(t, skipLine, "the skip is logged")
	assert.Contains(t, skipLine, "conn_id=conn-1")
	assert.Contains(t, skipLine, "reason=invalid_metric")
	assert.NotContains(t, out, fakeFamilyName)
	assert.NotContains(t, out, fakeLabelValue)
}
