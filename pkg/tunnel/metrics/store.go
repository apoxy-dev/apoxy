package metrics

import (
	"context"
	"log/slog"
	"sync"
	"time"

	dto "github.com/prometheus/client_model/go"
)

// StoreTarget describes an agent whose metrics are stored.
type StoreTarget struct {
	ConnID     string
	TunnelNode string
	// AgentName is the legacy label value used for the "agent" label on
	// re-exported metrics. In the tunnelproxy CONNECT-IP path it is set to
	// ConnID (so "agent" is really per-conn). Retained for dashboard
	// backwards-compatibility; prefer ConnID and AgentProcessID for new queries.
	AgentName string
	// AgentProcessID is a stable UUID for the agent *process* the connection
	// originates from. Multiple conns opened by the same agent process share
	// this value; use it to deduplicate process-scoped metrics like
	// tunnel_agent_uptime_seconds across min-conns > 1 sessions. May be empty
	// if the agent is old enough to not send it.
	AgentProcessID string
	// TunnelUID is the UID of the TunnelNode of the connection.
	TunnelUID string
}

// StoreResult holds the parsed metric families from a single agent push.
type StoreResult struct {
	Target StoreTarget
	// RegisteredAt is the time the connection was registered with the store.
	// Used to compute per-connection uptime independent of the agent process
	// uptime (which is shared across all conns of the same agent).
	RegisteredAt time.Time
	Families     map[string]*dto.MetricFamily
	PushedAt     time.Time
}

// MetricsStore accepts pushed metrics from tunnel agents and makes them
// available for re-export via Prometheus. It replaces the old pull-based
// AgentScraper: instead of scraping agents over the overlay network, agents
// POST their metrics to the tunnelproxy over the existing HTTP/3 connection.
type MetricsStore struct {
	resultsMu sync.RWMutex
	results   map[string]*StoreResult
}

// NewMetricsStore creates a new MetricsStore.
func NewMetricsStore() *MetricsStore {
	return &MetricsStore{
		results: make(map[string]*StoreResult),
	}
}

// Start blocks until ctx is cancelled. It exists for compatibility with
// callers that run the store in an errgroup alongside other long-running
// goroutines.
func (s *MetricsStore) Start(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

// Register records a new agent connection. Metadata from the target is
// attached to every metric when re-exported. The result starts with empty
// Families until the first push arrives.
func (s *MetricsStore) Register(target StoreTarget) {
	slog.Info("Registering agent for metrics push",
		slog.String("conn_id", target.ConnID),
		slog.String("tunnel_node", target.TunnelNode),
	)

	s.resultsMu.Lock()
	defer s.resultsMu.Unlock()

	s.results[target.ConnID] = &StoreResult{
		Target:       target,
		RegisteredAt: time.Now(),
		Families:     make(map[string]*dto.MetricFamily),
	}
}

// Unregister removes an agent connection and its cached metrics.
func (s *MetricsStore) Unregister(connID string) {
	slog.Info("Unregistering agent from metrics store", slog.String("conn_id", connID))

	s.resultsMu.Lock()
	defer s.resultsMu.Unlock()

	delete(s.results, connID)
}

// Push stores a new set of metric families for the given connection,
// replacing any previously pushed data. Unknown connection IDs are silently
// ignored (the push may arrive between Unregister and the next push tick).
func (s *MetricsStore) Push(connID string, families map[string]*dto.MetricFamily) {
	s.resultsMu.Lock()
	defer s.resultsMu.Unlock()

	result, ok := s.results[connID]
	if !ok {
		return
	}
	result.Families = families
	result.PushedAt = time.Now()
}

// Results returns a snapshot of all current results.
func (s *MetricsStore) Results() map[string]*StoreResult {
	s.resultsMu.RLock()
	defer s.resultsMu.RUnlock()

	out := make(map[string]*StoreResult, len(s.results))
	for k, v := range s.results {
		out[k] = v
	}
	return out
}

// Snapshot copies every stored result out under a short read lock, so callers
// can walk the results with no lock held. The copies keep the same Families
// map the store holds, which stays safe to read after the lock is released:
// Push replaces the whole map (see Push above) and never writes into a map it
// already handed out, so the map a caller holds is never changed under it.
func (s *MetricsStore) Snapshot() []StoreResult {
	s.resultsMu.RLock()
	defer s.resultsMu.RUnlock()

	out := make([]StoreResult, 0, len(s.results))
	for _, v := range s.results {
		out = append(out, *v)
	}
	return out
}

// ForEachResult iterates over results under a read lock. The callback must
// not call other MetricsStore methods (deadlock). Keep callbacks short: an
// agent push waits for the read lock to be released. Use Snapshot for work
// that is more than a copy.
func (s *MetricsStore) ForEachResult(fn func(connID string, result *StoreResult) bool) {
	s.resultsMu.RLock()
	defer s.resultsMu.RUnlock()

	for k, v := range s.results {
		if !fn(k, v) {
			return
		}
	}
}
