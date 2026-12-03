// Package tlsmetricstest reads the handshake counts and logs of tlsmetrics for tests.
package tlsmetricstest

import (
	"context"
	"log"
	"log/slog"
	"sync"
	"testing"

	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// Counts returns the apoxy_tls_handshakes_total counts of channel, by group. It reads the
// controller-runtime registry, so it also checks that the counter is in that registry. It does
// not stop the test on an error, so a require.Eventually callback can call it.
func Counts(t testing.TB, channel string) map[string]float64 {
	t.Helper()
	mfs, err := metrics.Registry.Gather()
	if err != nil {
		t.Errorf("failed to read the metrics registry: %v", err)
		return nil
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "apoxy_tls_handshakes_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["channel"] == channel {
				out[labels["group"]] = m.GetCounter().GetValue()
			}
		}
	}
	return out
}

// Added returns the counts of after that are higher than in before, by group.
func Added(before, after map[string]float64) map[string]float64 {
	out := map[string]float64{}
	for g, v := range after {
		if d := v - before[g]; d != 0 {
			out[g] = d
		}
	}
	return out
}

// Log is a "TLS handshake completed" log record.
type Log struct {
	Level   slog.Level
	Channel string
	Group   string
	Remote  string
}

// CaptureLogs makes the default slog logger keep the handshake log records, at all levels, until
// the end of the test. It returns a function that gives the records of channel. The test must not
// be parallel.
func CaptureLogs(t testing.TB) func(channel string) []Log {
	t.Helper()
	h := &capture{}
	// slog.SetDefault also changes the output and the flags of the log package.
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return func(channel string) []Log {
		h.mu.Lock()
		defer h.mu.Unlock()
		var out []Log
		for _, l := range h.logs {
			if l.Channel == channel {
				out = append(out, l)
			}
		}
		return out
	}
}

// capture is a slog handler that keeps the handshake log records.
type capture struct {
	mu   sync.Mutex
	logs []Log
}

func (h *capture) Enabled(context.Context, slog.Level) bool { return true }

func (h *capture) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "TLS handshake completed" {
		return nil
	}
	l := Log{Level: r.Level}
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "channel":
			l.Channel = a.Value.String()
		case "group":
			l.Group = a.Value.String()
		case "remote":
			// The remote must be a string, so that all handlers give the same text.
			if a.Value.Kind() == slog.KindString {
				l.Remote = a.Value.String()
			} else {
				l.Remote = "not a string: " + a.Value.Kind().String()
			}
		}
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, l)
	return nil
}

func (h *capture) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *capture) WithGroup(string) slog.Handler { return h }
