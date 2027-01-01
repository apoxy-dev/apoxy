//go:build linux

package router

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	utiliptables "k8s.io/kubernetes/pkg/util/iptables"

	"github.com/apoxy-dev/apoxy/pkg/tunnel/connection"
)

type fakeIPTables struct {
	utiliptables.Interface
	running, overlaps atomic.Int32
	rules             atomic.Value
}

func (f *fakeIPTables) Restore(_ utiliptables.Table, data []byte, _ utiliptables.FlushFlag, _ utiliptables.RestoreCountersFlag) error {
	if f.running.Add(1) > 1 {
		f.overlaps.Add(1)
	}
	defer f.running.Add(-1)
	// Give other goroutines time to enter Restore if the lock is missing.
	time.Sleep(time.Millisecond)
	f.rules.Store(string(data))
	return nil
}

func TestConcurrentAddAddr(t *testing.T) {
	iptables := &fakeIPTables{}
	r := &NetlinkRouter{iptV6: iptables, dmux: connection.NewDstMuxedConn()}
	t.Cleanup(func() { r.dmux.Close() })

	const peers = 20
	var wg sync.WaitGroup
	for i := range peers {
		wg.Go(func() {
			addr := netip.MustParsePrefix(fmt.Sprintf("fd61:706f:7879::%x/128", i+1))
			if err := r.AddAddr(addr, &mockConnection{}); err != nil {
				t.Errorf("AddAddr(%s): %v", addr, err)
			}
		})
	}
	wg.Wait()

	require.Zero(t, iptables.overlaps.Load())
	// If the lock covers only Restore, the last call can still omit a peer.
	require.Equal(t, peers, strings.Count(iptables.rules.Load().(string), "--to-destination"))
}

func TestServerSNATAddrs(t *testing.T) {
	t.Run("Selects first address per family", func(t *testing.T) {
		ipv4, ipv6 := serverSNATAddrs([]netip.Prefix{
			netip.MustParsePrefix("fd61:706f:7879::/128"),
			netip.MustParsePrefix("10.0.0.1/32"),
			netip.MustParsePrefix("fd61:706f:7879::1/128"),
			netip.MustParsePrefix("10.0.0.2/32"),
		})

		require.Equal(t, netip.MustParseAddr("10.0.0.1"), ipv4)
		require.Equal(t, netip.MustParseAddr("fd61:706f:7879::"), ipv6)
	})

	t.Run("Ignores invalid entries", func(t *testing.T) {
		ipv4, ipv6 := serverSNATAddrs([]netip.Prefix{
			netip.Prefix{},
			netip.MustParsePrefix("fd61:706f:7879::42/128"),
		})

		require.False(t, ipv4.IsValid())
		require.Equal(t, netip.MustParseAddr("fd61:706f:7879::42"), ipv6)
	})
}
