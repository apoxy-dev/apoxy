// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"net/netip"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var droppedPackets = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "apoxy_vpc_agent_dropped_packets_total",
	Help: "Opened inner packets that the agent dropped, by reason and by path (relay, direct, quic).",
}, []string{"reason", "path"})

// The series of the destination check, made before the first drop.
var (
	deniedRelay  = droppedPackets.WithLabelValues("destination", "relay")
	deniedDirect = droppedPackets.WithLabelValues("destination", "direct")
	deniedQUIC   = droppedPackets.WithLabelValues("destination", "quic")
)

func init() {
	metrics.Registry.MustRegister(droppedPackets)
}

// SetExported sets the networks that the agent advertises. Accepts takes their addresses at once,
// also on the SAs and relay sessions that exist.
func (b *Binding) SetExported(routes []netip.Prefix) { b.exported.Store(newPrefixSet(routes)) }

// Accepts reports whether the agent takes an inner packet to dst: a global unicast address in a
// source prefix of a link, or an IPv6 address in an exported network.
func (b *Binding) Accepts(dst netip.Addr) bool {
	if !dst.IsGlobalUnicast() {
		return false
	}
	if _, ok := b.sources.Lookup(dst); ok {
		return true
	}
	return dst.Is6() && b.exported.Load().has(dst)
}

// denied reports whether the opened inner packet drops: for its destination, or for an SA that
// was removed after the open. It counts the drop. l is the link of a data frame, or nil.
func (b *Binding) denied(inner []byte, o engine.Opened, l *Link) bool {
	if dst, ok := innerDst(inner); ok && b.Accepts(dst) {
		return false
	}
	c := deniedQUIC
	if l == nil {
		// Read the peer before the SA, so that a removed peer cannot give the relay label.
		p := (*b.spis.Load())[o.SPI()]
		if _, ok := b.table.Stats(o.SPI()); !ok || p == nil {
			b.stats.rxDrops.Add(1)
			return true
		}
		c = deniedRelay
		if p.Direct() {
			c = deniedDirect
		}
	}
	b.stats.rxDenied.Add(1)
	c.Inc()
	return true
}
