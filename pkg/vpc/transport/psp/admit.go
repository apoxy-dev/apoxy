// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// The read loop gives each PSP packet to admit before the copy and the open. The agent port takes
// packets from the internet, so a sender with no key must cause only cheap drops.

const (
	// openRate is the PSP packets each second that a binding opens from an address that the peer of
	// their SA does not send from (Peer.SetFromAddrs).
	openRate = 64
	// openBurst is the most such packets at one time. It is for the packets of a peer from a new
	// address, until the agent sets that address.
	openBurst = 4096
	// tokenTime is the time in which a binding gets one open, in nanoseconds.
	tokenTime = int64(time.Second) / openRate
	// burstTime is the time in which a binding gets openBurst opens.
	burstTime = openBurst * tokenTime
)

// clockStart is the start of the clock of the open limits.
var clockStart = time.Now()

// monoNow returns the time on the clock of the open limits, in nanoseconds.
func monoNow() int64 { return int64(time.Since(clockStart)) }

// openLimit gives openBurst opens at one time and openRate each second, at the times that the read
// loops read. Each read loop can add one open at an old time. A passed packet can wait in the pipe.
type openLimit struct {
	full atomic.Int64 // The time at which the limit has openBurst opens again.
}

// take takes one open at the time now, if the limit has one. Many read loops call it at once.
func (l *openLimit) take(now int64) bool {
	for {
		full := l.full.Load()
		next := max(full, now) + tokenTime
		if next-now > burstTime {
			return false
		}
		if l.full.CompareAndSwap(full, next) {
			return true
		}
	}
}

// errOpenLimit tells that the binding dropped a packet from an address that the peer of its SA does
// not send from: it used all its opens for such packets, or the read path had no room at once.
var errOpenLimit = errors.New("psp: no open for a packet from another address than the peer of its SA")

// errTooLong tells that a PSP packet is longer than a packet with the largest inner MTU.
var errTooLong = errors.New("psp: packet longer than the largest PSP packet")

// admit checks PSP packet pkt before the copy and the open: its length, header and SA, and an open
// of the open limit unless the peer of the SA sends from the IP address of from. took is that open.
func (b *Binding) admit(pkt []byte, from netip.AddrPort) (took bool, err error) {
	if len(pkt) > MaxMTU+pspwire.Overhead {
		return false, errTooLong
	}
	spi, err := b.rxq.Admit(pkt)
	if err != nil {
		return false, err
	}
	if b.fromPeer(spi, from) {
		return false, nil
	}
	if b.opens.take(monoNow()) {
		return true, nil
	}
	return false, errOpenLimit
}

// fromPeer reports whether the peer of the receive SA spi sends from the IP address of from. The
// port can be another one: a peer can send from its lane sockets.
func (b *Binding) fromPeer(spi uint32, from netip.AddrPort) bool {
	p := (*b.spis.Load())[spi]
	if p == nil {
		return false
	}
	ips := p.from.Load()
	return ips != nil && slices.Contains(*ips, from.Addr().Unmap())
}

var droppedPSP = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "apoxy_vpc_agent_psp_dropped_packets_total",
	Help: "PSP packets that the agent dropped before or at their decrypt, by reason: malformed (bad header or length), unknown_spi (no receive SA with the SPI and the PSP version), open_limit (from an address that the peer of the SA does not send from, when the binding used all its opens for such packets or its read path had no room at once), auth (did not authenticate).",
}, []string{"reason"})

// The series of the PSP drops, made before the first drop.
var (
	droppedMalformed  = droppedPSP.WithLabelValues("malformed")
	droppedUnknownSPI = droppedPSP.WithLabelValues("unknown_spi")
	droppedOpenLimit  = droppedPSP.WithLabelValues("open_limit")
	droppedAuth       = droppedPSP.WithLabelValues("auth")
)

func init() {
	metrics.Registry.MustRegister(droppedPSP)
}

// rejectRead counts a PSP packet of reader r that the read path dropped with err, also on its lane.
func (b *Binding) rejectRead(r *rxReader, err error) {
	if r.lane >= 0 {
		b.stats.rxLanes[r.lane].Add(1)
	}
	b.reject(err)
}

// reject counts a PSP packet that admit dropped, with its error.
func (b *Binding) reject(err error) {
	b.stats.rxDrops.Add(1)
	switch {
	case errors.Is(err, engine.ErrUnknownSA):
		b.stats.rxUnknownSPI.Add(1)
		droppedUnknownSPI.Inc()
	case errors.Is(err, errOpenLimit):
		b.stats.rxOpenLimit.Add(1)
		droppedOpenLimit.Inc()
	default:
		b.stats.rxMalformed.Add(1)
		droppedMalformed.Inc()
	}
}

// failedOpen counts a PSP packet that its Open dropped with err: a bad ICV, or an SA that a rekey
// removed after admit. The caller adds it to rxDrops.
func (b *Binding) failedOpen(err error) {
	switch {
	case errors.Is(err, pspwire.ErrAuth):
		b.stats.rxAuth.Add(1)
		droppedAuth.Inc()
	case errors.Is(err, engine.ErrUnknownSA):
		b.stats.rxUnknownSPI.Add(1)
		droppedUnknownSPI.Inc()
	}
}
