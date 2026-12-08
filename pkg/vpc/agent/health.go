// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"net/netip"
	"runtime/metrics"
	"slices"
	"time"

	"github.com/KimMachineGun/automemlimit/memlimit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"

	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/psp"
)

const (
	// healthInterval is the time between two readings of the counters.
	healthInterval = 30 * time.Second
	recentWindow   = 5 * time.Minute
)

// NATMapping tells if the relays see the agent at one public port.
type NATMapping string

const (
	NATMappingUnknown     NATMapping = ""             // Fewer than 2 relays, or the relays see different addresses.
	NATMappingNone        NATMapping = "none"         // A relay sees a host address of the agent: no NAT.
	NATMappingSamePort    NATMapping = "same-port"    // All relays see one public address and port.
	NATMappingPortChanges NATMapping = "port-changes" // The relays see one address and different ports.
)

// Health is the health report of the agent for one relay session.
type Health struct {
	StartTime                                           time.Time
	ResidentBytes, HeapInuseBytes                       uint64
	Goroutines                                          uint32
	MemoryLimitBytes                                    uint64
	Sequence                                            uint64
	Recent                                              RecentCounts
	PairsOpening, PairsProbing, PairsDirect, PairsRelay uint32
	NotBackOpen, NotBackNone                            uint32
	NotBackOldest                                       time.Duration
	FlappingPeers                                       uint32
	// DirectRx is the traffic that the agent sent on direct paths, and DirectTx is the traffic that it got.
	DirectRxPackets, DirectRxBytes, DirectTxPackets, DirectTxBytes uint64
	NATMapping                                                     NATMapping
}

// RecentCounts are the counter increases in the last 5 minutes.
type RecentCounts struct {
	RxDrops, RxNoDriver, RxDenied, RxMalformed, RxUnknownSPI, RxOpenLimit, RxAuth uint64
	TxNoRoute, TxDrops, TxLimitDrops, TxTooBig                                    uint64
	DirectOpened, DirectLost                                                      uint32
	PairEndIdleTimeout, PairEndOpenTimeout, PairEndCert, PairEndDuplicate         uint32
	PairEndEvicted, PairEndSession, PairEndOther                                  uint32
}

// endCause is the cause of the end of a pair.
type endCause int

const (
	endOther endCause = iota
	endIdleTimeout
	endOpenTimeout
	endCert
	endDuplicate
	endEvicted
	endSession
	numEndCauses
)

type reading struct {
	at           time.Time
	st           psp.Stats
	opened, lost uint32
	ends         [numEndCauses]uint32
}

type healthState struct {
	ev       reading
	readings []reading
	hist     peerHistory
	gather   prometheus.Gatherer
	mem      func() (uint64, error)
	links    func(*psp.Link) psp.DirectStats
}

func newHealthState() healthState {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return healthState{hist: peerHistory{}, gather: reg, mem: memlimit.FromCgroup, links: (*psp.Link).DirectStats}
}

func (r *root) reading() reading {
	cur := r.hs.ev
	if r.b != nil {
		cur.st = r.b.Stats()
	}
	return cur
}

func (r *root) healthTick(now time.Time) {
	cur := r.reading()
	cur.at = now
	r.hs.readings = append(r.hs.readings, cur)
	for len(r.hs.readings) > 1 && !r.hs.readings[1].at.After(now.Add(-recentWindow)) {
		r.hs.readings = r.hs.readings[1:]
	}
}

// buildHealth returns the health report for the attached relay session h.
func (r *root) buildHealth(h *home, now time.Time) Health {
	hs := &r.hs
	out := Health{Sequence: r.a.healthSeq.Add(1), NATMapping: r.natMapping()}
	mfs, _ := hs.gather.Gather()
	for _, mf := range mfs {
		switch v := mf.GetMetric()[0].GetGauge().GetValue(); mf.GetName() {
		case "process_start_time_seconds":
			out.StartTime = time.UnixMilli(int64(v * 1000))
		case "process_resident_memory_bytes":
			out.ResidentBytes = uint64(v)
		}
	}
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/sched/goroutines:goroutines"}}
	metrics.Read(s)
	out.HeapInuseBytes, out.Goroutines = s[0].Value.Uint64()+s[1].Value.Uint64(), uint32(s[2].Value.Uint64())
	if limit, err := hs.mem(); err == nil {
		out.MemoryLimitBytes = limit
	}
	var base reading
	for _, rd := range hs.readings {
		if !rd.at.After(now.Add(-recentWindow)) {
			base = rd
		}
	}
	c, b := r.reading(), base.st
	end := func(e endCause) uint32 { return c.ends[e] - base.ends[e] }
	out.Recent = RecentCounts{
		RxDrops: c.st.RxDrops - b.RxDrops, RxNoDriver: c.st.RxNoDriver - b.RxNoDriver, RxDenied: c.st.RxDenied - b.RxDenied,
		RxMalformed: c.st.RxMalformed - b.RxMalformed, RxUnknownSPI: c.st.RxUnknownSPI - b.RxUnknownSPI,
		RxOpenLimit: c.st.RxOpenLimit - b.RxOpenLimit, RxAuth: c.st.RxAuth - b.RxAuth, TxNoRoute: c.st.TxNoRoute - b.TxNoRoute,
		TxDrops: c.st.TxDrops - b.TxDrops, TxLimitDrops: c.st.TxLimitDrops - b.TxLimitDrops, TxTooBig: c.st.TxTooBig - b.TxTooBig,
		DirectOpened: c.opened - base.opened, DirectLost: c.lost - base.lost,
		PairEndIdleTimeout: end(endIdleTimeout), PairEndOpenTimeout: end(endOpenTimeout), PairEndCert: end(endCert),
		PairEndDuplicate: end(endDuplicate), PairEndEvicted: end(endEvicted), PairEndSession: end(endSession),
		PairEndOther: end(endOther),
	}
	open := map[netip.Prefix]bool{}
	for _, s := range r.pairSnaps() {
		switch s.status().State {
		case DirectOpening:
			out.PairsOpening++
		case DirectProbing:
			out.PairsProbing++
		case DirectDirect:
			out.PairsDirect++
		default:
			out.PairsRelay++
		}
		for _, p := range s.prefixes {
			open[p] = open[p] || s.open
		}
	}
	hs.hist.report(now, open, &out)
	if l := h.st.link; l != nil {
		d := hs.links(l)
		out.DirectRxPackets, out.DirectRxBytes, out.DirectTxPackets, out.DirectTxBytes = d.SentPackets, d.SentBytes, d.ReceivedPackets, d.ReceivedBytes
	}
	return out
}

// natMapping compares the agent addresses that the relays of the live sessions see.
func (r *root) natMapping() NATMapping {
	var first netip.AddrPort
	relays := map[string]bool{}
	out := NATMappingSamePort
	for _, h := range r.live() {
		a := h.seen
		if !a.IsValid() {
			a = h.reflexive
		}
		if a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port()); !a.IsValid() {
			continue
		} else if slices.Contains(r.cands.host, a) {
			return NATMappingNone
		}
		switch {
		case !first.IsValid():
			first = a
		case a.Addr() != first.Addr():
			out = NATMappingUnknown
		case a.Port() != first.Port() && out != NATMappingUnknown:
			out = NATMappingPortChanges
		}
		relays[h.id] = true
	}
	if len(relays) < 2 {
		return NATMappingUnknown
	}
	return out
}
