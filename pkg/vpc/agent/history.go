// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"maps"
	"net/netip"
	"slices"
	"time"
)

const (
	// A peer with flapLosses losses in flapWindow shows as flapping for flapHold.
	flapLosses = 3
	flapWindow = 30 * time.Minute
	flapHold   = 10 * time.Minute
	recentUse  = 5 * time.Minute
)

// peerProc is one process of a peer agent.
type peerProc struct {
	name string
	inst uint64
}

// histEntry is the direct path history of one peer process.
type histEntry struct {
	owned                  []netip.Prefix
	losses                 []time.Time
	since, used, flapUntil time.Time
}

// peerHistory is the direct path history of the agent, by peer process.
type peerHistory map[peerProc]*histEntry

// add records the prefixes that the peer process id owns, and a loss of its direct path if lost is true.
func (h peerHistory) add(id peerProc, owned []netip.Prefix, now time.Time, lost bool) {
	e := h[id]
	if e == nil && (lost || len(owned) > 0) {
		if len(h) >= maxPairs {
			last := func(e *histEntry) time.Time {
				if n := len(e.losses); n > 0 && e.losses[n-1].After(e.used) {
					return e.losses[n-1]
				}
				return e.used
			}
			delete(h, slices.MinFunc(slices.Collect(maps.Keys(h)), func(x, y peerProc) int { return last(h[x]).Compare(last(h[y])) }))
		}
		e = &histEntry{}
		h[id] = e
	}
	if e == nil {
		return
	}
	for _, p := range owned {
		if !slices.Contains(e.owned, p) {
			e.owned = append(e.owned, p)
		}
	}
	if !lost {
		return
	}
	if e.losses = append(e.losses, now); len(e.losses) > flapLosses {
		e.losses = e.losses[1:]
	}
	if len(e.losses) == flapLosses && now.Sub(e.losses[0]) <= flapWindow {
		e.flapUntil = e.losses[0].Add(flapWindow)
	}
	if e.since.IsZero() && len(e.owned) > 0 {
		e.since = now
	}
}

// use records traffic from the host to the address a at the time now.
func (h peerHistory) use(a netip.Addr, now time.Time) {
	for _, e := range h {
		if now.After(e.used) && slices.ContainsFunc(e.owned, func(p netip.Prefix) bool { return p.Contains(a) }) {
			e.used = now
		}
	}
}

// recovered marks the direct path as back for each process of the peer name that owns one of routes.
func (h peerHistory) recovered(name string, routes []netip.Prefix) {
	for id, e := range h {
		if id.name == name && slices.ContainsFunc(e.owned, func(p netip.Prefix) bool { return slices.Contains(routes, p) }) {
			e.since = time.Time{}
		}
	}
}

// report sets the NotBack and FlappingPeers fields of out; open has the prefixes of the open pairs.
func (h peerHistory) report(now time.Time, open map[netip.Prefix]bool, out *Health) {
	var oldest time.Time
	for _, e := range h {
		if !e.flapUntil.IsZero() && !now.After(e.flapUntil.Add(flapHold)) {
			out.FlappingPeers++
		}
		if e.since.IsZero() || e.used.Before(e.since) || now.Sub(e.used) > recentUse {
			continue
		}
		if slices.ContainsFunc(e.owned, func(p netip.Prefix) bool { return open[p] }) {
			out.NotBackOpen++
		} else {
			out.NotBackNone++
		}
		if oldest.IsZero() || e.since.Before(oldest) {
			oldest = e.since
		}
	}
	if !oldest.IsZero() {
		out.NotBackOldest = max(now.Sub(oldest), 0)
	}
}
