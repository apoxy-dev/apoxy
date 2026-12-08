// SPDX-License-Identifier: AGPL-3.0-only

package psp

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/keys"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	"golang.org/x/sys/cpu"

	"github.com/apoxy-dev/apoxy/pkg/vpc/transport/peerconn"
)

const (
	// pipeSets is the most packet sets of a receive pipe with no open workers. Each
	// open worker adds two sets, up to twice this number.
	pipeSets = 8
	// laneSets is the number of sets for each read loop of a pipe with many open workers:
	// the set that it fills, and the sets of it that wait for the next stages.
	laneSets = 4
	// pipeSlots is the most packets in one set. A read of quic-go with GRO can fill
	// many sets.
	pipeSlots = 64
	// fewOpenWorkers is the most open workers of a host with fewer than 20 CPUs.
	fewOpenWorkers = 4
	// maxOpenWorkers is the most open workers of a receive pipe.
	maxOpenWorkers = 8
)

// openWorkers returns the open workers of a receive pipe for procs CPUs: half of the CPUs
// up to 4, then a quarter of them. Zero means that the consumer opens the packets itself.
func openWorkers(procs int) int {
	if procs < 4 {
		return 0
	}
	return max(min(procs/2, fewOpenWorkers), min(procs/4, maxOpenWorkers))
}

// maxSets returns the most sets of a pipe with workers open workers that lanes read loops
// use. A host with few CPUs keeps few sets: more sets make its pipe slower.
func maxSets(workers, lanes int) int {
	sets := min(pipeSets+2*workers, 2*pipeSets)
	if workers <= fewOpenWorkers {
		return sets
	}
	return max(sets, laneSets*lanes)
}

// rxPipe copies each read of a read loop into a set of its own. Open workers open and join the
// sets, and one consumer injects them in read order, up to maxSets sets.
type rxPipe struct {
	d       *driver
	j       *injectBatch
	workers int
	size    int         // The bytes of one slot.
	work    chan *rxSet // Sets for the open workers. Nil when the consumer opens the sets.
	full    chan *rxSet // Sets for the consumer, in read order.
	free    chan *rxSet // Empty sets for the read loops.
	done    <-chan struct{}
	closed  <-chan struct{}
	exited  chan struct{} // Closes when the consumer and the open workers stop.

	readers atomic.Int32 // Read loops of sockets that added a packet.
	made    atomic.Int32 // Sets that the pipe made.

	mu      sync.Mutex // Guards closing and the sends of flush.
	closing bool       // Set when the consumer stops. Then flush drops the sets.
}

// rxReader is the state of one read loop in the receive pipe: the agent socket or a lane socket,
// which read PSP packets, or a relay session, which reads data frames. Only that read loop uses it.
type rxReader struct {
	_    cpu.CacheLinePad // Two read loops do not have a cache line in common.
	lane int              // The lane of the socket, or -1 for a relay session.
	link *Link            // The link of the relay session, or nil for a socket.
	p    *rxPipe          // The pipe of cur.
	cur  *rxSet           // The set of this read. Nil until the read loop adds a packet.
	used bool             // The read loop is one of the readers of the pipe.
	// queued tells that this read gave a packet to the read batch of a driver with no pipe. It is
	// atomic, as tests also read on the demux of a binding while its transport reads.
	queued atomic.Bool
}

// retire ends the state of r in a pipe other than p, after a new driver or a new binding. The
// set that r fills is lost, and its packets count as drops of the binding of the old pipe.
func (r *rxReader) retire(p *rxPipe) {
	if r.p == p {
		return
	}
	if r.cur != nil {
		r.p.d.b.stats.rxDrops.Add(uint64(r.cur.n))
	}
	*r = rxReader{lane: r.lane, link: r.link, p: p}
}

// rxSet is the packets of one read. The first n slots hold packets: PSP packets of a socket, or
// data frames of the relay session of link.
type rxSet struct {
	slots   [][]byte
	from    []netip.AddrPort // The outer source of each slot. One read has packets of many sources.
	n       int
	link    *Link        // The link of the relay session, or nil for PSP packets. Nil in a free set.
	res     []openResult // The result of Open for each slot.
	takes   int          // The slots for the take-out.
	counted int          // The dropped slots that the open worker counted.
	out     []rxPacket   // The packets for the netstack, in slot order. The first nout are set.
	nout    int
	opened  chan struct{} // Gets one token when an open worker finished the set.
}

// openResult is the result of Open for one slot. ok is false when Open failed, and for a packet
// of the take-out, which has take.
type openResult struct {
	o     engine.Opened
	inner []byte // The inner packet, in the slot.
	ok    bool
	take  bool
}

// newRxPipe starts the consumer of d and workers open workers. They give the packets to
// j. They stop when done or closed closes. The pipe has no sets until a read loop adds a
// packet.
func newRxPipe(d *driver, j *injectBatch, workers int, done, closed <-chan struct{}) *rxPipe {
	// The channels have space for all sets that the pipe can make.
	sets := maxSets(workers, keys.MaxLanes)
	p := &rxPipe{
		d:       d,
		j:       j,
		workers: workers,
		size:    pspwire.Overhead + d.b.mtu,
		full:    make(chan *rxSet, sets),
		free:    make(chan *rxSet, sets),
		done:    done,
		closed:  closed,
		exited:  make(chan struct{}),
	}
	if workers > 0 {
		p.work = make(chan *rxSet, sets)
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Go(p.open)
	}
	wg.Go(p.run)
	go func() {
		wg.Wait()
		close(p.exited)
	}()
	return p
}

// newSet makes an empty set.
func (p *rxPipe) newSet() *rxSet {
	s := &rxSet{
		slots: make([][]byte, pipeSlots), from: make([]netip.AddrPort, pipeSlots),
		res: make([]openResult, pipeSlots), out: make([]rxPacket, pipeSlots),
	}
	if p.work != nil {
		s.opened = make(chan struct{}, 1)
	}
	slab := make([]byte, pipeSlots*p.size)
	for i := range s.slots {
		s.slots[i], slab = slab[:0:p.size], slab[p.size:]
	}
	return s
}

// add copies pkt from the address from into the set of this read of reader r, on the read loop of r
// after retire. It drops pkt when the pipe stops, or when it has no free set and wait is false.
func (p *rxPipe) add(r *rxReader, pkt []byte, from netip.AddrPort, wait bool) {
	if r.cur == nil {
		if !r.used && r.lane >= 0 {
			// The pipe can have more sets from now on. A relay session adds no sets: the
			// sockets set the number.
			r.used = true
			p.readers.Add(1)
		}
		if r.cur = p.get(wait); r.cur == nil {
			if !wait && !p.stopped() {
				p.d.b.rejectRead(r, errOpenLimit)
			} else {
				p.d.b.stats.rxDrops.Add(1)
			}
			return
		}
		r.cur.link = r.link
	}
	s := r.cur
	s.slots[s.n] = append(s.slots[s.n][:0], pkt...)
	s.from[s.n] = from
	if s.n++; s.n == len(s.slots) {
		p.flush(r)
	}
}

// get returns a free set, or a new set while the pipe has fewer sets than maxSets. Else
// it waits for a free set when wait is true, or returns nil. It returns nil when the pipe stops.
func (p *rxPipe) get(wait bool) *rxSet {
	var s *rxSet
	select {
	case s = <-p.free:
	default:
		if s = p.grow(); s == nil {
			if !wait {
				return nil
			}
			select {
			case s = <-p.free:
			case <-p.done:
				return nil
			case <-p.closed:
				return nil
			}
		}
	}
	if p.stopped() {
		p.free <- s
		return nil
	}
	return s
}

// grow makes a set, or returns nil when the pipe has maxSets sets for its readers.
func (p *rxPipe) grow() *rxSet {
	limit := int32(maxSets(p.workers, int(p.readers.Load())))
	if p.made.Add(1) > limit {
		p.made.Add(-1)
		return nil
	}
	return p.newSet()
}

// flush gives the set of this read of reader r to the open workers and the consumer, or drops
// it when the consumer stopped. Only the read loop of r calls it, after retire made r read for p.
func (p *rxPipe) flush(r *rxReader) {
	s := r.cur
	if s == nil {
		return
	}
	r.cur = nil
	if r.lane >= 0 {
		p.d.b.stats.rxLanes[r.lane].Add(uint64(s.n))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		p.d.b.stats.rxDrops.Add(uint64(s.n))
		s.n, s.link = 0, nil
		p.free <- s
		return
	}
	// The channels hold all sets, so these sends do not wait.
	if p.work != nil {
		p.work <- s
	}
	p.full <- s
}

// open opens the sets of the work channel until the consumer closes it. Each open worker
// runs it. After the pipe stops, it gives each set back with no packets.
func (p *rxPipe) open() {
	for s := range p.work {
		if p.stopped() {
			s.nout, s.takes = 0, 0
		} else {
			p.openSet(s)
		}
		s.opened <- struct{}{}
	}
}

// openSet opens the packets of s in place and marks the packets of the take-out. It makes the
// packets for the netstack from the others that passed, in s.
func (p *rxPipe) openSet(s *rxSet) {
	b := p.d.b
	quic := b.quicPath()
	take := b.takeOut.Load() != nil
	s.takes, s.counted = 0, 0
	for i, pkt := range s.slots[:s.n] {
		var inner []byte
		var o engine.Opened
		var err error
		if s.link != nil {
			inner, err = peerconn.OpenData(pkt, b.vni, s.link.routed)
		} else if inner, o, err = b.rxq.Open(pkt); err != nil {
			b.failedOpen(err)
		}
		if err != nil {
			s.res[i] = openResult{}
			continue
		}
		if b.denied(inner, o, s.link) {
			s.res[i] = openResult{}
			s.counted++
			continue
		}
		if take && b.takes(inner) {
			s.res[i] = openResult{o: o, inner: inner, take: true}
			s.takes++
			continue
		}
		b.clampMSS(inner, quic)
		s.res[i] = openResult{o: o, inner: inner, ok: true}
	}
	s.nout = p.j.join(s.res[:s.n], s.out)
}

// run gives the sets to the netstack in read order until the pipe stops. Then it drops
// the sets that wait.
func (p *rxPipe) run() {
	b := p.d.b
	for {
		select {
		case s := <-p.full:
			if p.work == nil {
				p.openSet(s)
			} else if !p.wait(s) {
				p.stop(s)
				return
			}
			drops, next := s.n-s.counted, 0
			for _, r := range s.out[:s.nout] {
				// The packets go to the replay window in slot order.
				if s.takes > 0 {
					drops -= p.takeOut(s, next, r.first)
					next = r.first + r.n
				}
				// The data frames of a relay session have no replay window: QUIC has its own.
				if s.link != nil || p.accept(s.res[r.first:r.first+r.n]) {
					if s.link == nil && b.directPeers.Load() != 0 {
						for _, res := range s.res[r.first : r.first+r.n] {
							if res.ok {
								b.countDirectRx(res.inner, res.o)
							}
						}
					}
					p.j.push(r.pkb, r.w, r.n)
					drops -= r.n
				} else {
					r.pkb.DecRef()
				}
			}
			if s.takes > 0 {
				drops -= p.takeOut(s, next, s.n)
			}
			if drops > 0 {
				b.stats.rxDrops.Add(uint64(drops))
			}
			// A free set must hold no packet buffer, because release drops all it holds.
			clear(s.out[:s.nout])
			s.n, s.nout, s.takes, s.counted, s.link = 0, 0, 0, 0, nil
			p.free <- s
			// When more sets wait, their packets go in the same inject batches.
			if len(p.full) == 0 {
				p.j.flush()
			}
		case <-p.done:
			p.stop(nil)
			return
		case <-p.closed:
			p.stop(nil)
			return
		}
	}
}

// accept gives the PSP packets of one packet for the netstack to the replay window, in
// order. The packet drops when the window drops one of them.
func (p *rxPipe) accept(res []openResult) bool {
	ok := true
	for i := range res {
		if p.d.b.rxq.Accept(res[i].o) != nil {
			ok = false
		}
	}
	return ok
}

// takeOut gives the packets of the take-out in the slots first to end-1 of s to the take-out,
// after the replay window. It returns the number that the take-out took.
func (p *rxPipe) takeOut(s *rxSet, first, end int) int {
	b := p.d.b
	n := 0
	for i := first; i < end; i++ {
		res := &s.res[i]
		if !res.take {
			continue
		}
		if s.link == nil && b.rxq.Accept(res.o) != nil {
			continue
		}
		if b.give(res.inner, res.o, s.link, s.from[i]) {
			n++
		}
	}
	return n
}

// wait waits until an open worker finished s. It returns false when the pipe stops first.
func (p *rxPipe) wait(s *rxSet) bool {
	select {
	case <-s.opened:
		return true
	case <-p.done:
	case <-p.closed:
	}
	return false
}

// stop closes the work channel, so that the open workers finish the sets in it and exit.
// Then it drops the packets in the inject batches, in s and in the sets that wait.
func (p *rxPipe) stop(s *rxSet) {
	p.mu.Lock()
	p.closing = true
	if p.work != nil {
		close(p.work)
	}
	p.mu.Unlock()
	p.j.flush()
	if s != nil {
		p.release(s)
	}
	// After closing is set, flush adds no set, so this loop drops all sets that wait.
	for {
		select {
		case s := <-p.full:
			p.release(s)
		default:
			return
		}
	}
}

// release waits until an open worker finished s, drops the packets of s and frees s. The
// open workers finish every set of the work channel, so the wait ends.
func (p *rxPipe) release(s *rxSet) {
	if p.work != nil {
		<-s.opened
	}
	for _, r := range s.out[:s.nout] {
		r.pkb.DecRef()
	}
	clear(s.out[:s.nout])
	p.d.b.stats.rxDrops.Add(uint64(s.n - s.counted))
	s.n, s.nout, s.takes, s.counted, s.link = 0, 0, 0, 0, nil
	p.free <- s
}

// stopped reports whether the driver or the binding closed.
func (p *rxPipe) stopped() bool {
	select {
	case <-p.done:
		return true
	case <-p.closed:
		return true
	default:
		return false
	}
}
