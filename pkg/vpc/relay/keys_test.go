// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/keys"
	p4 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp/aead"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

type dropSend struct{}

func (dropSend) Send(*dp.TxBatch) {}

// deletesOf returns the number of deletes of the RX entry of spi in the results ks.
func deletesOf(t *testing.T, ks []keyTick, spi uint32) int {
	t.Helper()
	n := 0
	for _, kt := range ks {
		for _, u := range kt.b {
			se := &dpv1.PspSaEntry{}
			if u.GetType() == p4.Update_DELETE && u.GetEntity().GetExternEntry().GetEntry().UnmarshalTo(se) == nil &&
				se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX && se.GetSpi() == spi {
				n++
			}
		}
	}
	return n
}

// writeTicks writes the changes of the results ks to t in one Write.
func writeTicks(t *testing.T, tg dp.Target, ks ...[]keyTick) {
	t.Helper()
	var b batch
	for _, k := range ks {
		for _, kt := range k {
			b = append(b, kt.b...)
		}
	}
	require.NoError(t, b.write(t.Context(), tg))
}

// noAddresses is the Addresses of a router that gives no prefix.
type noAddresses struct{}

func (noAddresses) Assign(context.Context, *Attachment, func()) ([]netip.Prefix, error) {
	return nil, errors.New("the test gives no prefix")
}
func (noAddresses) Attached(*Attachment) {}
func (noAddresses) Release(*Attachment)  {}

// readTarget is a data plane whose Read fails while fail is set.
type readTarget struct {
	*dp.Pipeline
	fail bool
}

func (r *readTarget) Read(ctx context.Context, req *p4.ReadRequest, each func(*p4.Entity)) error {
	if r.fail {
		return errors.New("the test refuses the Read")
	}
	return r.Pipeline.Read(ctx, req, each)
}

// TestKeyTickRetriesDelete runs the key engine of a live port with a data plane target through a
// rekey and the expiry of the old relay SA, whose delete is not written at once.
func TestKeyTickRetriesDelete(t *testing.T) {
	const port = 7
	cases := []struct {
		name string
		// next makes the changes after the tick of the expiry at t2, which gave first. The rekey was
		// at t1. It returns the changes to write with first.
		next     func(t *testing.T, k *keyEngine, t1, t2 time.Time, first []keyTick) []keyTick
		failRead bool // The Read of the tick of the expiry fails.
		deletes  int  // The deletes of the old RX entry in the changes of next.
		cur      bool // The RX entry of the new SA stays.
	}{
		{
			name: "the Write of the delete failed: the next tick deletes it again",
			next: func(t *testing.T, k *keyEngine, _, t2 time.Time, _ []keyTick) []keyTick {
				ks, _ := k.tick(t.Context(), t2.Add(time.Second), nil)
				return ks
			},
			deletes: 1, cur: true,
		},
		{
			name: "the Write of the delete failed and the next tick rekeys: the delete is not in the rekey",
			next: func(t *testing.T, k *keyEngine, t1, _ time.Time, _ []keyTick) []keyTick {
				ks, _ := k.tick(t.Context(), t1.Add(k.table.Lifetime()*3/4+time.Second), nil)
				require.True(t, slices.ContainsFunc(ks, func(kt keyTick) bool { return kt.rekey != nil }), "the tick rekeys")
				return ks
			},
			deletes: 1, cur: true,
		},
		{
			name: "the delete waits in the pending batch: the next tick does not delete it again",
			next: func(t *testing.T, k *keyEngine, _, t2 time.Time, first []keyTick) []keyTick {
				var evs []tablesEvent
				for _, kt := range first {
					evs = append(evs, tablesEvent{b: kt.b})
				}
				ks, _ := k.tick(t.Context(), t2.Add(time.Second), keyDeletes(evs))
				return append(first, ks...)
			},
			deletes: 1, cur: true,
		},
		{
			name: "a close waits in the pending batch: the next tick does not delete its entries again",
			next: func(t *testing.T, k *keyEngine, _, t2 time.Time, first []keyTick) []keyTick {
				b, err := k.close(port)
				require.NoError(t, err)
				first = append(first, keyTick{port: port, b: b})
				var evs []tablesEvent
				for _, kt := range first {
					evs = append(evs, tablesEvent{b: kt.b})
				}
				ks, _ := k.tick(t.Context(), t2.Add(time.Second), keyDeletes(evs))
				return append(first, ks...)
			},
			deletes: 1,
		},
		{
			name: "the Read of the tick of the expiry failed: a close deletes the old entry",
			next: func(t *testing.T, k *keyEngine, _, _ time.Time, _ []keyTick) []keyTick {
				b, err := k.close(port)
				require.NoError(t, err)
				return []keyTick{{port: port, b: b}}
			},
			failRead: true, deletes: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := &readTarget{Pipeline: dp.New(dropSend{}, aead.GCM{})}
			k, err := newKeyEngine(tg, 0)
			require.NoError(t, err)
			life := k.table.Lifetime()
			key := make([]byte, 16)
			_, _ = rand.Read(key)
			t0 := time.Now()
			agentSA := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: 0x1001, Key: key, VNI: 0x1234, ExpiresIn: 2 * life}}}
			b, req, _, ok, _, err := k.offer(port, 0x1234, 1400, agentSA, t0)
			require.NoError(t, err)
			require.True(t, ok)
			require.NoError(t, b.write(t.Context(), tg))
			old := req.SAs[0].SPI

			// The rekey at 3/4 of the lifetime. The old SA stays in the overlap, also while the INSERT
			// of the new SA waits in the pending batch.
			t1 := t0.Add(life*3/4 + time.Second)
			ks, _ := k.tick(t.Context(), t1, nil)
			require.Len(t, ks, 1)
			require.NotNil(t, ks[0].rekey)
			cur := ks[0].rekey.SAs[0].SPI
			wait, _ := k.tick(t.Context(), t1.Add(time.Second), nil)
			assert.Zero(t, deletesOf(t, wait, old), "deletes of the old RX entry while the INSERT waits")
			writeTicks(t, tg, ks, wait)
			wait, _ = k.tick(t.Context(), t1.Add(2*time.Second), nil)
			assert.Zero(t, deletesOf(t, wait, old), "deletes of the old RX entry in the overlap")
			assert.Zero(t, deletesOf(t, wait, cur), "deletes of the new RX entry in the overlap")

			// The old SA expires. The changes of this tick are not written.
			t2 := t0.Add(life + time.Second)
			tg.fail = tc.failRead
			first, _ := k.tick(t.Context(), t2, nil)
			tg.fail = false
			if tc.failRead {
				require.Zero(t, deletesOf(t, first, old))
				first = nil
			} else {
				require.Equal(t, 1, deletesOf(t, first, old))
			}
			ks = tc.next(t, k, t1, t2, first)
			assert.Equal(t, tc.deletes, deletesOf(t, ks, old), "deletes of the old RX entry")
			for _, kt := range ks {
				if kt.rekey != nil {
					assert.Zero(t, deletesOf(t, []keyTick{kt}, old), "deletes of the old RX entry in a rekey")
				}
			}
			if tc.cur {
				assert.Zero(t, deletesOf(t, ks, cur), "deletes of the new RX entry")
			}
			writeTicks(t, tg, ks)

			entries, err := readKeys(t.Context(), tg)
			require.NoError(t, err)
			rx := map[uint32]int64{}
			for _, se := range entries {
				if se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX {
					rx[se.GetSpi()] = se.GetEndUnixNano()
				}
			}
			_, has := rx[old]
			assert.False(t, has, "the old RX entry is in the data plane")
			if tc.cur {
				assert.Equal(t, t1.Add(2*life).UnixNano(), rx[cur], "the end time of the new RX entry: its expiry plus the SA lifetime")
			}
		})
	}
}

// TestKeyTickOldTrunkSession checks a trunk port whose new MS session has the TX SPI of the old
// session, while the TX entry of the old session is still in the data plane: the tick deletes only
// the entry of the old session. A pending close of the new session does not stop that delete.
func TestKeyTickOldTrunkSession(t *testing.T) {
	const port, spi = 9, 0x2001
	cases := []struct {
		name     string
		close    bool     // The close of session 2 waits in the pending batch at the tick.
		sessions []uint64 // The sessions of the TX entries of spi after the Write.
	}{
		{name: "no pending close", sessions: []uint64{2}},
		{name: "a pending close of the new session", close: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := dp.New(dropSend{}, aead.GCM{})
			k, err := newKeyEngine(tg, 0)
			require.NoError(t, err)
			key := make([]byte, 16)
			_, _ = rand.Read(key)
			now := time.Now()
			req := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: spi, Key: key, ExpiresIn: time.Hour}}}
			b, _, err := k.trunkApply(port, 1, req, now)
			require.NoError(t, err)
			require.NoError(t, b.write(t.Context(), tg))
			// The Write of session 2 fails, but its TX entry comes in alone.
			_, _, err = k.trunkApply(port, 2, req, now)
			require.NoError(t, err)
			var nb batch
			require.NoError(t, nb.keys(p4.Update_INSERT, txEntry(port, 2, spi, 0, key)))
			require.NoError(t, nb.write(t.Context(), tg))

			var pending []keyTick
			var deleting map[keyRef]struct{}
			if tc.close {
				cb, err := k.close(port)
				require.NoError(t, err)
				pending = []keyTick{{port: port, b: cb}}
				deleting = keyDeletes([]tablesEvent{{b: cb}})
			}
			ks, _ := k.tick(t.Context(), now.Add(time.Second), deleting)
			var deleted []uint64
			for _, kt := range ks {
				for _, u := range kt.b {
					se := &dpv1.PspSaEntry{}
					if u.GetType() == p4.Update_DELETE && u.GetEntity().GetExternEntry().GetEntry().UnmarshalTo(se) == nil &&
						se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_TX {
						deleted = append(deleted, se.GetSession())
					}
				}
			}
			assert.Equal(t, []uint64{1}, deleted, "the sessions of the TX deletes of the tick")
			writeTicks(t, tg, pending, ks)
			entries, err := readKeys(t.Context(), tg)
			require.NoError(t, err)
			var sessions []uint64
			for _, se := range entries {
				if se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_TX && se.GetPort() == port && se.GetSpi() == spi {
					sessions = append(sessions, se.GetSession())
				}
			}
			assert.Equal(t, tc.sessions, sessions, "the sessions of the TX entries of the SPI")
		})
	}
}

// TestKeyTickLiveSessionTx checks a live port session whose TX entry in the data plane is not the
// one that the engine has, as after a failed Write of a TX change: the tick does not delete it.
func TestKeyTickLiveSessionTx(t *testing.T) {
	const port, spiA, spiB = 9, 0x2001, 0x2002
	tg := dp.New(dropSend{}, aead.GCM{})
	k, err := newKeyEngine(tg, 0)
	require.NoError(t, err)
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	now := time.Now()
	offer := func(spi uint32) batch {
		req := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: spi, Key: key, ExpiresIn: time.Hour}}}
		b, _, err := k.trunkApply(port, 1, req, now)
		require.NoError(t, err)
		return b
	}
	a := offer(spiA)
	require.NoError(t, a.write(t.Context(), tg))
	// The Write of the change from SPI A to SPI B does not occur.
	offer(spiB)

	ks, _ := k.tick(t.Context(), now.Add(time.Second), nil)
	for _, kt := range ks {
		for _, u := range kt.b {
			se := &dpv1.PspSaEntry{}
			if u.GetType() == p4.Update_DELETE && u.GetEntity().GetExternEntry().GetEntry().UnmarshalTo(se) == nil {
				assert.NotEqual(t, dpv1.PspSaDirection_PSP_SA_DIRECTION_TX, se.GetDirection(), "a TX delete of the tick")
			}
		}
	}
	writeTicks(t, tg, ks)
	entries, err := readKeys(t.Context(), tg)
	require.NoError(t, err)
	var spis []uint32
	for _, se := range entries {
		if se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_TX && se.GetPort() == port {
			spis = append(spis, se.GetSpi())
		}
	}
	assert.Equal(t, []uint32{spiA}, spis, "the SPIs of the TX entries of the port")
}

// TestKeyTickReoffer checks a port whose close did not get to the data plane and which then gets
// an offer of the same TX SPI: the delete of the tick and the INSERT of the offer go in one Write,
// in that order, and the new TX entry stays after the next tick.
func TestKeyTickReoffer(t *testing.T) {
	const port, spi = 9, 0x2001
	tg := dp.New(dropSend{}, aead.GCM{})
	k, err := newKeyEngine(tg, 0)
	require.NoError(t, err)
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	now := time.Now()
	offer := func() []keyTick {
		req := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: spi, Key: key, ExpiresIn: time.Hour}}}
		b, _, err := k.trunkApply(port, 1, req, now)
		require.NoError(t, err)
		return []keyTick{{port: port, b: b}}
	}
	writeTicks(t, tg, offer())
	// The Write of the close does not occur.
	_, err = k.close(port)
	require.NoError(t, err)

	ks, _ := k.tick(t.Context(), now.Add(time.Second), nil)
	var deletes int
	for _, kt := range ks {
		for _, u := range kt.b {
			se := &dpv1.PspSaEntry{}
			if u.GetType() == p4.Update_DELETE && u.GetEntity().GetExternEntry().GetEntry().UnmarshalTo(se) == nil &&
				se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_TX && se.GetSpi() == spi {
				deletes++
			}
		}
	}
	require.Equal(t, 1, deletes, "TX deletes of the SPI in the tick")
	writeTicks(t, tg, ks, offer())
	ks, _ = k.tick(t.Context(), now.Add(2*time.Second), nil)
	writeTicks(t, tg, ks)
	entries, err := readKeys(t.Context(), tg)
	require.NoError(t, err)
	var spis []uint32
	for _, se := range entries {
		if se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_TX && se.GetPort() == port && se.GetSession() == 1 {
			spis = append(spis, se.GetSpi())
		}
	}
	assert.Equal(t, []uint32{spi}, spis, "the SPIs of the TX entries of the port session")
}

// TestKeyTickRekeyAndExpiry checks a tick that rekeys and also finds the end of the old SA: the
// delete of the old RX entry is not in the change of the rekey, so the rekey goes in alone. When the
// INSERT of the SA between them did not occur, no tick deletes that SA, so the Writes succeed.
func TestKeyTickRekeyAndExpiry(t *testing.T) {
	const port = 7
	cases := []struct {
		name    string
		written bool // The Write of the first rekey occurs.
	}{
		{name: "the first rekey is in the data plane", written: true},
		{name: "the INSERT of the first rekey did not occur"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := dp.New(dropSend{}, aead.GCM{})
			k, err := newKeyEngine(tg, 0)
			require.NoError(t, err)
			life := k.table.Lifetime()
			key := make([]byte, 16)
			_, _ = rand.Read(key)
			t0 := time.Now()
			agentSA := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: 0x1001, Key: key, VNI: 0x1234, ExpiresIn: 4 * life}}}
			b, req, _, ok, _, err := k.offer(port, 0x1234, 1400, agentSA, t0)
			require.NoError(t, err)
			require.True(t, ok)
			require.NoError(t, b.write(t.Context(), tg))
			old := req.SAs[0].SPI
			t1 := t0.Add(life*3/4 + time.Second)
			ks, _ := k.tick(t.Context(), t1, nil)
			require.Len(t, ks, 1)
			require.NotNil(t, ks[0].rekey)
			cur := ks[0].rekey.SAs[0].SPI
			if tc.written {
				writeTicks(t, tg, ks)
			}

			// The next rekey, with no tick after the end of the old SA.
			t3 := t1.Add(life*3/4 + time.Second)
			ks, _ = k.tick(t.Context(), t3, nil)
			require.Equal(t, 1, deletesOf(t, ks, old), "deletes of the old RX entry")
			assert.Zero(t, deletesOf(t, ks, cur), "deletes of the RX entry of the first rekey")
			var rekeys, others []keyTick
			for _, kt := range ks {
				if kt.rekey != nil {
					assert.Zero(t, deletesOf(t, []keyTick{kt}, old), "deletes of the old RX entry in the rekey")
					rekeys = append(rekeys, kt)
				} else {
					others = append(others, kt)
				}
			}
			require.Len(t, rekeys, 1)
			next := rekeys[0].rekey.SAs[0].SPI
			// The rekey goes in alone, then the delete.
			writeTicks(t, tg, rekeys)
			writeTicks(t, tg, others)

			// The SA of the first rekey ends.
			ks, _ = k.tick(t.Context(), t3.Add(life/4+time.Second), nil)
			want := 0
			if tc.written {
				want = 1
			}
			assert.Equal(t, want, deletesOf(t, ks, cur), "deletes of the RX entry of the first rekey")
			writeTicks(t, tg, ks)
			entries, err := readKeys(t.Context(), tg)
			require.NoError(t, err)
			rx := map[uint32]int64{}
			for _, se := range entries {
				if se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX {
					rx[se.GetSpi()] = se.GetEndUnixNano()
				}
			}
			assert.Equal(t, map[uint32]int64{next: t3.Add(2 * life).UnixNano()}, rx, "the RX entries and their end times")
		})
	}
}

// TestTrunkRxEnd checks the end time of each RX entry of a trunk offer, and of the SA that replaces
// a refused SA: each is the expiry of its SA plus the SA lifetime.
func TestTrunkRxEnd(t *testing.T) {
	const port = 9
	tg := dp.New(dropSend{}, aead.GCM{})
	k, err := newKeyEngine(tg, 0)
	require.NoError(t, err)
	life := k.table.Lifetime()
	ends := func() map[uint32]int64 {
		entries, err := readKeys(t.Context(), tg)
		require.NoError(t, err)
		rx := map[uint32]int64{}
		for _, se := range entries {
			if se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX {
				rx[se.GetSpi()] = se.GetEndUnixNano()
			}
		}
		return rx
	}
	t0 := time.Now()
	b, req, err := k.trunkOffer(port, 1, t0)
	require.NoError(t, err)
	require.NoError(t, b.write(t.Context(), tg))
	want := map[uint32]int64{}
	for _, sa := range req.SAs {
		want[sa.SPI] = t0.Add(sa.ExpiresIn + life).UnixNano()
	}
	require.NotEmpty(t, want)
	assert.Equal(t, want, ends(), "the RX entries of the offer")

	refused := req.SAs[0].SPI
	t1 := t0.Add(time.Minute)
	b, req, err = k.trunkRefused(port, 1, []uint32{refused}, t1)
	require.NoError(t, err)
	require.NoError(t, b.write(t.Context(), tg))
	delete(want, refused)
	for _, sa := range req.SAs {
		if _, ok := want[sa.SPI]; !ok {
			want[sa.SPI] = t1.Add(sa.ExpiresIn + life).UnixNano()
		}
	}
	assert.Equal(t, want, ends(), "the RX entries after the refusal")
}

// rxEnds returns the end time of each RX entry of the data plane tg.
func rxEnds(t *testing.T, tg dp.Target) map[uint32]int64 {
	t.Helper()
	entries, err := readKeys(t.Context(), tg)
	require.NoError(t, err)
	rx := map[uint32]int64{}
	for _, se := range entries {
		if se.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX {
			rx[se.GetSpi()] = se.GetEndUnixNano()
		}
	}
	return rx
}

// TestKeyTickMasterKeyChange runs 3 master key changes of 1 min with a tick each second. The Write of
// each rekey moves the end of the old RX entry to V = 15 s after the change plus the SA lifetime.
func TestKeyTickMasterKeyChange(t *testing.T) {
	const port, changes, master = 7, 3, time.Minute
	cases := []struct {
		name     string
		failRead bool // The Reads in V/2 after each change fail, so the old entry keeps its end time.
		limit    bool // The old SA is at its packet limit in the tick of each change.
	}{
		{name: "the tick of the rekey reads the data plane"},
		{name: "the Read of the tick of the rekey fails", failRead: true},
		{name: "the packet limit rekeys the old SA before its time", limit: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tg := &readTarget{Pipeline: dp.New(dropSend{}, aead.GCM{})}
			k, err := newKeyEngine(tg, master)
			require.NoError(t, err)
			life := k.table.Lifetime()
			v := min(life, master) / 4
			key := make([]byte, 16)
			_, _ = rand.Read(key)
			t0 := time.Now()
			agentSA := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: 0x1001, Key: key, VNI: 0x1234, ExpiresIn: 4 * life}}}
			b, req, _, ok, _, err := k.offer(port, 0x1234, 1400, agentSA, t0)
			require.NoError(t, err)
			require.True(t, ok)
			require.NoError(t, b.write(t.Context(), tg))
			cur, curEnd := req.SAs[0].SPI, t0.Add(2*life).UnixNano()
			require.Equal(t, map[uint32]int64{cur: curEnd}, rxEnds(t, tg), "the RX entry of the offer")

			rekeys := 0
			for now := t0.Add(time.Second); !now.After(t0.Add(changes*master + v)); now = now.Add(time.Second) {
				since := now.Sub(t0) % master
				change := now.Add(-since)
				tg.fail = tc.failRead && change.After(t0) && since <= v/2+time.Second
				if tc.limit && change.After(t0) && since == 0 {
					k.ports[port].rekeyAt = 0
				}
				ks, _ := k.tick(t.Context(), now, nil)
				tg.fail = false
				// The rekey, the MODIFY and the deletes go in one Write.
				writeTicks(t, tg, ks)
				for _, kt := range ks {
					if kt.rekey == nil {
						continue
					}
					rekeys++
					require.True(t, change.After(t0), "a rekey before the first change at %v", now.Sub(t0))
					assert.LessOrEqual(t, since, v/2+time.Second, "the rekey at %v comes in V/2 after the change", now.Sub(t0))
					next, nextEnd := kt.rekey.SAs[0].SPI, now.Add(2*life).UnixNano()
					old := change.Add(v + life).UnixNano()
					if tc.failRead {
						old = curEnd
					}
					assert.Equal(t, map[uint32]int64{cur: old, next: nextEnd}, rxEnds(t, tg), "the RX entries after the rekey at %v", now.Sub(t0))
					cur, curEnd = next, nextEnd
				}
				if change.After(t0) && since == v {
					assert.Equal(t, map[uint32]int64{cur: curEnd}, rxEnds(t, tg), "the RX entries at the end of the old SA at %v", now.Sub(t0))
				}
			}
			assert.Equal(t, changes, rekeys, "rekeys")
			assert.Equal(t, keys.ReceiverStats{Rotations: changes}, k.recv.Stats(), "master key changes and forced deletes")
		})
	}
}

// TestMasterKeyForcedMetric changes the master key of a relay twice in V while a port has an RX SA
// of the first key. The second change deletes the SA at once, and the metrics count it.
func TestMasterKeyForcedMetric(t *testing.T) {
	r, err := NewRouter(Config{Relay: &dpv1.RelayRef{Id: "relay-1"}, Target: dp.New(dropSend{}, aead.GCM{}), Addresses: noAddresses{}})
	require.NoError(t, err)
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	now := time.Now()
	agentSA := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: 0x1001, Key: key, VNI: 0x1234, ExpiresIn: time.Hour}}}
	_, req, _, ok, _, err := r.keys.offer(7, 0x1234, 1400, agentSA, now)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, r.keys.recv.Rotate(now))
	require.NoError(t, r.keys.recv.Rotate(now.Add(time.Second)))

	reg := prometheus.NewRegistry()
	require.NoError(t, reg.Register(r))
	mfs, err := reg.Gather()
	require.NoError(t, err)
	got := map[string]float64{}
	for _, mf := range mfs {
		if strings.HasPrefix(mf.GetName(), "apoxy_vpc_relay_master_key_") {
			got[mf.GetName()] = mf.GetMetric()[0].GetCounter().GetValue()
		}
	}
	assert.Equal(t, map[string]float64{
		"apoxy_vpc_relay_master_key_rotations_total":      2,
		"apoxy_vpc_relay_master_key_forced_deletes_total": float64(len(req.SAs)),
	}, got)
}
