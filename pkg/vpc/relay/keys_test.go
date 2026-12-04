// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/keys"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	p4 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/vpc/internal/proc"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp/aead"
	"github.com/apoxy-dev/apoxy/pkg/vpc/rpc"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

const (
	testVNI = 0x1234
	life    = engine.DefaultLifetime
)

type dropSend struct{}

func (dropSend) Send(*dp.TxBatch) {}

// noAddresses is the Addresses of a router that gives no prefix.
type noAddresses struct{}

func (noAddresses) Assign(context.Context, *Attachment, func()) ([]netip.Prefix, error) {
	return nil, errors.New("the test gives no prefix")
}
func (noAddresses) Attached(*Attachment) {}
func (noAddresses) Release(*Attachment)  {}

// readTarget is a data plane for the key tests. Its Read fails while fail is set, and each Read
// moves now forward by slow. It refuses each Write that has a keys update that refuse matches.
// calls records its Reads and Writes in order.
type readTarget struct {
	*dp.Pipeline
	fail   bool
	refuse func(p4.Update_Type, *dpv1.PspSaEntry) bool
	now    time.Time
	slow   time.Duration
	calls  []string
}

func (r *readTarget) Read(ctx context.Context, req *p4.ReadRequest, each func(*p4.Entity)) error {
	r.calls = append(r.calls, "read")
	r.now = r.now.Add(r.slow)
	if r.fail {
		return errors.New("the test refuses the Read")
	}
	return r.Pipeline.Read(ctx, req, each)
}

func (r *readTarget) Write(ctx context.Context, req *p4.WriteRequest) error {
	r.calls = append(r.calls, "write")
	for _, u := range req.GetUpdates() {
		se := &dpv1.PspSaEntry{}
		if r.refuse != nil && u.GetEntity().GetExternEntry().GetEntry().UnmarshalTo(se) == nil && r.refuse(u.GetType(), se) {
			return errors.New("the test refuses the Write")
		}
	}
	return r.Pipeline.Write(ctx, req)
}

// keyRoot runs a key engine as the root does, on a test clock, and records the notices of each
// tick. It writes the events of a tick in one Write, or each event alone when that Write fails.
type keyRoot struct {
	t       *testing.T
	tg      *readTarget
	k       *keyEngine
	told    map[uint32]time.Time // The time of the notice of each relay SPI.
	expires map[uint32]time.Time // The expiry of each relay SA of a notice.
	expired []keyNotice
}

func newKeyRoot(t *testing.T, masterLife time.Duration) *keyRoot {
	tg := &readTarget{Pipeline: dp.New(dropSend{}, aead.GCM{})}
	k, err := newKeyEngine(tg, masterLife)
	require.NoError(t, err)
	return &keyRoot{t: t, tg: tg, k: k, told: map[uint32]time.Time{}, expires: map[uint32]time.Time{}}
}

// job writes b, the batch of a job of port, and returns the error of the Write. When the Write
// passes, it records that the process of port got sas, as the root does.
func (kr *keyRoot) job(port uint64, b batch, sas []keys.SA) error {
	err := b.write(kr.t.Context(), kr.tg)
	if err == nil {
		kr.k.tell(port, sas)
	}
	return err
}

// tick runs a tick at now and writes its changes. It fails the test when a notice has a relay SA
// with no RX entry, or a relay SA that was in an earlier notice.
func (kr *keyRoot) tick(now time.Time) {
	t := kr.t
	t.Helper()
	kr.tg.now = now
	kt := kr.k.tick(t.Context(), func() time.Time { return kr.tg.now })
	if kr.tg.fail {
		assert.Empty(t, kt.events, "keys changes of a tick with a failed Read at %v", now)
		assert.Empty(t, kt.rekeys, "notices of a tick with a failed Read at %v", now)
	}
	rx := kr.ends()
	for _, n := range kt.rekeys {
		for _, sa := range n.req.SAs {
			assert.Contains(t, rx, sa.SPI, "notice of SPI %#x with no RX entry", sa.SPI)
			assert.NotContains(t, kr.told, sa.SPI, "second notice of SPI %#x", sa.SPI)
			kr.told[sa.SPI], kr.expires[sa.SPI] = now, kr.tg.now.Add(sa.ExpiresIn)
		}
	}
	kr.expired = append(kr.expired, kt.expired...)
	var all batch
	for _, b := range kt.events {
		all = append(all, b...)
	}
	if all.write(t.Context(), kr.tg) != nil && len(kt.events) > 1 {
		for _, b := range kt.events {
			_ = b.write(t.Context(), kr.tg)
		}
	}
}

// entries returns the keys entries of dir in the data plane.
func (kr *keyRoot) entries(dir dpv1.PspSaDirection) []*dpv1.PspSaEntry {
	kr.t.Helper()
	return entriesOf(kr.t, kr.tg, dir)
}

func entriesOf(t *testing.T, tg *readTarget, dir dpv1.PspSaDirection) []*dpv1.PspSaEntry {
	t.Helper()
	all, err := readKeys(t.Context(), tg.Pipeline)
	require.NoError(t, err)
	return slices.DeleteFunc(all, func(se *dpv1.PspSaEntry) bool { return se.GetDirection() != dir })
}

// ends returns the end time of each RX entry in Unix nanoseconds, by SPI.
func (kr *keyRoot) ends() map[uint32]int64 {
	out := map[uint32]int64{}
	for _, se := range kr.entries(rxDir) {
		out[se.GetSpi()] = se.GetEndUnixNano()
	}
	return out
}

// checkRx checks that the RX entries are the relay SAs of port. The entry of a current SA must end
// at the expiry of the SA. The entry of a replaced SA can end later, because a rekey makes the
// expiry of the replaced SA earlier but does not change the end time of its entry.
func (kr *keyRoot) checkRx(port uint64, msg string) {
	t := kr.t
	t.Helper()
	ends := kr.ends()
	var sas []keys.PeerSA
	if pk := kr.k.ports[port]; pk != nil && pk.rx != nil {
		sas = pk.rx.SAs()
	}
	assert.Len(t, ends, len(sas), "%s: RX entries %v", msg, ends)
	for _, sa := range sas {
		end, ok := ends[sa.SPI]
		switch {
		case !ok:
			t.Errorf("%s: no RX entry of SPI %#x", msg, sa.SPI)
		case sa.Current:
			assert.Equal(t, sa.Expires.UnixNano(), end, "%s: the end of the RX entry of SPI %#x", msg, sa.SPI)
		default:
			assert.GreaterOrEqual(t, end, sa.Expires.UnixNano(), "%s: the end of the RX entry of SPI %#x", msg, sa.SPI)
		}
	}
}

// txSPIs returns the SPIs of the TX entries of session.
func (kr *keyRoot) txSPIs(session uint64) []uint32 {
	var out []uint32
	for _, se := range kr.entries(txDir) {
		if se.GetSession() == session {
			out = append(out, se.GetSpi())
		}
	}
	slices.Sort(out)
	return out
}

// peerSA returns a request of a peer with one SA of a new key for lane 0.
func peerSA(op keys.Op, spi, vni uint32, expiresIn time.Duration) keys.Request {
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	return keys.Request{Op: op, SAs: []keys.SA{{SPI: spi, Key: key, VNI: vni, ExpiresIn: expiresIn}}}
}

// in matches the keys updates that f matches at a time in [from, to).
func in(from, to time.Duration, f func(p4.Update_Type, *dpv1.PspSaEntry) bool) func(time.Duration, p4.Update_Type, *dpv1.PspSaEntry) bool {
	return func(at time.Duration, typ p4.Update_Type, se *dpv1.PspSaEntry) bool {
		return at >= from && at < to && f(typ, se)
	}
}

// keysOf matches the keys updates of type typ in direction dir.
func keysOf(typ p4.Update_Type, dir dpv1.PspSaDirection) func(p4.Update_Type, *dpv1.PspSaEntry) bool {
	return func(t p4.Update_Type, se *dpv1.PspSaEntry) bool { return t == typ && se.GetDirection() == dir }
}

// TestKeyRepair checks that the ticks repair the keys entries after the data plane refuses a
// change or the Reads fail for a time. The relay SA of an access port gets two rekeys, with a
// master key change between them. Each new relay SA must reach the connection process in the
// expected time, and one SA lifetime after the change no RX entry may use the old master key.
func TestKeyRepair(t *testing.T) {
	const port, master, quarter = 7, 11 * time.Minute, life / 4
	cases := []struct {
		name string
		// refuse matches the keys updates that the data plane refuses. at is the time from the
		// first rekey.
		refuse   func(at time.Duration, typ p4.Update_Type, se *dpv1.PspSaEntry) bool
		failRead [2]time.Duration // The Reads fail from the first time to the second, from the first rekey.
		job      time.Duration    // The time, from the first rekey, at which the agent changes its SA.
		jobFails bool             // The data plane refuses the Write of that change.
		told     int              // The number of relay SAs that the connection process gets in a notice.
		toldIn   time.Duration    // The longest time from a rekey to the notice of its SA.
	}{
		{name: "no refusal", job: -2 * time.Second, told: 2, toldIn: time.Second},
		{
			name:   "RX INSERT refused, repair before the old SA ends",
			refuse: in(0, 10*time.Second, keysOf(p4.Update_INSERT, rxDir)),
			job:    -2 * time.Second, told: 2, toldIn: 11 * time.Second,
		},
		{
			name:   "RX INSERT refused, repair after the old SA ends",
			refuse: in(0, quarter+5*time.Second, keysOf(p4.Update_INSERT, rxDir)),
			job:    -2 * time.Second, told: 2, toldIn: quarter + 6*time.Second,
		},
		{
			name:   "RX DELETE refused",
			refuse: in(0, quarter+10*time.Second, keysOf(p4.Update_DELETE, rxDir)),
			job:    -2 * time.Second, told: 2, toldIn: time.Second,
		},
		{
			name: "TX change refused: the RX INSERT of the new SA goes",
			refuse: in(-3*time.Second, quarter+5*time.Second, func(_ p4.Update_Type, se *dpv1.PspSaEntry) bool {
				return se.GetDirection() == txDir
			}),
			job: -2 * time.Second, jobFails: true, told: 2, toldIn: time.Second,
		},
		{
			name: "INSERT of an old SA refused: the INSERT of the current SA goes",
			refuse: func() func(time.Duration, p4.Update_Type, *dpv1.PspSaEntry) bool {
				var spi uint32 // The SPI of the first RX INSERT from the first rekey.
				return func(at time.Duration, typ p4.Update_Type, se *dpv1.PspSaEntry) bool {
					if at < 0 || typ != p4.Update_INSERT || se.GetDirection() != rxDir {
						return false
					}
					if spi == 0 {
						spi = se.GetSpi()
					}
					return se.GetSpi() == spi
				}
			}(),
			job: -2 * time.Second, told: 1, toldIn: time.Second,
		},
		{
			name:     "Reads fail across the rekey and the old end: no Write from the tick, a job passes",
			failRead: [2]time.Duration{-time.Second, quarter + 5*time.Second},
			job:      12 * time.Second, told: 2, toldIn: quarter + 6*time.Second,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kr := newKeyRoot(t, master)
			t0 := time.Now()
			b, req, _, ok, _, err := kr.k.offer(port, testVNI, 1400, peerSA(keys.OpOffer, 0x1001, testVNI, 4*life), t0)
			require.NoError(t, err)
			require.True(t, ok)
			require.NoError(t, kr.job(port, b, req.SAs))
			first := req.SAs[0].SPI
			// The two rekeys at 3/4 of the SA lifetime, and the master key change between them.
			k1, change := t0.Add(life*3/4), t0.Add(master)
			k2 := k1.Add(life * 3 / 4)

			for now := t0.Add(time.Second); !now.After(change.Add(life)); now = now.Add(time.Second) {
				at := now.Sub(k1)
				kr.tg.refuse = nil
				if tc.refuse != nil {
					kr.tg.refuse = func(typ p4.Update_Type, se *dpv1.PspSaEntry) bool { return tc.refuse(at, typ, se) }
				}
				kr.tg.fail = at >= tc.failRead[0] && at < tc.failRead[1]
				if at == tc.job {
					b, refused, err := kr.k.apply(port, peerSA(keys.OpRekey, 0x1002, testVNI, 4*life), now)
					require.NoError(t, err)
					require.Empty(t, refused)
					assert.Equal(t, tc.jobFails, kr.job(port, b, nil) != nil, "the Write of the agent SA change fails")
				}
				kr.tick(now)
				if at == quarter-time.Second {
					assert.Equal(t, t0.Add(life).UnixNano(), kr.ends()[first], "the end of the first RX entry before its expiry")
				}
			}

			assert.Len(t, kr.told, tc.told, "relay SAs in a notice")
			for spi, at := range kr.told {
				rekey, slot := k1, 0
				if !at.Before(k2) {
					rekey, slot = k2, 1
				}
				assert.LessOrEqual(t, at.Sub(rekey), tc.toldIn, "the notice of SPI %#x after its rekey", spi)
				assert.Equal(t, rekey.Add(life), kr.expires[spi], "the expiry of SPI %#x", spi)
				assert.Equal(t, slot, pspwire.MasterKeyIndex(spi), "the master key of SPI %#x", spi)
			}
			// One SA lifetime after the change, no RX entry has an SA of the old master key.
			for spi := range kr.ends() {
				assert.Equal(t, 1, pspwire.MasterKeyIndex(spi), "the master key of the RX entry of SPI %#x", spi)
			}
			kr.checkRx(port, "at the end")
			assert.Equal(t, []uint32{0x1002}, kr.txSPIs(accessSession), "the TX entries")
		})
	}
}

// TestKeyReoffer checks an offer that comes after the data plane refused the RX INSERT of a rekey.
// No process may get the SA of that rekey. An access offer fails one time, because its Write
// deletes the RX entry that is not there, and the next offer passes. A trunk offer keeps that SA
// as a replaced SA, and the next tick inserts its RX entry with the earlier end time.
func TestKeyReoffer(t *testing.T) {
	const port = 7
	cases := []struct {
		name    string
		offer   func(kr *keyRoot, now time.Time) error
		session uint64
		fails   bool     // The first offer after the rekey fails.
		tx      []uint32 // The TX SPIs of the access session at the end.
	}{
		{name: "access", session: accessSession, fails: true, tx: []uint32{0x1001}, offer: func(kr *keyRoot, now time.Time) error {
			b, req, _, ok, undo, err := kr.k.offer(port, testVNI, 1400, peerSA(keys.OpOffer, 0x1001, testVNI, 4*life), now)
			require.NoError(kr.t, err)
			require.True(kr.t, ok)
			if err := kr.job(port, b, req.SAs); err != nil {
				undo()
				return err
			}
			return nil
		}},
		{name: "trunk", session: 1, offer: func(kr *keyRoot, now time.Time) error {
			b, req, err := kr.k.trunkOffer(port, 1, now)
			require.NoError(kr.t, err)
			return kr.job(port, b, req.SAs)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kr := newKeyRoot(t, 0)
			t0 := time.Now()
			require.NoError(t, tc.offer(kr, t0))
			rekey := t0.Add(life * 3 / 4)
			var spi uint32 // The SPI of the rekey.
			kr.tg.refuse = func(typ p4.Update_Type, se *dpv1.PspSaEntry) bool {
				if typ == p4.Update_INSERT && se.GetDirection() == rxDir {
					spi = se.GetSpi()
					return true
				}
				return false
			}
			kr.tick(rekey)
			kr.tg.refuse = nil
			require.NotZero(t, spi, "the refused RX INSERT of the rekey")

			err := tc.offer(kr, rekey.Add(time.Second/2))
			assert.NotContains(t, kr.ends(), spi, "the RX entry of the SA of the rekey after the offer")
			kr.tick(rekey.Add(time.Second))
			if tc.fails {
				require.Error(t, err, "the offer after the refused rekey")
				assert.Empty(t, kr.entries(rxDir), "RX entries after the tick")
				assert.Empty(t, kr.entries(txDir), "TX entries after the tick")
				require.NoError(t, tc.offer(kr, rekey.Add(2*time.Second)))
			} else {
				require.NoError(t, err, "the offer after the refused rekey")
				rx := kr.entries(rxDir)
				i := slices.IndexFunc(rx, func(se *dpv1.PspSaEntry) bool { return se.GetSpi() == spi })
				require.GreaterOrEqual(t, i, 0, "the first tick after the offer inserts the RX entry of the SA of the rekey")
				se := rx[i]
				assert.Equal(t, [3]uint64{port, tc.session, 0}, [3]uint64{se.GetPort(), se.GetSession(), uint64(se.GetLane())}, "the port, session and lane of the RX entry")
				// The offer made the expiry of the SA earlier before the tick wrote its entry, so the entry
				// has the earlier time.
				sas := kr.k.ports[port].rx.SAs()
				j := slices.IndexFunc(sas, func(sa keys.PeerSA) bool { return sa.SPI == spi })
				require.GreaterOrEqual(t, j, 0, "the SA of the rekey in the engine")
				assert.Equal(t, sas[j].Expires.UnixNano(), se.GetEndUnixNano(), "the end of the RX entry of the SA of the rekey")
			}
			for now := rekey.Add(3 * time.Second); now.Before(rekey.Add(6 * time.Second)); now = now.Add(time.Second) {
				kr.tick(now)
			}
			assert.Empty(t, kr.told, "relay SAs in a notice")
			kr.checkRx(port, "at the end")
			assert.Equal(t, tc.tx, kr.txSPIs(accessSession), "the TX entries")
		})
	}
}

// TestKeyTrunk checks the keys of a trunk port through a new mesh session, a refused TX DELETE,
// failed Reads and the expiry of the TX SA of lane 0. The ticks must delete the old entries, and
// the member process must get the expiry notice one time.
func TestKeyTrunk(t *testing.T) {
	const port, txLife = 9, 30 * time.Second
	cases := []struct {
		name     string
		refuse   bool          // The data plane refuses the TX DELETE for 3 seconds from the expiry.
		failRead bool          // The Reads fail for 4 seconds from 1 second before the expiry.
		slow     bool          // The Read of the tick 1 second before the expiry takes 1 second.
		toldAt   time.Duration // The time of the tick that tells the member process, from the expiry.
		goneAt   time.Duration // The time of the first tick after which the TX entry is gone, from the expiry.
	}{
		{name: "the TX DELETE goes"},
		{name: "the data plane refuses the TX DELETE for a time", refuse: true, goneAt: 3 * time.Second},
		{name: "the Reads fail for a time", failRead: true, goneAt: 3 * time.Second},
		{name: "the Read before the end takes 1 second", slow: true, toldAt: -time.Second, goneAt: -time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kr := newKeyRoot(t, 0)
			apply := func(session uint64, spi uint32, now time.Time) error {
				b, refused, err := kr.k.trunkApply(port, session, peerSA(keys.OpOffer, spi, 0, txLife), now)
				require.NoError(t, err)
				require.Empty(t, refused)
				return kr.job(port, b, nil)
			}
			offer := func(session uint64, now time.Time) []keys.SA {
				b, req, err := kr.k.trunkOffer(port, session, now)
				require.NoError(t, err)
				require.NoError(t, kr.job(port, b, req.SAs))
				return req.SAs
			}

			t0 := time.Now()
			require.NoError(t, apply(1, 0x2001, t0))
			assert.Empty(t, kr.entries(rxDir), "RX entries before the first offer")
			assert.Equal(t, []uint32{0x2001}, kr.txSPIs(1), "the TX entries of session 1")
			sas := offer(1, t0)
			require.Len(t, sas, 1)
			assert.Equal(t, map[uint32]int64{sas[0].SPI: t0.Add(sas[0].ExpiresIn).UnixNano()}, kr.ends(), "the RX entries of session 1")

			t1 := t0.Add(time.Second)
			kr.tg.refuse = func(typ p4.Update_Type, se *dpv1.PspSaEntry) bool {
				return typ == p4.Update_DELETE && se.GetDirection() == txDir && se.GetSession() == 1
			}
			require.Error(t, apply(2, 0x2001, t1), "the Write of the TX change of session 2")
			kr.tick(t1)
			assert.Equal(t, []uint32{0x2001}, kr.txSPIs(1), "the TX entries of session 1 while the data plane refuses their DELETE")
			assert.Equal(t, []uint32{0x2001}, kr.txSPIs(2), "the TX entries of session 2 while the data plane refuses the DELETE of session 1")
			assert.Empty(t, kr.entries(rxDir), "the RX entries of session 1 after session 2")
			kr.tg.refuse = nil
			t2 := t1.Add(time.Second / 2)
			kr.tick(t2)
			assert.Empty(t, kr.txSPIs(1), "the TX entries of session 1 after the refusal")
			assert.Equal(t, []uint32{0x2001}, kr.txSPIs(2), "the TX entries of session 2 after the refusal")

			sas = offer(2, t2)
			kr.checkRx(port, "session 2")
			b, req, err := kr.k.trunkRefused(port, 2, []uint32{sas[0].SPI}, t2)
			require.NoError(t, err)
			require.NoError(t, kr.job(port, b, req.SAs))
			assert.NotContains(t, kr.ends(), sas[0].SPI, "the RX entry of the SA that the peer relay refused")
			kr.checkRx(port, "after the peer relay refused an SA")
			before := kr.ends()
			offer(2, t2)
			after := kr.ends()
			for spi, end := range before {
				assert.Equal(t, end, after[spi], "the end of the RX entry of SPI %#x after the job of an offer over it", spi)
			}

			end := t1.Add(txLife)
			told, gone := time.Duration(math.MinInt64), time.Duration(math.MinInt64)
			for now := t1.Add(time.Second); now.Before(end.Add(5 * time.Second)); now = now.Add(time.Second) {
				at := now.Sub(end)
				kr.tg.refuse = nil
				if tc.refuse && at >= 0 && at < 3*time.Second {
					kr.tg.refuse = keysOf(p4.Update_DELETE, txDir)
				}
				kr.tg.fail = tc.failRead && at >= -time.Second && at < 3*time.Second
				kr.tg.slow = 0
				if tc.slow && at == -time.Second {
					kr.tg.slow = time.Second
				}
				n := len(kr.expired)
				kr.tick(now)
				if n == 0 && len(kr.expired) > 0 {
					told = at
				}
				if gone == math.MinInt64 && len(kr.txSPIs(2)) == 0 {
					gone = at
				}
				if now.Equal(t1.Add(time.Second)) {
					kr.checkRx(port, "after the first tick after the offer")
				}
			}
			assert.Equal(t, tc.toldAt, told, "the tick that tells the member process of the end of the TX SA")
			assert.Equal(t, tc.goneAt, gone, "the first tick with no TX entry")
			assert.Equal(t, []keyNotice{{port: port, session: 2}}, kr.expired, "the ends of the TX SA of lane 0")
			kr.checkRx(port, "after the end of the TX SA")
			assert.Empty(t, kr.told, "relay SAs in a notice")
		})
	}
}

// newRootTest returns a root on a readTarget with a write interval of one hour, and one mailbox for
// the processes of all its ports. The root does not run, so the test writes each batch itself.
func newRootTest(t *testing.T) (*Router, *readTarget, *proc.Mailbox) {
	tg := &readTarget{Pipeline: dp.New(dropSend{}, aead.GCM{})}
	interval := time.Hour
	r, err := NewRouter(Config{Relay: &dpv1.RelayRef{Id: "relay-1"}, Target: tg, Addresses: noAddresses{}, TableWriteInterval: &interval})
	require.NoError(t, err)
	return r, tg, proc.NewMailbox(0)
}

// TestKeyJobError checks key jobs that fail in the root. The process must get the error. When the
// job deleted keys before it failed, its Write must delete their entries. After the next tick, the
// data plane must have no keys entry.
func TestKeyJobError(t *testing.T) {
	const port = 7
	bad := keys.Request{Op: keys.OpOffer, SAs: []keys.SA{{SPI: 0x3001, Key: make([]byte, 5), VNI: testVNI, ExpiresIn: life}}}
	access := func(req keys.Request) func(*Router, *vChild, *mChild) {
		return func(r *Router, v *vChild, _ *mChild) {
			r.runKeys(v, vKeys{port: port, op: opOffer, req: req, vni: testVNI, mtu: 1400, chain: true})
		}
	}
	trunk := func(op keyOp, session uint64, req keys.Request) func(*Router, *vChild, *mChild) {
		return func(r *Router, _ *vChild, m *mChild) { r.runTrunkKeys(m, mKeys{op: op, session: session, req: req}) }
	}
	cases := []struct {
		name   string
		setup  []func(*Router, *vChild, *mChild) // Jobs that pass.
		refuse func(p4.Update_Type, *dpv1.PspSaEntry) bool
		run    func(*Router, *vChild, *mChild)
		code   rpc.Code
		gone   bool // The Write of the failed job deletes the entries.
	}{
		{
			name:  "access offer with a bad agent key",
			setup: []func(*Router, *vChild, *mChild){access(peerSA(keys.OpOffer, 0x1001, testVNI, life))},
			run:   access(bad), code: rpc.InvalidArgument, gone: true,
		},
		{
			name:   "access offer whose Write fails",
			setup:  []func(*Router, *vChild, *mChild){access(peerSA(keys.OpOffer, 0x1001, testVNI, life))},
			refuse: keysOf(p4.Update_INSERT, rxDir),
			run:    access(peerSA(keys.OpOffer, 0x1002, testVNI, life)), code: rpc.Unavailable,
		},
		{
			name: "trunk apply of a new mesh session with a bad key",
			setup: []func(*Router, *vChild, *mChild){
				trunk(opApply, 1, peerSA(keys.OpOffer, 0x2001, 0, life)),
				trunk(opOffer, 1, keys.Request{}),
			},
			run: trunk(opApply, 2, bad), code: rpc.InvalidArgument, gone: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, tg, box := newRootTest(t)
			v, m := &vChild{box: box}, &mChild{port: port, box: box}
			// answer writes the batch as the root does after a turn, and returns the answer of the job.
			answer := func() error {
				r.writeTables()
				msgs := box.Take()
				require.Len(t, msgs, 1, "the answers of the job")
				done, ok := msgs[0].(toKeysDone)
				require.True(t, ok, "the answer of the job: %T", msgs[0])
				return done.err
			}
			for _, job := range tc.setup {
				job(r, v, m)
				require.NoError(t, answer())
			}
			require.NotEmpty(t, entriesOf(t, tg, rxDir), "RX entries before the job")
			require.NotEmpty(t, entriesOf(t, tg, txDir), "TX entries before the job")

			tg.refuse = tc.refuse
			tc.run(r, v, m)
			err := answer()
			assert.Equal(t, tc.code, rpc.CodeOf(err), "the answer of the job: %v", err)
			tg.refuse = nil
			if tc.gone {
				assert.Empty(t, entriesOf(t, tg, rxDir), "RX entries after the job")
				assert.Empty(t, entriesOf(t, tg, txDir), "TX entries after the job")
			}
			r.tick(time.Now())
			r.writeTables()
			assert.Empty(t, entriesOf(t, tg, rxDir), "RX entries after the next tick")
			assert.Empty(t, entriesOf(t, tg, txDir), "TX entries after the next tick")
		})
	}
}

// TestKeyRootTick checks a tick while the pending batch has a trunk apply whose TX SA expires
// before the tick. The tick must write the apply before its Read, so that the member process gets
// the answer of the apply first and the expiry notice after it.
func TestKeyRootTick(t *testing.T) {
	const port, session = 9, 1
	r, tg, box := newRootTest(t)
	m := &mChild{port: port, box: box}
	r.trunks[port] = m
	r.lastWrite = time.Now()
	ticker := time.Now()
	r.runTrunkKeys(m, mKeys{op: opApply, session: session, req: peerSA(keys.OpOffer, 0x2001, 0, 50*time.Millisecond)})
	require.Empty(t, tg.calls, "the apply waits for the mark")
	time.Sleep(100 * time.Millisecond)

	r.tick(ticker)
	assert.Equal(t, []string{"write", "read"}, tg.calls, "the Writes and Reads of the tick")
	msgs := box.Take()
	require.Len(t, msgs, 2, "the messages to the member process")
	done, ok := msgs[0].(toKeysDone)
	require.True(t, ok, "the first message to the member process: %T", msgs[0])
	assert.NoError(t, done.err, "the answer of the apply")
	assert.True(t, done.tx, "the answer of the apply has its TX SA")
	assert.Equal(t, toTxExpired{session: session}, msgs[1], "the second message to the member process")
	require.True(t, r.writeNow, "the root writes the changes of the tick at once")
	r.writeTables()
	assert.Empty(t, entriesOf(t, tg, txDir), "the TX entries after the Write of the tick")
}

// TestMasterKeyForcedMetric checks the master key metrics of the relay. Two master key changes in
// one SA lifetime must delete the relay SA of the first key at once, because the second key takes
// its master key index, and the metric of forced deletes must count it.
func TestMasterKeyForcedMetric(t *testing.T) {
	r, err := NewRouter(Config{Relay: &dpv1.RelayRef{Id: "relay-1"}, Target: dp.New(dropSend{}, aead.GCM{}), Addresses: noAddresses{}})
	require.NoError(t, err)
	now := time.Now()
	_, req, _, ok, _, err := r.keys.offer(7, testVNI, 1400, peerSA(keys.OpOffer, 0x1001, testVNI, time.Hour), now)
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
