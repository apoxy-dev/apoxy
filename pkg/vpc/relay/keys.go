// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/keys"
	pspwire "github.com/apoxy-dev/softpsp/psp"
	p4 "github.com/p4lang/p4runtime/go/p4/v1"

	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/rpc"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// dpLanes is the number of lanes of a port session in the data plane.
const dpLanes = 4

const (
	rxDir = dpv1.PspSaDirection_PSP_SA_DIRECTION_RX
	txDir = dpv1.PspSaDirection_PSP_SA_DIRECTION_TX
)

// keyOp is the op of a keys message from A.
type keyOp uint8

const (
	// opOffer makes the relay SAs of a port and applies the SAs of the agent: the change to PSP
	// mode.
	opOffer keyOp = iota + 1
	// opApply applies a key change of the agent in PSP mode.
	opApply
	// opRevoke deletes all keys of a port, at a PSP path loss.
	opRevoke
	// opClose deletes all keys of a port at its end.
	opClose
	// opRefused gives new relay SAs for the SPIs that a peer relay refused.
	opRefused
)

// noSource is the source check of the receive SAs of the engine. The data plane checks the sources
// with the source entries, and the engine sees no packet.
func noSource(netip.Addr) bool { return false }

// portKeys is the key state of one port session: an access port, or a trunk port. The session
// of a trunk port is the number of its mesh session to the peer relay.
type portKeys struct {
	rx      *keys.Peer // Nil on a trunk port before its first offer.
	tx      *keys.TxPeer
	session uint64
	// told has the SPI of the last relay SA of each lane that the process of the port got, or 0.
	// That process is the connection process of an access port, or the member process of a trunk
	// port. A tick sends a rekey notice only for an SA that is not in told.
	told [keys.MaxLanes]uint32
}

// keyEngine holds the keys of all access and trunk ports. One softpsp receiver makes the relay
// SAs of all ports, so that two ports never get the same SPI. One sender holds the transmit SAs
// that the agents and the peer relays gave. The engine is the only source of the keys entries
// that the data plane must have: each tick writes the changes that make the data plane the same
// as the engine. An RX entry gets the expiry of its SA as its end time when it is inserted.
type keyEngine struct {
	t     dp.Target
	store *engine.KeyStore
	recv  *keys.Receiver
	send  *keys.Sender
	ports map[uint64]*portKeys
}

// newKeyEngine returns a key engine on t whose master key changes at the age masterLife. Zero means
// keys.DefaultMasterLifetime.
func newKeyEngine(t dp.Target, masterLife time.Duration) (*keyEngine, error) {
	store, err := engine.NewKeyStore(engine.KeyStoreConfig{})
	if err != nil {
		return nil, err
	}
	recv, err := keys.NewReceiver(store, keys.ReceiverConfig{Version: pspwire.AESGCM128, MasterLifetime: masterLife})
	if err != nil {
		return nil, err
	}
	send, err := keys.NewSender(maxUDP - pspwire.Overhead)
	if err != nil {
		return nil, err
	}
	return &keyEngine{t: t, store: store, recv: recv, send: send, ports: map[uint64]*portKeys{}}, nil
}

// maxUDP is the largest UDP payload of a sealed packet to an agent.
const maxUDP = 1452

// keyID is the identity of a keys entry: all fields of the entry except the key, the end time
// and the counts. Two entries with the same keyID are the same entry.
type keyID struct {
	dir           dpv1.PspSaDirection
	spi           uint32
	port, session uint64
	lane          uint32
}

func idOf(se *dpv1.PspSaEntry) keyID {
	return keyID{se.GetDirection(), se.GetSpi(), se.GetPort(), se.GetSession(), se.GetLane()}
}

// entry returns a keys entry with only the fields of id, with no key and no end time. A DELETE
// needs only these fields.
func (id keyID) entry() *dpv1.PspSaEntry {
	return &dpv1.PspSaEntry{Direction: id.dir, Spi: id.spi, Port: id.port, Session: id.session, Lane: id.lane}
}

// want adds to w the keys entries that the data plane must have for port: an RX entry with its
// key and end time for each relay SA, and a TX entry with its key for each SA of the agent or
// the peer relay on lanes 0 to 3. It returns the relay SAs of port.
func (k *keyEngine) want(w map[keyID]*dpv1.PspSaEntry, port uint64) []keys.PeerSA {
	pk := k.ports[port]
	if pk == nil {
		return nil
	}
	var sas []keys.PeerSA
	if pk.rx != nil {
		sas = pk.rx.SAs()
	}
	for _, sa := range sas {
		id := keyID{rxDir, sa.SPI, port, pk.session, uint32(sa.Lane)}
		se := id.entry()
		se.Key, _ = k.store.Key(sa.SPI)
		se.EndUnixNano = sa.Expires.UnixNano()
		w[id] = se
	}
	for lane := range dpLanes {
		if sa := pk.tx.SA(lane); sa != nil {
			id := keyID{txDir, sa.SPI(), port, pk.session, uint32(lane)}
			se := id.entry()
			se.Key = sa.Key()
			w[id] = se
		}
	}
	return sas
}

// compare returns the changes that make the entries of the data plane (have) the same as the
// entries that the engine wants (want): a DELETE for each extra entry and an INSERT for each
// missing one. The root writes the groups of a tick in one Write, and each group alone when that
// Write fails. Each RX change is a group of its own, so that a refused RX change does not stop
// the others. The TX changes of one port session are one group, so that its lanes change to the
// new SAs together. The DELETEs come first in a group, because the data plane refuses a TX INSERT
// while the lane of the port session has a TX entry.
func compare(want, have map[keyID]*dpv1.PspSaEntry) ([]batch, error) {
	var out []batch
	txs := map[[2]uint64]int{} // The index in out of the TX group of each port session.
	add := func(typ p4.Update_Type, se *dpv1.PspSaEntry) error {
		var b batch
		if err := b.keys(typ, se); err != nil {
			return err
		}
		if se.GetDirection() == rxDir {
			out = append(out, b)
			return nil
		}
		ps := [2]uint64{se.GetPort(), se.GetSession()}
		i, ok := txs[ps]
		if !ok {
			i, txs[ps] = len(out), len(out)
			out = append(out, nil)
		}
		out[i] = append(out[i], b...)
		return nil
	}
	for id := range have {
		if want[id] == nil {
			if err := add(p4.Update_DELETE, id.entry()); err != nil {
				return nil, err
			}
		}
	}
	for id, se := range want {
		if have[id] == nil {
			if err := add(p4.Update_INSERT, se); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// job runs f, a change of the engine for port, and returns the changes to the keys entries of
// port that f made. It returns them also when f fails, because f can delete keys before it
// fails.
func (k *keyEngine) job(port uint64, f func() error) (batch, error) {
	before, after := map[keyID]*dpv1.PspSaEntry{}, map[keyID]*dpv1.PspSaEntry{}
	k.want(before, port)
	err := f()
	k.want(after, port)
	groups, cerr := compare(after, before)
	if cerr != nil {
		return nil, rpc.Errorf(rpc.Unavailable, "failed to write keys entries: %v", cerr)
	}
	return slices.Concat(groups...), err
}

// offer makes new relay SAs for port and applies the agent SAs in tx. It first deletes the old
// keys of port, so the batch has their deletes also when offer fails. When tx has no agent SA for
// lane 0, offer keeps no keys for port and returns false. Call undo when the Write of the batch
// fails: it deletes the new keys again.
func (k *keyEngine) offer(port uint64, vni uint32, mtu int, tx keys.Request, now time.Time) (batch, keys.Request, []uint32, bool, func(), error) {
	pk := &portKeys{tx: k.send.NewPeer(), session: accessSession}
	var req keys.Request
	var refused []uint32
	b, err := k.job(port, func() (err error) {
		k.drop(port)
		if pk.rx, err = k.recv.NewPeer(keys.PeerConfig{VNI: vni, MTU: mtu, Lanes: 1, Sources: noSource}); err != nil {
			return rpc.Errorf(rpc.Unavailable, "relay SAs: %v", err)
		}
		if req, err = pk.rx.Offer(now); err != nil {
			return rpc.Errorf(rpc.Unavailable, "relay SAs: %v", err)
		}
		if refused, err = pk.tx.Apply(tx, now); err != nil {
			return rpc.Errorf(rpc.InvalidArgument, "%v", err)
		}
		if pk.tx.SA(0) != nil {
			k.ports[port] = pk
		}
		return nil
	})
	undo := func() {
		pk.revoke()
		if k.ports[port] == pk {
			delete(k.ports, port)
		}
	}
	if err != nil || k.ports[port] != pk {
		undo()
		return b, keys.Request{}, refused, false, nil, err
	}
	return b, req, refused, true, undo, nil
}

// apply applies a key change of the agent of port in PSP mode, and returns the changes of the TX
// entries.
func (k *keyEngine) apply(port uint64, tx keys.Request, now time.Time) (batch, []uint32, error) {
	pk := k.ports[port]
	if pk == nil {
		return nil, nil, rpc.Errorf(rpc.FailedPrecondition, "connection has no keys")
	}
	var refused []uint32
	b, err := k.job(port, func() (err error) {
		if refused, err = pk.tx.Apply(tx, now); err != nil {
			return rpc.Errorf(rpc.InvalidArgument, "%v", err)
		}
		return nil
	})
	return b, refused, err
}

// trunkPort returns the keys of a trunk port for a mesh session. It first deletes the keys that
// the port has for another mesh session.
func (k *keyEngine) trunkPort(port, session uint64) *portKeys {
	if pk := k.ports[port]; pk != nil && pk.session == session {
		return pk
	}
	k.drop(port)
	pk := &portKeys{tx: k.send.NewPeer(), session: session}
	k.ports[port] = pk
	return pk
}

// trunkOffer makes new relay SAs for a trunk port and returns the changes to the keys entries.
// The SAs of an earlier offer in the same mesh session stay for at most 1/4 of the SA lifetime,
// so that the packets that the peer relay sent with them still open.
func (k *keyEngine) trunkOffer(port, session uint64, now time.Time) (batch, keys.Request, error) {
	var req keys.Request
	b, err := k.job(port, func() (err error) {
		pk := k.trunkPort(port, session)
		if pk.rx == nil {
			// The largest inner packet between two relays sets the packet limit of the SA.
			if pk.rx, err = k.recv.NewPeer(keys.PeerConfig{Trunk: true, MTU: trunkMTU, Lanes: trunkLanes}); err != nil {
				return rpc.Errorf(rpc.Unavailable, "relay SAs: %v", err)
			}
		}
		if req, err = pk.rx.Offer(now); err != nil {
			return rpc.Errorf(rpc.Unavailable, "relay SAs: %v", err)
		}
		return nil
	})
	return b, req, err
}

// trunkRefused deletes the relay SAs that the peer relay refused, and makes new SAs for their
// lanes.
func (k *keyEngine) trunkRefused(port, session uint64, spis []uint32, now time.Time) (batch, keys.Request, error) {
	pk := k.ports[port]
	if pk == nil || pk.session != session || pk.rx == nil {
		return nil, keys.Request{}, rpc.Errorf(rpc.FailedPrecondition, "trunk has no keys of the session")
	}
	var req keys.Request
	b, err := k.job(port, func() (err error) {
		if req, err = pk.rx.Refused(spis, now); err != nil {
			return rpc.Errorf(rpc.Unavailable, "relay SAs: %v", err)
		}
		return nil
	})
	return b, req, err
}

// trunkApply applies a key change of the peer relay of a trunk port, and returns the changes to
// the keys entries. It also returns the SPIs that the sender refused because it already holds
// them.
func (k *keyEngine) trunkApply(port, session uint64, tx keys.Request, now time.Time) (batch, []uint32, error) {
	var refused []uint32
	b, err := k.job(port, func() (err error) {
		if refused, err = k.trunkPort(port, session).tx.Apply(tx, now); err != nil {
			return rpc.Errorf(rpc.InvalidArgument, "%v", err)
		}
		return nil
	})
	return b, refused, err
}

// hasTx reports whether port has a TX SA for lane 0.
func (k *keyEngine) hasTx(port uint64) bool {
	pk := k.ports[port]
	return pk != nil && pk.tx.SA(0) != nil
}

// close deletes all keys of port, and returns the deletes of their entries.
func (k *keyEngine) close(port uint64) (batch, error) {
	return k.job(port, func() error {
		k.drop(port)
		return nil
	})
}

// drop deletes all keys of port: the relay SAs end at once, as at a revoke.
func (k *keyEngine) drop(port uint64) {
	if pk := k.ports[port]; pk != nil {
		delete(k.ports, port)
		pk.revoke()
	}
}

// revoke deletes the SAs of pk. It also frees their SPIs in the sender, so that the sender can
// take an SA with one of these SPIs for another port.
func (pk *portKeys) revoke() {
	if pk.rx != nil {
		pk.rx.Revoke()
	}
	var spis []uint32
	for i := range keys.MaxLanes {
		if sa := pk.tx.SA(i); sa != nil {
			spis = append(spis, sa.SPI())
		}
	}
	_, _ = pk.tx.Apply(keys.Request{Op: keys.OpRevoke, SPIs: spis}, time.Time{})
}

// tell records that the process of port got the relay SAs sas, so that a tick does not send
// them again.
func (k *keyEngine) tell(port uint64, sas []keys.SA) {
	if pk := k.ports[port]; pk != nil {
		for _, sa := range sas {
			pk.told[sa.Lane] = sa.SPI
		}
	}
}

// rxValue is the receive counts of the relay SAs of one port. It is immutable.
type rxValue struct {
	sas     []*dpv1.SAStats
	packets uint64 // The sum of the packets of sas.
}

// readKeys returns the keys entries of the data plane, with the counts of the RX entries.
func readKeys(ctx context.Context, t dp.Target) ([]*dpv1.PspSaEntry, error) {
	var out []*dpv1.PspSaEntry
	err := t.Read(ctx, &p4.ReadRequest{Entities: []*p4.Entity{{Entity: &p4.Entity_ExternEntry{ExternEntry: &p4.ExternEntry{
		ExternTypeId: dp.ExternPspSa, ExternId: dp.ExternKeys,
	}}}}}, func(e *p4.Entity) {
		se := &dpv1.PspSaEntry{}
		if e.GetExternEntry().GetEntry().UnmarshalTo(se) == nil {
			out = append(out, se)
		}
	})
	return out, err
}

// keyNotice is a message from a tick to the process of a port session: new relay SAs for a
// rekey, or no SA when the TX SA of lane 0 expired. A tick sends a rekey notice when its Read
// shows the RX entries of the new SAs, and an expiry notice at the first tick at or after the
// expiry.
type keyNotice struct {
	port, session uint64
	req           keys.Request
}

// keyTick is the result of a tick of the key engine.
type keyTick struct {
	expired []keyNotice // The port sessions whose TX SA of lane 0 expired at this tick.
	rekeys  []keyNotice
	events  []batch // The groups of changes that make the data plane entries the same as the engine.
	rx      map[uint64]*rxValue
}

// tick reads the keys entries, then lets the engine rekey and expire SAs at the clock time, also
// when the Read fails. Only after a good Read does it return the changes to the keys entries and
// the rekey notices. A rekey notice comes only when the Read shows the RX entries of the new
// relay SAs, so that the process gives the agent or the peer relay only SAs that the data plane
// can open.
func (k *keyEngine) tick(ctx context.Context, clock func() time.Time) keyTick {
	kt := keyTick{rx: map[uint64]*rxValue{}}
	entries, rerr := readKeys(ctx, k.t)
	now := clock()
	if rerr != nil {
		keyTickFailures.WithLabelValues(tickRead).Inc()
		if ok, unlogged := tickFailures.take(tickRead, now); ok {
			slog.Warn("Failed to read keys entries", "error", rerr, "unlogged", unlogged)
		}
		entries = nil
	}
	have := make(map[keyID]*dpv1.PspSaEntry, len(entries))
	for _, se := range entries {
		have[idOf(se)] = se
		if se.GetDirection() != rxDir {
			continue
		}
		// The engine sees no packet. The highest sequence number that the data plane accepted is the
		// packet count of the SA for the rekey.
		k.store.SetSeq(se.GetSpi(), se.GetSeq())
		if k.ports[se.GetPort()] == nil {
			continue
		}
		v := kt.rx[se.GetPort()]
		if v == nil {
			v = &rxValue{}
			kt.rx[se.GetPort()] = v
		}
		v.sas = append(v.sas, &dpv1.SAStats{Spi: se.GetSpi(), Packets: se.GetPackets(), Seq: se.GetSeq()})
		v.packets += se.GetPackets()
	}
	if _, err := k.recv.Tick(now); err != nil {
		keyTickFailures.WithLabelValues(tickRekey).Inc()
		if ok, unlogged := tickFailures.take(tickRekey, now); ok {
			slog.Warn("Failed to rekey relay SAs", "error", err, "unlogged", unlogged)
		}
	}
	var lane0 []uint64
	for port, pk := range k.ports {
		if pk.tx.SA(0) != nil {
			lane0 = append(lane0, port)
		}
	}
	k.send.Expire(now)
	for _, port := range lane0 {
		if pk := k.ports[port]; pk.tx.SA(0) == nil {
			kt.expired = append(kt.expired, keyNotice{port: port, session: pk.session})
		}
	}
	if rerr != nil {
		return kt
	}
	want := map[keyID]*dpv1.PspSaEntry{}
	for port, pk := range k.ports {
		var sas []keys.SA
		for _, sa := range k.want(want, port) {
			id := keyID{rxDir, sa.SPI, port, pk.session, uint32(sa.Lane)}
			if !sa.Current || pk.told[sa.Lane] == sa.SPI || have[id] == nil {
				continue
			}
			sas = append(sas, keys.SA{SPI: sa.SPI, Key: want[id].GetKey(), VNI: sa.VNI, ExpiresIn: sa.Expires.Sub(now), Lane: sa.Lane})
			pk.told[sa.Lane] = sa.SPI
		}
		if len(sas) > 0 {
			kt.rekeys = append(kt.rekeys, keyNotice{port: port, session: pk.session, req: keys.Request{Op: keys.OpRekey, SAs: sas}})
		}
	}
	var err error
	if kt.events, err = compare(want, have); err != nil {
		keyTickFailures.WithLabelValues(tickWrite).Inc()
		if ok, unlogged := tickFailures.take(tickWrite, now); ok {
			slog.Warn("Failed to write keys entries", "error", err, "unlogged", unlogged)
		}
	}
	return kt
}
