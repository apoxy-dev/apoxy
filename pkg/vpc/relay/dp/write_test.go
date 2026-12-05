// SPDX-License-Identifier: AGPL-3.0-only

package dp_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	p4 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/apoxy-dev/softpsp/psp"

	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

func withMetadata(e *p4.TableEntry, md string) *p4.TableEntry {
	e.Metadata = []byte(md)
	return e
}

// readTable returns the entries of a table with the metadata md. Table 0 is all tables, and an
// empty md is all metadata.
func readTable(t *testing.T, tg dp.Target, table uint32, md string) []*p4.TableEntry {
	t.Helper()
	var got []*p4.TableEntry
	req := &p4.ReadRequest{Entities: []*p4.Entity{{Entity: &p4.Entity_TableEntry{TableEntry: &p4.TableEntry{TableId: table, Metadata: []byte(md)}}}}}
	require.NoError(t, tg.Read(t.Context(), req, func(e *p4.Entity) { got = append(got, e.GetTableEntry()) }))
	return got
}

func TestWrite(t *testing.T) {
	md, md2 := "p/50/1", "p/50/2" // A MODIFY gives the entry md2.
	port50 := withMetadata(access(50, netip.MustParseAddrPort("192.0.2.50:4000"), 50, 0), md)
	port50b := withMetadata(access(50, netip.MustParseAddrPort("192.0.2.51:4001"), 51, 0), md2)
	ctx50 := withMetadata(context_(50, 1, 0, "uid-c/1", 300, 50), md)
	ctx50b := withMetadata(context_(50, 1, 0, "uid-c/1", 301, 51), md2)
	ctx50d := withMetadata(context_(50, 1, 0, "uid-d/1", 302, 52), md2) // Another VPC.
	// The four fields of each forwarding action are different, so two fields in the wrong place show.
	route50 := withMetadata(route("uid-c/1", "2001:db8::/64", 50, 51, 2, 52), md)
	route50b := withMetadata(route("uid-c/1", "2001:db8::/64", 3, 33, 1, 31), md2)
	route50v4 := withMetadata(route("uid-c/1", "10.50.0.0/16", 50, 53, 3, 54), md)
	route50v4to1 := withMetadata(route("uid-c/1", "10.50.0.0/16", 1, 31, 2, 32), md2)
	route50v4sub := withMetadata(route("uid-c/1", "10.50.1.0/24", 3, 57, 2, 58), md)
	route51v4 := withMetadata(route("uid-c/1", "10.51.0.0/16", 2, 55, 1, 56), md)
	routeE := withMetadata(route("uid-e/1", "10.60.0.0/16", 2, 61, 1, 62), md) // The only route of uid-e/1.
	routeF := withMetadata(route("uid-f/1", "10.60.0.0/16", 3, 63, 2, 64), md)
	src50v4 := withMetadata(source(50, 1, 0, "100.64.50.0/24", dp.NoAction{}), md)
	src50v4b := withMetadata(source(50, 1, 0, "100.64.50.0/24", dp.DropAction{Reason: 31}), md2)
	src50v4host := withMetadata(source(50, 1, 0, "100.64.50.7/32", dp.DropAction{Reason: 31}), md)
	src51v4 := withMetadata(source(50, 1, 0, "100.64.51.0/24", dp.NoAction{}), md)
	src50v6 := withMetadata(source(50, 1, 0, "2001:db8:50::/48", dp.DropAction{Reason: 31}), md)
	src50v6b := withMetadata(source(50, 1, 0, "2001:db8:50::/48", dp.NoAction{}), md2)
	dropRoute := func(reason uint8) *p4.TableEntry {
		return withMetadata(dp.RouteKey{VPC: "uid-c/1", Dst: pfx("2001:db8:1::/64")}.Entry(dp.DropAction{Reason: reason}), md)
	}
	pa50 := accessPort(50, netip.MustParseAddrPort("192.0.2.50:4000"), 50, 0)
	out50 := withMetadata(dp.OutPortsKey{Port: 50}.Entry(outPort(pa50)), md)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name      string
		ctx       context.Context
		atomicity p4.WriteRequest_Atomicity
		before    []*p4.Update // A Write before the test Write, which must pass.
		updates   []*p4.Update
		err       codes.Code       // The code of the call.
		details   []codes.Code     // The code of each update.
		read      []*p4.TableEntry // The table entries after the Writes, other than those of base.
	}{
		{
			name:    "a batch applies at one commit, and a Read gives back the VPC name",
			updates: []*p4.Update{insert(port50), insert(ctx50), insert(route50)},
			read:    []*p4.TableEntry{port50, ctx50, route50},
		},
		{
			name:    "a Read gives back IPv4 and IPv6 routes and sources",
			updates: []*p4.Update{insert(port50), insert(ctx50), insert(route50), insert(route50v4), insert(src50v4), insert(src50v6)},
			read:    []*p4.TableEntry{port50, ctx50, route50, route50v4, src50v4, src50v6},
		},
		{
			name:    "a Read gives back a route MODIFY",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50), insert(route50v4)},
			updates: []*p4.Update{modify(route50v4to1)},
			read:    []*p4.TableEntry{port50, ctx50, route50, route50v4to1},
		},
		{
			name:    "a Read gives no route after its DELETE",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50), insert(route50v4)},
			updates: []*p4.Update{remove(route50v4)},
			read:    []*p4.TableEntry{port50, ctx50, route50},
		},
		{
			name:    "a Read gives no route after a DELETE of the last route of the VPC",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4)},
			updates: []*p4.Update{remove(route50v4)},
			read:    []*p4.TableEntry{port50, ctx50},
		},
		{
			name:    "a Read gives no source after its DELETE",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(src50v4), insert(src50v6)},
			updates: []*p4.Update{remove(src50v4)},
			read:    []*p4.TableEntry{port50, ctx50, src50v6},
		},
		{
			name:    "a Read gives back a DELETE and an INSERT of a prefix in one Write",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4)},
			updates: []*p4.Update{remove(route50v4), insert(route50v4to1)},
			read:    []*p4.TableEntry{port50, ctx50, route50v4to1},
		},
		{
			// uid-e/1 has no context, so the DELETE frees its VPC number, and the INSERT can take it.
			name:    "a Write that frees a VPC number and takes a VPC number",
			before:  []*p4.Update{insert(routeE)},
			updates: []*p4.Update{remove(routeE), insert(routeF)},
			read:    []*p4.TableEntry{routeF},
		},
		{
			name:    "a Read gives back an IPv6 route MODIFY",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50), insert(route50v4)},
			updates: []*p4.Update{modify(route50b)},
			read:    []*p4.TableEntry{port50, ctx50, route50b, route50v4},
		},
		{
			name:    "a Read gives back an IPv4 and an IPv6 source MODIFY",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(src50v4), insert(src50v6)},
			updates: []*p4.Update{modify(src50v4b), modify(src50v6b)},
			read:    []*p4.TableEntry{port50, ctx50, src50v4b, src50v6b},
		},
		{
			name:    "a Read gives no source after a DELETE of the last source of the port session",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(src50v6)},
			updates: []*p4.Update{remove(src50v6)},
			read:    []*p4.TableEntry{port50, ctx50},
		},
		{
			name:    "two INSERTs into a route table with entries",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4), insert(route50)},
			updates: []*p4.Update{insert(route51v4), insert(route50v4sub)},
			read:    []*p4.TableEntry{port50, ctx50, route50v4, route50, route51v4, route50v4sub},
		},
		{
			name:    "two INSERTs into a source table with entries",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(src50v4), insert(src50v6)},
			updates: []*p4.Update{insert(src51v4), insert(src50v4host)},
			read:    []*p4.TableEntry{port50, ctx50, src50v4, src50v6, src51v4, src50v4host},
		},
		{
			name:    "two MODIFYs in a route table with entries",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4), insert(route51v4), insert(route50)},
			updates: []*p4.Update{modify(route50v4to1), modify(route50b)},
			read:    []*p4.TableEntry{port50, ctx50, route50v4to1, route51v4, route50b},
		},
		{
			name:    "an INSERT and a DELETE of a prefix in one Write",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4)},
			updates: []*p4.Update{insert(route51v4), remove(route51v4)},
			read:    []*p4.TableEntry{port50, ctx50, route50v4},
		},
		{
			name:    "a MODIFY and a DELETE of a prefix in one Write",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4), insert(route51v4)},
			updates: []*p4.Update{modify(route50v4to1), remove(route50v4to1)},
			read:    []*p4.TableEntry{port50, ctx50, route51v4},
		},
		{
			name:    "a source INSERT and DELETE in one Write",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(src50v4)},
			updates: []*p4.Update{insert(src51v4), remove(src51v4), modify(src50v4b)},
			read:    []*p4.TableEntry{port50, ctx50, src50v4b},
		},
		{
			name:    "a route DELETE and an INSERT of another prefix in one Write",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4), insert(route51v4)},
			updates: []*p4.Update{remove(route50v4), insert(route50v4sub)},
			read:    []*p4.TableEntry{port50, ctx50, route51v4, route50v4sub},
		},
		{
			name:    "two route DELETEs and two INSERTs of other prefixes in one Write",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(route50v4), insert(route51v4)},
			updates: []*p4.Update{remove(route50v4), insert(route50v4sub), remove(route51v4), insert(route50)},
			read:    []*p4.TableEntry{port50, ctx50, route50v4sub, route50},
		},
		{
			name:    "a source DELETE and an INSERT of another prefix in one Write",
			before:  []*p4.Update{insert(port50), insert(ctx50), insert(src50v4), insert(src50v6)},
			updates: []*p4.Update{remove(src50v4), insert(src50v4host)},
			read:    []*p4.TableEntry{port50, ctx50, src50v6, src50v4host},
		},
		{
			name:    "a Read gives back a ports and a classify MODIFY",
			before:  []*p4.Update{insert(port50), insert(ctx50)},
			updates: []*p4.Update{modify(port50b), modify(ctx50b)},
			read:    []*p4.TableEntry{port50b, ctx50b},
		},
		{
			name:    "a Read gives back the ports and the out_ports entry of a port",
			updates: []*p4.Update{insert(port50), insert(out50)},
			read:    []*p4.TableEntry{port50, out50},
		},
		{
			name:    "an out_port meter index out of range applies nothing, also not the ports entry",
			updates: []*p4.Update{insert(port50), insert(dp.OutPortsKey{Port: 50}.Entry(dp.OutPortAction{Session: 1, MeterIndex: 1 << 16}))},
			err:     codes.Unknown,
			details: []codes.Code{codes.Aborted, codes.OutOfRange},
		},
		{
			name:    "a drop_out action with reason 32 is out of range",
			updates: []*p4.Update{insert(port50), insert(dp.OutPortsKey{Port: 50}.Entry(dp.DropOutAction{Reason: 32}))},
			err:     codes.Unknown,
			details: []codes.Code{codes.Aborted, codes.OutOfRange},
		},
		{
			name:    "the out_ports table refuses port",
			updates: []*p4.Update{insert(dp.OutPortsKey{Port: 50}.Entry(pa50))},
			err:     codes.Unknown,
			details: []codes.Code{codes.InvalidArgument},
		},
		{
			name:    "a Read gives back a classify MODIFY to another VPC",
			before:  []*p4.Update{insert(port50), insert(ctx50)},
			updates: []*p4.Update{modify(ctx50d)},
			read:    []*p4.TableEntry{port50, ctx50d},
		},
		{
			name:    "an error in the middle of a batch",
			updates: []*p4.Update{insert(port50), insert(access(1, addrA1, 7, 0)), insert(ctx50)},
			err:     codes.Unknown,
			details: []codes.Code{codes.Aborted, codes.AlreadyExists, codes.Aborted},
		},
		{
			name:    "a Read gives no ports and classify entries after their DELETE",
			before:  []*p4.Update{insert(port50), insert(ctx50)},
			updates: []*p4.Update{remove(ctx50), remove(port50)},
		},
		{
			name:    "an error stops the whole batch",
			updates: []*p4.Update{insert(port50), insert(ctx50), insert(access(1, addrA1, 7, 0))},
			err:     codes.Unknown,
			details: []codes.Code{codes.Aborted, codes.Aborted, codes.AlreadyExists},
		},
		{
			name:    "MODIFY of an entry that is not there",
			updates: []*p4.Update{insert(port50), modify(access(77, addrA1, 7, 0))},
			err:     codes.Unknown,
			details: []codes.Code{codes.Aborted, codes.NotFound},
		},
		{
			name: "DELETE of a route that is not there",
			updates: []*p4.Update{
				insert(port50), insert(ctx50),
				remove(route("uid-c/1", "2001:db8::/64", 50, 50, 50, 50)),
			},
			err:     codes.Unknown,
			details: []codes.Code{codes.Aborted, codes.Aborted, codes.NotFound},
		},
		{
			name:    "a key is never changed in place",
			updates: []*p4.Update{keys(p4.Update_MODIFY, &dpv1.PspSaEntry{Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spiA1In, Key: key(spiA2In), Port: 7, Session: 9, Lane: 1})},
			err:     codes.Unknown,
			details: []codes.Code{codes.InvalidArgument},
		},
		{
			name:    "one TX entry for each lane",
			updates: []*p4.Update{tx(0x777, 1, 1, 0)},
			err:     codes.Unknown,
			details: []codes.Code{codes.AlreadyExists},
		},
		{
			name:    "an action that the table does not have",
			updates: []*p4.Update{insert(dp.ClassifyKey{Port: 50, Session: 1}.Entry(dp.ForwardAction{Port: 1}))},
			err:     codes.Unknown,
			details: []codes.Code{codes.InvalidArgument},
		},
		{
			name:    "a cell out of range",
			updates: []*p4.Update{insert(context_(50, 1, 0, vpcA, vniA, 1<<20))},
			err:     codes.Unknown,
			details: []codes.Code{codes.OutOfRange},
		},
		{
			name:    "a drop action with reason 31",
			updates: []*p4.Update{insert(port50), insert(ctx50), insert(dropRoute(31))},
			read:    []*p4.TableEntry{port50, ctx50, dropRoute(31)},
		},
		{
			name:    "a drop action with reason 32 is out of range",
			updates: []*p4.Update{insert(port50), insert(ctx50), insert(dropRoute(32))},
			err:     codes.Unknown,
			details: []codes.Code{codes.Aborted, codes.Aborted, codes.OutOfRange},
		},
		{
			name:    "a meter needs cir = pir",
			updates: []*p4.Update{meterUpdate(dp.MeterPort, 1, &p4.MeterConfig{Cir: 1, Cburst: 10, Pir: 2, Pburst: 10})},
			err:     codes.Unknown,
			details: []codes.Code{codes.InvalidArgument},
		},
		{
			name:      "only DATAPLANE_ATOMIC",
			atomicity: p4.WriteRequest_ROLLBACK_ON_ERROR,
			updates:   []*p4.Update{insert(port50)},
			err:       codes.InvalidArgument,
		},
		{
			name:    "a canceled call has no update errors",
			ctx:     canceled,
			updates: []*p4.Update{insert(port50)},
			err:     codes.Canceled,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t)
			if tc.before != nil {
				require.NoError(t, write(t.Context(), r, tc.before...))
			}
			ctx := tc.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			atomicity := tc.atomicity
			if atomicity == 0 {
				atomicity = p4.WriteRequest_DATAPLANE_ATOMIC
			}
			err := r.Write(ctx, &p4.WriteRequest{Atomicity: atomicity, Updates: tc.updates})
			if tc.err == codes.OK {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				st := status.Convert(err)
				assert.Equal(t, tc.err, st.Code())
				var got []codes.Code
				for _, d := range st.Details() {
					got = append(got, codes.Code(d.(*p4.Error).GetCanonicalCode()))
				}
				assert.Equal(t, tc.details, got)
			}
			// All tables, with no filter: the entries of base stay as they are. No case changes the
			// keys or the meters.
			assertEntries(t, append(baseTables(), tc.read...), readTable(t, r, 0, ""))
			assert.ElementsMatch(t, baseKeys(t), readKeys(t, r), "the keys entries")
			assert.Empty(t, readMeters(t, r), "the meter configs")
		})
	}
}

// TestFinalCount deletes the entries that count into a cell, reads the cell and sets it to 0.
func TestFinalCount(t *testing.T) {
	r := newRelay(t)
	for seq := uint32(1); seq <= 2; seq++ {
		r.receive(addrA1, seal(spiA1In, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)))
	}
	require.NoError(t, write(t.Context(), r, remove(dp.PortsKey{Port: 1}.Entry(nil)), remove(dp.OutPortsKey{Port: 1}.Entry(nil)), remove(dp.ClassifyKey{Port: 1, Session: 1}.Entry(nil))))
	r.receive(addrA1, seal(spiA1In, vniA, 3, ipv4("100.64.1.5", "100.64.2.5", 100)))

	cell := &p4.CounterEntry{CounterId: dp.CounterCells, Index: &p4.Index{Index: 2}}
	var got *p4.CounterData
	require.NoError(t, r.Read(t.Context(), &p4.ReadRequest{Entities: []*p4.Entity{{Entity: &p4.Entity_CounterEntry{CounterEntry: cell}}}},
		func(e *p4.Entity) { got = e.GetCounterEntry().GetData() }))
	assert.Equal(t, int64(2), got.GetPacketCount())
	assert.Equal(t, int64(200), got.GetByteCount())
	assert.Equal(t, map[int64]int64{int64(dp.ReasonOldSession): 1}, counts(t, r, dp.CounterDrops))

	reset := &p4.CounterEntry{CounterId: dp.CounterCells, Index: &p4.Index{Index: 2}, Data: &p4.CounterData{}}
	require.NoError(t, write(t.Context(), r, &p4.Update{Type: p4.Update_MODIFY, Entity: &p4.Entity{Entity: &p4.Entity_CounterEntry{CounterEntry: reset}}}))
	assert.NotContains(t, counts(t, r, dp.CounterCells), int64(2))
}

// readBack reads the entity e with e as the filter.
func readBack(t *testing.T, tg dp.Target, e *p4.Entity) []*p4.Entity {
	t.Helper()
	var got []*p4.Entity
	require.NoError(t, tg.Read(t.Context(), &p4.ReadRequest{Entities: []*p4.Entity{e}}, func(e *p4.Entity) { got = append(got, e) }))
	return got
}

// sameEntity tells if two entities are equal. A keys entry compares as its PspSaEntry.
func sameEntity(t *testing.T, want, got *p4.Entity) bool {
	t.Helper()
	if w := want.GetExternEntry(); w != nil {
		a, b := &dpv1.PspSaEntry{}, &dpv1.PspSaEntry{}
		require.NoError(t, w.GetEntry().UnmarshalTo(a))
		if got.GetExternEntry() == nil {
			return false
		}
		require.NoError(t, got.GetExternEntry().GetEntry().UnmarshalTo(b))
		return proto.Equal(a, b)
	}
	return proto.Equal(want, got)
}

func counterEntity(id uint32, index, packets, bytes int64) *p4.Entity {
	return &p4.Entity{Entity: &p4.Entity_CounterEntry{CounterEntry: &p4.CounterEntry{
		CounterId: id, Index: &p4.Index{Index: index}, Data: &p4.CounterData{PacketCount: packets, ByteCount: bytes},
	}}}
}

// baseTables returns the table entries of base.
func baseTables() []*p4.TableEntry {
	var out []*p4.TableEntry
	for _, u := range base() {
		if e := u.GetEntity().GetTableEntry(); e != nil {
			out = append(out, e)
		}
	}
	return out
}

// assertEntries checks that got has the entries of want and no other entries.
func assertEntries(t *testing.T, want, got []*p4.TableEntry) {
	t.Helper()
	assert.Len(t, got, len(want))
	for _, w := range want {
		assert.True(t, slices.ContainsFunc(got, func(e *p4.TableEntry) bool { return proto.Equal(w, e) }), "entry %v", w)
	}
}

// keyEntry is a keys entry as a Read gives it.
type keyEntry struct {
	dir           dpv1.PspSaDirection
	spi           uint32
	port, session uint64
	lane          uint32
	packets       uint64
	seq           uint32
}

// readKeys returns all keys entries of tg, and checks that no key comes back.
func readKeys(t *testing.T, tg dp.Target) []keyEntry {
	t.Helper()
	var got []keyEntry
	all := &p4.Entity{Entity: &p4.Entity_ExternEntry{ExternEntry: &p4.ExternEntry{ExternTypeId: dp.ExternPspSa, ExternId: dp.ExternKeys}}}
	for _, e := range readBack(t, tg, all) {
		x := &dpv1.PspSaEntry{}
		require.NoError(t, e.GetExternEntry().GetEntry().UnmarshalTo(x))
		assert.Empty(t, x.GetKey(), "SPI %#x has no key in a Read", x.GetSpi())
		got = append(got, keyEntry{x.GetDirection(), x.GetSpi(), x.GetPort(), x.GetSession(), x.GetLane(), x.GetPackets(), x.GetSeq()})
	}
	return got
}

// baseKeys returns the keys entries of base, as a Read gives them before the first packet.
func baseKeys(t *testing.T) []keyEntry {
	t.Helper()
	var out []keyEntry
	for _, u := range base() {
		if x := u.GetEntity().GetExternEntry(); x != nil {
			e := &dpv1.PspSaEntry{}
			require.NoError(t, x.GetEntry().UnmarshalTo(e))
			out = append(out, keyEntry{dir: e.GetDirection(), spi: e.GetSpi(), port: e.GetPort(), session: e.GetSession(), lane: e.GetLane()})
		}
	}
	return out
}

// readMeters returns the meter indices of tg that have a config.
func readMeters(t *testing.T, tg dp.Target) []*p4.MeterEntry {
	t.Helper()
	var out []*p4.MeterEntry
	for _, e := range readBack(t, tg, &p4.Entity{Entity: &p4.Entity_MeterEntry{MeterEntry: &p4.MeterEntry{}}}) {
		out = append(out, e.GetMeterEntry())
	}
	return out
}

// TestFailedWrite checks that a Write with a failed update changes nothing: a Read gives back all
// table entries, all keys with their replay windows, the meter configs and the counters as they
// were, and the packets go as before. Packet 1 of A1 to A2 goes before the Write, then packet 2 and
// a replay of packet 1.
func TestFailedWrite(t *testing.T) {
	bad := remove(route("uid-x/1", "10.0.0.0/8", 1, 1, 1, 1)) // No such route.
	rxA1 := &dpv1.PspSaEntry{Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spiA1In}
	txA2 := &dpv1.PspSaEntry{Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_TX, Spi: spiA2Out, Port: 2, Session: 1}
	onePacket := &p4.MeterConfig{Cir: 1, Cburst: 200, Pir: 1, Pburst: 200} // 140 bytes go, the next 140 do not.
	zeroCell := &p4.Update{Type: p4.Update_MODIFY, Entity: counterEntity(dp.CounterCells, 2, 0, 0)}
	pass := map[int64]int64{int64(dp.ReasonOpen): 1}
	table := func(e *p4.TableEntry) *p4.Entity { return insert(e).GetEntity() }
	routeX := route("uid-x/1", "100.64.2.0/24", 4, 44, 4, 44)
	cases := []struct {
		name  string
		extra []*p4.Update // Before packet 1.
		batch []*p4.Update // The failed Write, before bad.
		want  []*p4.Entity // A Read with each as the filter gives it back after the failed Write.
		gone  []*p4.Entity // A Read with each as the filter gives nothing after the failed Write.
		// The table entries of extra, after those of base.
		tables []*p4.TableEntry
		next   []*p4.Update     // A Write after it, which must pass.
		after  []*p4.TableEntry // The table entries after next, after those of base.
		sent   []uint32         // The PSP sequence numbers of the packets to A2.
		drops  map[int64]int64
	}{
		{
			name:  "a removed RX key comes back with its replay window",
			batch: []*p4.Update{keys(p4.Update_DELETE, rxA1)},
			want: []*p4.Entity{keys(p4.Update_INSERT, &dpv1.PspSaEntry{
				Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spiA1In, Port: 1, Session: 1, Packets: 1, Seq: 1,
			}).GetEntity()},
			sent: []uint32{0, 1}, drops: pass,
		},
		{
			name:  "a removed TX key comes back with its sequence number",
			batch: []*p4.Update{keys(p4.Update_DELETE, txA2)},
			want:  []*p4.Entity{keys(p4.Update_INSERT, txA2).GetEntity()},
			sent:  []uint32{0, 1}, drops: pass,
		},
		{
			name: "removed entries come back",
			batch: []*p4.Update{
				remove(dp.PortsKey{Port: 1}.Entry(nil)), remove(dp.OutPortsKey{Port: 1}.Entry(nil)), remove(dp.ClassifyKey{Port: 1, Session: 1}.Entry(nil)),
				remove(source(1, 1, 0, "100.64.1.0/24", nil)), remove(route(vpcA, "100.64.2.0/24", 2, 32, 2, 32)),
			},
			want: []*p4.Entity{
				table(access(1, addrA1, 7, 4001<<32|4002<<16)), table(dp.OutPortsKey{Port: 1}.Entry(outPort(accessPort(1, addrA1, 7, 4001<<32|4002<<16)))),
				table(context_(1, 1, 0, vpcA, vniA, 1)),
				table(source(1, 1, 0, "100.64.1.0/24", dp.NoAction{})), table(route(vpcA, "100.64.2.0/24", 2, 32, 2, 32)),
			},
			sent: []uint32{0, 1}, drops: pass,
		},
		{
			name:  "a changed VPC of a context",
			batch: []*p4.Update{modify(context_(1, 1, 0, "uid-x/1", vniA, 1)), insert(routeX)},
			want:  []*p4.Entity{table(context_(1, 1, 0, vpcA, vniA, 1))},
			gone:  []*p4.Entity{table(routeX)},
			sent:  []uint32{0, 1}, drops: pass,
		},
		{
			name: "a failed INSERT and MODIFY in a route table with entries",
			batch: []*p4.Update{
				insert(route(vpcA, "100.64.7.0/24", 3, 37, 1, 31)), insert(route(vpcA, "100.64.2.128/25", 3, 33, 1, 31)),
				modify(route(vpcA, "100.64.2.0/24", 3, 33, 3, 33)),
			},
			sent: []uint32{0, 1}, drops: pass,
		},
		{
			name: "a failed INSERT and MODIFY in a source table with entries",
			batch: []*p4.Update{
				insert(source(1, 1, 0, "100.64.11.0/24", dp.NoAction{})), insert(source(1, 1, 0, "100.64.1.128/25", dp.DropAction{Reason: 31})),
				modify(source(1, 1, 0, "100.64.1.0/24", dp.DropAction{Reason: 31})),
			},
			sent: []uint32{0, 1}, drops: pass,
		},
		{
			name:  "a meter keeps its state",
			extra: []*p4.Update{meterUpdate(dp.MeterPort, 1, onePacket)},
			batch: []*p4.Update{meterUpdate(dp.MeterPort, 1, nil)},
			want:  []*p4.Entity{meterUpdate(dp.MeterPort, 1, onePacket).GetEntity()},
			sent:  []uint32{0}, drops: map[int64]int64{int64(dp.ReasonMeter): 1, int64(dp.ReasonOpen): 1},
		},
		{
			name:  "a meter keeps its config",
			extra: []*p4.Update{meterUpdate(dp.MeterPort, 1, onePacket)},
			batch: []*p4.Update{meterUpdate(dp.MeterPort, 1, &p4.MeterConfig{Cir: 1e9, Cburst: 1 << 20, Pir: 1e9, Pburst: 1 << 20})},
			want:  []*p4.Entity{meterUpdate(dp.MeterPort, 1, onePacket).GetEntity()},
			sent:  []uint32{0}, drops: map[int64]int64{int64(dp.ReasonMeter): 1, int64(dp.ReasonOpen): 1},
		},
		{
			name:  "a TX INSERT in a free lane of a port session and in a new port session",
			batch: []*p4.Update{tx(0x2b1, 2, 1, 1), tx(0x2b2, 50, 1, 0)},
			sent:  []uint32{0, 1}, drops: pass,
		},
		{
			name:  "a counter keeps its value",
			batch: []*p4.Update{zeroCell},
			want:  []*p4.Entity{counterEntity(dp.CounterCells, 2, 1, 100)}, // Packet 1, in the receive cell of A1.
			sent:  []uint32{0, 1}, drops: pass,
		},
		{
			name: "the free VPC numbers",
			extra: []*p4.Update{
				insert(route("uid-y/1", "100.64.2.0/24", 99, 1, 99, 1)),
				insert(route("uid-x/1", "10.1.0.0/16", 1, 1, 1, 1)), remove(route("uid-x/1", "10.1.0.0/16", 1, 1, 1, 1)),
			},
			// The batch takes the free number of uid-x/1 and frees the number of uid-y/1.
			batch:  []*p4.Update{insert(route("uid-z/1", "10.2.0.0/16", 1, 1, 1, 1)), remove(route("uid-y/1", "100.64.2.0/24", 99, 1, 99, 1))},
			want:   []*p4.Entity{table(route("uid-y/1", "100.64.2.0/24", 99, 1, 99, 1))},
			gone:   []*p4.Entity{table(route("uid-z/1", "10.2.0.0/16", 1, 1, 1, 1))},
			tables: []*p4.TableEntry{route("uid-y/1", "100.64.2.0/24", 99, 1, 99, 1)},
			// uid-w/1 gets the free number of uid-x/1, not the number of uid-y/1, which has this prefix.
			// The route of uid-y/1 stays as it is.
			next:  []*p4.Update{insert(route("uid-w/1", "100.64.2.0/24", 2, 32, 2, 32))},
			after: []*p4.TableEntry{route("uid-y/1", "100.64.2.0/24", 99, 1, 99, 1), route("uid-w/1", "100.64.2.0/24", 2, 32, 2, 32)},
			sent:  []uint32{0, 1}, drops: pass,
		},
	}
	toA2 := func(seq uint32) []byte { return seal(spiA1In, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)) }
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t, tc.extra...)
			r.receive(addrA1, toA2(1))
			err := write(t.Context(), r, append(tc.batch, bad)...)
			require.Error(t, err)
			st := status.Convert(err)
			assert.Equal(t, codes.Unknown, st.Code())
			// Each update before bad is aborted, and bad is not found.
			var codesOf []codes.Code
			for _, d := range st.Details() {
				codesOf = append(codesOf, codes.Code(d.(*p4.Error).GetCanonicalCode()))
			}
			assert.Equal(t, append(slices.Repeat([]codes.Code{codes.Aborted}, len(tc.batch)), codes.NotFound), codesOf, "the code of each update")
			for _, w := range tc.want {
				got := readBack(t, r, w)
				if assert.Len(t, got, 1, "%v", w) {
					assert.True(t, sameEntity(t, w, got[0]), "want %v, got %v", w, got[0])
				}
			}
			for _, g := range tc.gone {
				assert.Empty(t, readBack(t, r, g), "%v", g)
			}
			assertEntries(t, append(baseTables(), tc.tables...), readTable(t, r, 0, ""))
			// Packet 1 is the only packet before the failed Write.
			wantKeys := baseKeys(t)
			for i, k := range wantKeys {
				if k.dir == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX && k.spi == spiA1In {
					wantKeys[i].packets, wantKeys[i].seq = 1, 1
				}
			}
			assert.ElementsMatch(t, wantKeys, readKeys(t, r), "the keys entries")
			if tc.next != nil {
				require.NoError(t, write(t.Context(), r, tc.next...))
				assertEntries(t, append(baseTables(), tc.after...), readTable(t, r, 0, ""))
			}
			r.receive(addrA1, toA2(2))
			r.receive(addrA1, toA2(1))
			var seqs []uint32
			for _, s := range r.sent {
				h, err := psp.ParseTrunkHeader(s.b)
				require.NoError(t, err)
				assert.Equal(t, addrA2, s.to)
				assert.Equal(t, uint32(spiA2Out), h.SPI)
				seqs = append(seqs, h.Seq)
			}
			assert.Equal(t, tc.sent, seqs, "the sequence numbers to A2")
			assert.Equal(t, tc.drops, counts(t, r, dp.CounterDrops))
		})
	}
}

// TestMeterRead writes meter configs and reads them back with Read: each meter index by itself,
// and all configured indices. An index has the last config, or no config after a MODIFY with no
// config. A Write of one index does not change the other indices.
func TestMeterRead(t *testing.T) {
	cfg := func(rate, burst int64) *p4.MeterConfig {
		return &p4.MeterConfig{Cir: rate, Cburst: burst, Pir: rate, Pburst: burst}
	}
	type mk struct{ id, index uint32 }
	port, lane, punt, port51 := mk{dp.MeterPort, 50}, mk{dp.MeterLane, 50}, mk{dp.MeterPunt, 50}, mk{dp.MeterPort, 51}
	set := func(k mk, c *p4.MeterConfig) *p4.Update { return meterUpdate(k.id, k.index, c) }
	cases := []struct {
		name   string
		writes [][]*p4.Update         // Each Write must pass.
		want   map[mk]*p4.MeterConfig // A nil config: the index has no config.
	}{
		{name: "a port meter", writes: [][]*p4.Update{{set(port, cfg(1e6, 1<<16))}}, want: map[mk]*p4.MeterConfig{port: cfg(1e6, 1<<16)}},
		{name: "a lane meter", writes: [][]*p4.Update{{set(lane, cfg(2e6, 1<<17))}}, want: map[mk]*p4.MeterConfig{lane: cfg(2e6, 1<<17)}},
		{name: "a punt meter", writes: [][]*p4.Update{{set(punt, cfg(3e6, 1<<18))}}, want: map[mk]*p4.MeterConfig{punt: cfg(3e6, 1<<18)}},
		{name: "a new config", writes: [][]*p4.Update{
			{set(port, cfg(1e6, 1<<16))}, {set(port, cfg(5e6, 1<<20))},
		}, want: map[mk]*p4.MeterConfig{port: cfg(5e6, 1<<20)}},
		{name: "two configs of an index in one Write", writes: [][]*p4.Update{
			{set(port, cfg(1e6, 1<<16)), set(port, cfg(5e6, 1<<20))},
		}, want: map[mk]*p4.MeterConfig{port: cfg(5e6, 1<<20)}},
		{name: "no config after a config", writes: [][]*p4.Update{
			{set(port, cfg(1e6, 1<<16))}, {set(port, nil)},
		}, want: map[mk]*p4.MeterConfig{port: nil}},
		{name: "a MODIFY with no config of an index with no config", writes: [][]*p4.Update{{set(port, nil)}}, want: map[mk]*p4.MeterConfig{port: nil}},
		{name: "no Write", want: map[mk]*p4.MeterConfig{port: nil}},
		{name: "four indices, then a change of one and no config for one", writes: [][]*p4.Update{
			{set(port, cfg(1e6, 1<<16)), set(lane, cfg(2e6, 1<<17)), set(punt, cfg(3e6, 1<<18)), set(port51, cfg(4e6, 1<<19))},
			{set(port, cfg(5e6, 1<<20)), set(lane, nil)},
		}, want: map[mk]*p4.MeterConfig{port: cfg(5e6, 1<<20), lane: nil, punt: cfg(3e6, 1<<18), port51: cfg(4e6, 1<<19)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t)
			for _, w := range tc.writes {
				require.NoError(t, write(t.Context(), r, w...))
			}
			configured := map[mk]*p4.MeterConfig{}
			for k, want := range tc.want {
				got := readBack(t, r, set(k, nil).GetEntity())
				require.Len(t, got, 1)
				me := got[0].GetMeterEntry()
				assert.Equal(t, k, mk{me.GetMeterId(), uint32(me.GetIndex().GetIndex())})
				if want == nil {
					assert.Nil(t, me.GetConfig(), "%v has no config", k)
					continue
				}
				configured[k] = want
				assert.True(t, proto.Equal(want, me.GetConfig()), "%v: want %v, got %v", k, want, me.GetConfig())
			}
			// A Read of all meters gives only the configured indices.
			all := map[mk]*p4.MeterConfig{}
			for _, e := range readBack(t, r, &p4.Entity{Entity: &p4.Entity_MeterEntry{MeterEntry: &p4.MeterEntry{}}}) {
				me := e.GetMeterEntry()
				all[mk{me.GetMeterId(), uint32(me.GetIndex().GetIndex())}] = me.GetConfig()
			}
			assert.Len(t, all, len(configured))
			for k, want := range configured {
				assert.True(t, proto.Equal(want, all[k]), "%v in a Read of all meters", k)
			}
		})
	}
}

// TestCounterWrite writes counter values and reads them back with Read: each index by itself, and
// all indices that are not zero. An index has the last value of the Writes.
func TestCounterWrite(t *testing.T) {
	type ck struct {
		id    uint32
		index int64
	}
	cell7, cell9, drop4, portDrop := ck{dp.CounterCells, 7}, ck{dp.CounterCells, 9}, ck{dp.CounterDrops, 4}, ck{dp.CounterPortDrops, pd(1, 2)}
	set := func(k ck, packets, bytes int64) *p4.Update {
		return &p4.Update{Type: p4.Update_MODIFY, Entity: counterEntity(k.id, k.index, packets, bytes)}
	}
	cases := []struct {
		name   string
		writes [][]*p4.Update  // Each Write must pass.
		want   map[ck][2]int64 // Packets and bytes.
	}{
		{name: "a value for each counter", writes: [][]*p4.Update{{set(cell7, 3, 300), set(drop4, 5, 500), set(portDrop, 6, 600)}},
			want: map[ck][2]int64{cell7: {3, 300}, drop4: {5, 500}, portDrop: {6, 600}}},
		{name: "two values of an index in one Write", writes: [][]*p4.Update{{set(cell7, 3, 300), set(cell7, 4, 400)}},
			want: map[ck][2]int64{cell7: {4, 400}}},
		{name: "a new value in a second Write", writes: [][]*p4.Update{{set(cell7, 3, 300), set(cell9, 1, 10)}, {set(cell7, 8, 800)}},
			want: map[ck][2]int64{cell7: {8, 800}, cell9: {1, 10}}},
		{name: "a value of zero", writes: [][]*p4.Update{{set(cell7, 3, 300), set(cell9, 1, 10)}, {set(cell7, 0, 0)}},
			want: map[ck][2]int64{cell7: {0, 0}, cell9: {1, 10}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t)
			for _, w := range tc.writes {
				require.NoError(t, write(t.Context(), r, w...))
			}
			nonZero := map[ck][2]int64{}
			for k, want := range tc.want {
				got := readBack(t, r, counterEntity(k.id, k.index, 0, 0))
				require.Len(t, got, 1)
				assert.True(t, proto.Equal(counterEntity(k.id, k.index, want[0], want[1]), got[0]), "%v: got %v", k, got[0])
				if want != [2]int64{} {
					nonZero[k] = want
				}
			}
			// A Read of all counters gives only the indices that are not zero.
			all := map[ck][2]int64{}
			for _, e := range readBack(t, r, &p4.Entity{Entity: &p4.Entity_CounterEntry{CounterEntry: &p4.CounterEntry{}}}) {
				c := e.GetCounterEntry()
				all[ck{c.GetCounterId(), c.GetIndex().GetIndex()}] = [2]int64{c.GetData().GetPacketCount(), c.GetData().GetByteCount()}
			}
			assert.Equal(t, nonZero, all)
		})
	}
}

// TestKeysRead writes RX and TX entries and reads all keys entries back with Read: each entry has
// its direction, SPI, port session and lane, and no key. A DELETE of a TX lane keeps the other
// lanes, and a port session can get TX entries again after the DELETE of its last lane.
func TestKeysRead(t *testing.T) {
	const (
		rxDir = dpv1.PspSaDirection_PSP_SA_DIRECTION_RX
		txDir = dpv1.PspSaDirection_PSP_SA_DIRECTION_TX
	)
	ke := func(dir dpv1.PspSaDirection, spi uint32, lane uint32) keyEntry {
		return keyEntry{dir: dir, spi: spi, port: 50, session: 1, lane: lane}
	}
	delTx := func(spi uint32) *p4.Update {
		return keys(p4.Update_DELETE, &dpv1.PspSaEntry{Direction: txDir, Spi: spi, Port: 50, Session: 1})
	}
	delRx := func(spi uint32) *p4.Update {
		return keys(p4.Update_DELETE, &dpv1.PspSaEntry{Direction: rxDir, Spi: spi})
	}
	threeLanes := []*p4.Update{tx(0x501, 50, 1, 0), tx(0x502, 50, 1, 1), tx(0x503, 50, 1, 3)}
	cases := []struct {
		name   string
		writes [][]*p4.Update // Each Write must pass.
		want   []keyEntry     // The entries of port 50, after those of base.
	}{
		{name: "an RX entry of a lane", writes: [][]*p4.Update{{rx(0x5a1, 50, 1, 2)}}, want: []keyEntry{ke(rxDir, 0x5a1, 2)}},
		{name: "an RX DELETE", writes: [][]*p4.Update{{rx(0x5a1, 50, 1, 0), rx(0x5a2, 50, 1, 1)}, {delRx(0x5a1)}}, want: []keyEntry{ke(rxDir, 0x5a2, 1)}},
		{name: "TX entries of three lanes", writes: [][]*p4.Update{threeLanes},
			want: []keyEntry{ke(txDir, 0x501, 0), ke(txDir, 0x502, 1), ke(txDir, 0x503, 3)}},
		{name: "a DELETE of a lane keeps the other lanes", writes: [][]*p4.Update{threeLanes, {delTx(0x502)}},
			want: []keyEntry{ke(txDir, 0x501, 0), ke(txDir, 0x503, 3)}},
		{name: "a DELETE of the last lane", writes: [][]*p4.Update{{tx(0x501, 50, 1, 2)}, {delTx(0x501)}}},
		{name: "a new entry after the DELETE of the last lane", writes: [][]*p4.Update{{tx(0x501, 50, 1, 0)}, {delTx(0x501)}, {tx(0x504, 50, 1, 1)}},
			want: []keyEntry{ke(txDir, 0x504, 1)}},
		{name: "a DELETE of the only lane and a new entry in one Write", writes: [][]*p4.Update{{tx(0x501, 50, 1, 0)}, {delTx(0x501), tx(0x506, 50, 1, 2)}},
			want: []keyEntry{ke(txDir, 0x506, 2)}},
		{name: "a DELETE and an INSERT of a lane in one Write", writes: [][]*p4.Update{{tx(0x501, 50, 1, 0), tx(0x502, 50, 1, 1)}, {delTx(0x501), tx(0x505, 50, 1, 0)}},
			want: []keyEntry{ke(txDir, 0x505, 0), ke(txDir, 0x502, 1)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t)
			for _, w := range tc.writes {
				require.NoError(t, write(t.Context(), r, w...))
			}
			assert.ElementsMatch(t, append(baseKeys(t), tc.want...), readKeys(t, r))
		})
	}
}

// TestTxLaneSeq sends packets of 32 flows from A1 to A2, whose port session has TX entries in
// three lanes, before and after a DELETE of one lane and an INSERT in that lane. The other TX
// entries keep their sequence numbers: the packets of each SPI have the sequence numbers 0, 1, 2
// and so on, with no number two times.
func TestTxLaneSeq(t *testing.T) {
	const lane1, lane2, lane1New = 0x2a1, 0x2a2, 0x2a3
	r := newRelay(t, tx(lane1, 2, 1, 1), tx(lane2, 2, 1, 2))
	seqs := map[uint32][]uint32{} // The sequence numbers of each SPI, in the order of the packets.
	in := uint32(0)
	send := func() map[uint32]bool {
		spis := map[uint32]bool{}
		from := len(r.sent)
		for flow := range 32 {
			in++
			r.receive(addrA1, seal(spiA1In, vniA, in, ipv4("100.64.1."+strconv.Itoa(flow+1), "100.64.2.5", 100)))
		}
		require.Len(t, r.sent, from+32)
		for _, s := range r.sent[from:] {
			h, err := psp.ParseTrunkHeader(s.b)
			require.NoError(t, err)
			assert.Equal(t, addrA2, s.to)
			seqs[h.SPI] = append(seqs[h.SPI], h.Seq)
			spis[h.SPI] = true
		}
		return spis
	}
	del := keys(p4.Update_DELETE, &dpv1.PspSaEntry{Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_TX, Spi: lane1, Port: 2, Session: 1})
	// keysWith returns the keys entries of base, the A1 RX entry after in packets, and the TX
	// entries of A2 in the lanes of spis.
	keysWith := func(spis map[uint32]uint32) []keyEntry {
		out := baseKeys(t)
		for i, k := range out {
			if k.dir == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX && k.spi == spiA1In {
				out[i].packets, out[i].seq = uint64(in), in
			}
		}
		for spi, lane := range spis {
			out = append(out, keyEntry{dir: dpv1.PspSaDirection_PSP_SA_DIRECTION_TX, spi: spi, port: 2, session: 1, lane: lane})
		}
		return out
	}
	assert.Equal(t, map[uint32]bool{spiA2Out: true, lane1: true, lane2: true}, send(), "the lanes before the DELETE")
	require.NoError(t, write(t.Context(), r, del))
	assert.ElementsMatch(t, keysWith(map[uint32]uint32{lane2: 2}), readKeys(t, r), "the keys after the DELETE")
	assert.Equal(t, map[uint32]bool{spiA2Out: true, lane2: true}, send(), "the lanes after the DELETE")
	require.NoError(t, write(t.Context(), r, tx(lane1New, 2, 1, 1)))
	assert.ElementsMatch(t, keysWith(map[uint32]uint32{lane2: 2, lane1New: 1}), readKeys(t, r), "the keys after the INSERT")
	assert.Equal(t, map[uint32]bool{spiA2Out: true, lane2: true, lane1New: true}, send(), "the lanes after the INSERT")
	for spi, got := range seqs {
		want := make([]uint32, len(got))
		for i := range want {
			want[i] = uint32(i)
		}
		assert.Equal(t, want, got, "the sequence numbers of SPI %#x", spi)
	}
}

// TestMeterWriteKeepsState checks the port meter of A1 after a meter Write. Packet 1 of A1 uses the
// allowance of the meter, then a Write changes a meter, then packets 2 to 4 of A1 go or drop at the
// meter. A Write of another index keeps the used allowance. A MODIFY of the index gives it a full
// bucket of the new config, or no limit when it has no config.
func TestMeterWriteKeepsState(t *testing.T) {
	onePacket := &p4.MeterConfig{Cir: 1, Cburst: 200, Pir: 1, Pburst: 200}  // 140 bytes go, the next 140 do not.
	twoPackets := &p4.MeterConfig{Cir: 1, Cburst: 300, Pir: 1, Pburst: 300} // Two packets of 140 bytes go.
	other := &p4.MeterConfig{Cir: 1e9, Cburst: 1 << 20, Pir: 1e9, Pburst: 1 << 20}
	cases := []struct {
		name  string
		write *p4.Update
		want  map[uint32]*p4.MeterConfig // The config of port meter indices 1 and 2, or nil.
		goes  []bool                     // Packets 2 to 4: go, or drop at the meter.
	}{
		{
			name:  "a Write of another index",
			write: meterUpdate(dp.MeterPort, 2, other),
			want:  map[uint32]*p4.MeterConfig{1: onePacket, 2: other},
			goes:  []bool{false, false, false},
		},
		{
			name:  "a MODIFY with the same config",
			write: meterUpdate(dp.MeterPort, 1, onePacket),
			want:  map[uint32]*p4.MeterConfig{1: onePacket, 2: nil},
			goes:  []bool{true, false, false},
		},
		{
			name:  "a MODIFY with a larger burst",
			write: meterUpdate(dp.MeterPort, 1, twoPackets),
			want:  map[uint32]*p4.MeterConfig{1: twoPackets, 2: nil},
			goes:  []bool{true, true, false},
		},
		{
			name:  "a MODIFY with no config",
			write: meterUpdate(dp.MeterPort, 1, nil),
			want:  map[uint32]*p4.MeterConfig{1: nil, 2: nil},
			goes:  []bool{true, true, true},
		},
	}
	pkt := func(seq uint32) []byte { return seal(spiA1In, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)) }
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t, meterUpdate(dp.MeterPort, 1, onePacket))
			r.receive(addrA1, pkt(1))
			require.Len(t, r.sent, 1, "packet 1 goes")
			require.NoError(t, write(t.Context(), r, tc.write))
			for index, want := range tc.want {
				got := readBack(t, r, meterUpdate(dp.MeterPort, index, nil).GetEntity())
				wantEntity := meterUpdate(dp.MeterPort, index, want).GetEntity()
				if assert.Len(t, got, 1) {
					assert.True(t, proto.Equal(wantEntity, got[0]), "port meter %d: want %v, got %v", index, wantEntity, got[0])
				}
			}
			var goes []bool
			drops := map[int64]int64{}
			for i := range tc.goes {
				from := len(r.sent)
				r.receive(addrA1, pkt(uint32(i+2)))
				goes = append(goes, len(r.sent) > from)
				if !goes[i] {
					drops[int64(dp.ReasonMeter)]++
				}
			}
			assert.Equal(t, tc.goes, goes, "packets 2 to 4")
			assert.Equal(t, drops, counts(t, r, dp.CounterDrops))
		})
	}
}

// churn inserts the port entries of port 100 and deletes them again, one Write at a time, until
// stop or the end of the test. After each Write it reads port 100 back: the full entries after an
// INSERT, and no entry after a DELETE. ran reports whether n Writes passed this check, or one failed. stop
// ends the churn and returns the first error, or an error when fewer than n Writes ran.
func churn(t *testing.T, tg dp.Target, n int) (ran func() bool, stop func() error) {
	quit, reached, errc := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		pa := accessPort(100, netip.MustParseAddrPort("192.0.2.100:4000"), 100, 0)
		add, del := ports(p4.Update_INSERT, 100, pa), ports(p4.Update_DELETE, 100, pa)
		all := []*p4.TableEntry{add[0].GetEntity().GetTableEntry(), add[1].GetEntity().GetTableEntry()}
		port100 := &p4.ReadRequest{Entities: []*p4.Entity{
			insert(dp.PortsKey{Port: 100}.Entry(nil)).GetEntity(), insert(dp.OutPortsKey{Port: 100}.Entry(nil)).GetEntity(),
		}}
		fail := func(i int, err error) {
			if i < n {
				close(reached) // The caller stops its wait.
			}
			errc <- err
		}
		for i := 0; ; i++ {
			if i == n {
				close(reached)
			}
			select {
			case <-quit:
				errc <- nil
				return
			default:
			}
			u, want := add, all
			if i%2 == 1 {
				u, want = del, nil
			}
			if err := write(context.Background(), tg, u...); err != nil {
				fail(i, err)
				return
			}
			var got []*p4.TableEntry
			if err := tg.Read(context.Background(), port100, func(x *p4.Entity) { got = append(got, x.GetTableEntry()) }); err != nil {
				fail(i, err)
				return
			}
			if !slices.EqualFunc(want, got, func(a, b *p4.TableEntry) bool { return proto.Equal(a, b) }) {
				fail(i, fmt.Errorf("port 100 after Write %d: want %v, got %v", i, want, got))
				return
			}
		}
	}()
	ran = func() bool {
		select {
		case <-reached:
			return true
		default:
			return false
		}
	}
	stop = sync.OnceValue(func() error {
		close(quit)
		if err := <-errc; err != nil {
			return err
		}
		if !ran() {
			return fmt.Errorf("the churn stopped after fewer than %d Writes", n)
		}
		return nil
	})
	t.Cleanup(func() { _ = stop() })
	return ran, stop
}

// cellData returns the packets and bytes of a cells index.
func cellData(t *testing.T, tg dp.Target, i int64) [2]int64 {
	t.Helper()
	var got [2]int64
	req := &p4.ReadRequest{Entities: []*p4.Entity{{Entity: &p4.Entity_CounterEntry{CounterEntry: &p4.CounterEntry{CounterId: dp.CounterCells, Index: &p4.Index{Index: i}}}}}}
	require.NoError(t, tg.Read(t.Context(), req, func(e *p4.Entity) {
		got = [2]int64{e.GetCounterEntry().GetData().GetPacketCount(), e.GetCounterEntry().GetData().GetByteCount()}
	}))
	return got
}

// TestFinalCountWrites checks the final count while packets and other Writes run. Each packet of A1
// counts one time: in its cell, or as old_session after the Write that deletes its entries. After
// that Write returns, the cell does not change. The packets go until 20 Writes of churn passed.
func TestFinalCountWrites(t *testing.T) {
	r := newRelay(t)
	const after = 500 // The packets of A1 after the Write that deletes its entries.
	var n atomic.Int64
	var deleted, churned atomic.Bool
	done := make(chan struct{})
	ctx := t.Context() // Done at the end of the test, also after a failure.
	go func() {
		defer close(done)
		left := after
		for seq := uint32(1); (left > 0 || !churned.Load()) && ctx.Err() == nil; seq++ {
			if deleted.Load() && left > 0 {
				left--
			}
			r.receive(addrA1, seal(spiA1In, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)))
			n.Add(1)
		}
	}()
	t.Cleanup(func() { <-done })
	require.Eventually(t, func() bool { return n.Load() >= 500 }, 10*time.Second, time.Millisecond)
	ran, stop := churn(t, r, 20)
	require.NoError(t, write(t.Context(), r, remove(dp.PortsKey{Port: 1}.Entry(nil)), remove(dp.OutPortsKey{Port: 1}.Entry(nil)), remove(dp.ClassifyKey{Port: 1, Session: 1}.Entry(nil))))
	for _, gone := range []*p4.TableEntry{dp.PortsKey{Port: 1}.Entry(nil), dp.OutPortsKey{Port: 1}.Entry(nil), dp.ClassifyKey{Port: 1, Session: 1}.Entry(nil)} {
		assert.Empty(t, readBack(t, r, insert(gone).GetEntity()), "%v after its DELETE", gone)
	}
	final := cellData(t, r, 2)
	deleted.Store(true)
	require.Eventually(t, ran, 10*time.Second, time.Millisecond)
	churned.Store(true)
	<-done
	require.NoError(t, stop())

	assert.Equal(t, final, cellData(t, r, 2), "the cell after the Write")
	assert.GreaterOrEqual(t, final[0], int64(500))
	assert.Equal(t, 100*final[0], final[1], "the bytes of the cell")
	drops := counts(t, r, dp.CounterDrops)
	assert.Equal(t, n.Load(), final[0]+drops[int64(dp.ReasonOldSession)], "each packet counts one time")
	assert.Len(t, drops, 1, "only old_session")
	assert.Equal(t, final[0], counts(t, r, dp.CounterCells)[2*32+1], "the out cell of A2")
	assert.Len(t, r.sent, int(final[0]))
}

// TestDatagramWriterWrites changes the datagram writer of port 3 while other Writes run. Each
// DATAGRAM out goes to the datagram writer that was set last: no change is lost. The packets go
// until 20 Writes of churn passed.
func TestDatagramWriterWrites(t *testing.T) {
	r := newRelay(t)
	ran, stop := churn(t, r, 20)
	var got [2]int
	writer := func(i int) func([]byte) error {
		return func([]byte) error {
			got[i]++
			return nil
		}
	}
	steps := []int{0, 1, -1, 1, 0, -1} // The datagram writer of each packet: 0, 1, or none.
	noTarget := int64(0)
	for i := 0; i < 50*len(steps) || !ran(); i++ {
		w := steps[i%len(steps)]
		want := got
		if w < 0 {
			r.SetDatagramWriter(3, nil)
			noTarget++
		} else {
			r.SetDatagramWriter(3, writer(w))
			want[w]++
		}
		r.receive(addrA1, seal(spiA1In, vniA, uint32(i+1), ipv4("100.64.1.5", "100.64.3.5", 100)))
		require.Equal(t, want, got, "packet %d", i)
		require.Equal(t, noTarget, counts(t, r, dp.CounterDrops)[int64(dp.ReasonNoTarget)], "packet %d", i)
	}
	require.NoError(t, stop())
}

// TestModifyContext changes the context of A1 to cell 9 and sends a packet of A1 to A2: it goes in
// the VPC of the new context and counts in its cell. VPC B has no route to A2, so the packet goes to
// the root.
func TestModifyContext(t *testing.T) {
	cases := []struct {
		name     string
		vpc      string
		sent, in int
	}{
		{name: "the same VPC", vpc: vpcA, sent: 1},
		{name: "another VPC", vpc: vpcB, in: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t)
			require.NoError(t, write(t.Context(), r, modify(context_(1, 1, 0, tc.vpc, vniA, 9))))
			want := context_(1, 1, 0, tc.vpc, vniA, 9)
			got := readBack(t, r, insert(dp.ClassifyKey{Port: 1, Session: 1}.Entry(nil)).GetEntity())
			if assert.Len(t, got, 1) {
				assert.True(t, proto.Equal(want, got[0].GetTableEntry()), "the context after the MODIFY: %v", got[0])
			}
			r.receive(addrA1, seal(spiA1In, vniA, 1, ipv4("100.64.1.5", "100.64.2.5", 100)))
			assert.Len(t, r.sent, tc.sent)
			assert.Len(t, r.in, tc.in)
			assert.Empty(t, counts(t, r, dp.CounterDrops))
			assert.Equal(t, int64(1), counts(t, r, dp.CounterCells)[2*9], "the receive cell of the new context")
		})
	}
}

// readRx returns the packets and seq of each RX entry, and checks that no key comes back.
func readRx(t *testing.T, tg dp.Target) map[uint32][2]uint64 {
	t.Helper()
	got := map[uint32][2]uint64{}
	req := &p4.ReadRequest{Entities: []*p4.Entity{{Entity: &p4.Entity_ExternEntry{ExternEntry: &p4.ExternEntry{ExternTypeId: dp.ExternPspSa, ExternId: dp.ExternKeys}}}}}
	require.NoError(t, tg.Read(t.Context(), req, func(e *p4.Entity) {
		x := &dpv1.PspSaEntry{}
		require.NoError(t, e.GetExternEntry().GetEntry().UnmarshalTo(x))
		assert.Empty(t, x.GetKey())
		if x.GetDirection() == dpv1.PspSaDirection_PSP_SA_DIRECTION_RX && x.GetPort() == 1 {
			got[x.GetSpi()] = [2]uint64{x.GetPackets(), uint64(x.GetSeq())}
		}
	}))
	return got
}

// TestRxRekey keeps the old RX entry while the new SPI comes in, then deletes it.
func TestRxRekey(t *testing.T) {
	const spiNew = 0x102
	r := newRelay(t, rx(spiNew, 1, 1, 0))
	pkt := func(spi, seq uint32) []byte { return seal(spi, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)) }

	steps := []struct {
		name  string
		del   bool // Delete the old RX entry first.
		spi   uint32
		seq   uint32
		sent  int
		drops map[int64]int64
		rx    map[uint32][2]uint64
	}{
		{name: "old SPI", spi: spiA1In, seq: 5, sent: 1, drops: map[int64]int64{}, rx: map[uint32][2]uint64{spiA1In: {1, 5}, spiNew: {0, 0}}},
		{name: "new SPI", spi: spiNew, seq: 1, sent: 2, drops: map[int64]int64{}, rx: map[uint32][2]uint64{spiA1In: {1, 5}, spiNew: {1, 1}}},
		{name: "replay of the old SPI", spi: spiA1In, seq: 5, sent: 2, drops: map[int64]int64{int64(dp.ReasonOpen): 1}, rx: map[uint32][2]uint64{spiA1In: {1, 5}, spiNew: {1, 1}}},
		{name: "old SPI after its delete", del: true, spi: spiA1In, seq: 6, sent: 2, drops: map[int64]int64{int64(dp.ReasonOpen): 1, int64(dp.ReasonUnknownSPI): 1}, rx: map[uint32][2]uint64{spiNew: {1, 1}}},
		{name: "new SPI after the delete", spi: spiNew, seq: 2, sent: 3, drops: map[int64]int64{int64(dp.ReasonOpen): 1, int64(dp.ReasonUnknownSPI): 1}, rx: map[uint32][2]uint64{spiNew: {2, 2}}},
	}
	for _, s := range steps {
		if s.del {
			require.NoError(t, write(t.Context(), r, keys(p4.Update_DELETE, &dpv1.PspSaEntry{Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spiA1In})))
		}
		r.receive(addrA1, pkt(s.spi, s.seq))
		assert.Len(t, r.sent, s.sent, s.name)
		assert.Equal(t, s.drops, counts(t, r, dp.CounterDrops), s.name)
		assert.Equal(t, s.rx, readRx(t, r), s.name)
	}
}

// TestRxWindowWrite checks that a Write of other RX entries keeps the replay window of A1. Packets
// 1, 2 and 4 of A1 go before the Write. After it, the replays of 2 and 4 drop, and 3 and 5 go.
func TestRxWindowWrite(t *testing.T) {
	const rxDir = dpv1.PspSaDirection_PSP_SA_DIRECTION_RX
	const spiNew = 0x1a1 // A new RX entry in lane 1 of A1.
	newRx := keyEntry{dir: rxDir, spi: spiNew, port: 1, session: 1, lane: 1}
	delA2 := keys(p4.Update_DELETE, &dpv1.PspSaEntry{Direction: rxDir, Spi: spiA2In})
	cases := []struct {
		name  string
		write []*p4.Update
		add   []keyEntry // The keys entries after the Write, other than those of base.
		gone  uint32     // The RX entry of base that the Write deletes, or 0.
	}{
		{name: "an RX INSERT in the port session of A1", write: []*p4.Update{rx(spiNew, 1, 1, 1)}, add: []keyEntry{newRx}},
		{name: "an RX DELETE of A2", write: []*p4.Update{delA2}, gone: spiA2In},
		{name: "an RX INSERT and DELETE in one Write", write: []*p4.Update{rx(spiNew, 1, 1, 1), delA2}, add: []keyEntry{newRx}, gone: spiA2In},
	}
	pkt := func(seq uint32) []byte { return seal(spiA1In, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)) }
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// want returns the keys entries after the Write, with the packets and the highest
			// sequence number of the A1 RX entry.
			want := func(packets uint64, seq uint32) []keyEntry {
				var out []keyEntry
				for _, k := range baseKeys(t) {
					switch {
					case k.dir == rxDir && k.spi == tc.gone:
						continue
					case k.dir == rxDir && k.spi == spiA1In:
						k.packets, k.seq = packets, seq
					}
					out = append(out, k)
				}
				return append(out, tc.add...)
			}
			r := newRelay(t)
			for _, seq := range []uint32{1, 2, 4} {
				r.receive(addrA1, pkt(seq))
			}
			require.Len(t, r.sent, 3)
			require.NoError(t, write(t.Context(), r, tc.write...))
			assert.ElementsMatch(t, want(3, 4), readKeys(t, r), "the keys after the Write")
			var goes []bool
			for _, seq := range []uint32{2, 3, 4, 5} {
				from := len(r.sent)
				r.receive(addrA1, pkt(seq))
				goes = append(goes, len(r.sent) > from)
			}
			assert.Equal(t, []bool{false, true, false, true}, goes, "packets 2, 3, 4 and 5 after the Write")
			assert.Equal(t, map[int64]int64{int64(dp.ReasonOpen): 2}, counts(t, r, dp.CounterDrops))
			assert.ElementsMatch(t, want(5, 5), readKeys(t, r), "the keys after the packets")
		})
	}
}

// TestRxCount checks that open moves seq and that check_in counts a packet only after the meters. A
// packet from another source or session drops before the AEAD and does not move seq.
func TestRxCount(t *testing.T) {
	red := &p4.MeterConfig{Cir: 1, Cburst: 64, Pir: 1, Pburst: 64}
	cases := []struct {
		name  string
		extra []*p4.Update
		from  netip.AddrPort
		dst   string
		drop  uint8
		zero  bool        // The drop counts at reason 0.
		rx    [2]uint64   // packets, seq
		opens int64       // The AEAD opens.
		v     psp.Version // The PSP version of the packet, when not 0.
	}{
		{name: "pass", from: addrA1, dst: "100.64.2.5", rx: [2]uint64{1, 3}, opens: 1},
		{name: "a drop after check_in counts", from: addrA1, dst: "100.64.4.5", drop: dp.ReasonNoTarget, rx: [2]uint64{1, 3}, opens: 1},
		{name: "unknown_source", from: netip.MustParseAddrPort("192.0.2.99:4000"), dst: "100.64.2.5", drop: dp.ReasonUnknownSource},
		{name: "unknown_source and a wrong version", from: netip.MustParseAddrPort("192.0.2.99:4000"), dst: "100.64.2.5", v: psp.AESGCM256, drop: dp.ReasonUnknownSource},
		{name: "a wrong version", from: addrA1, dst: "100.64.2.5", v: psp.AESGCM256, drop: dp.ReasonOpen},
		{name: "lane meter", extra: []*p4.Update{meterUpdate(dp.MeterLane, 4, red)}, from: addrA1, dst: "100.64.2.5", drop: dp.ReasonMeter, rx: [2]uint64{0, 3}, opens: 1},
		{name: "port meter", extra: []*p4.Update{meterUpdate(dp.MeterPort, 1, red)}, from: addrA1, dst: "100.64.2.5", drop: dp.ReasonMeter, rx: [2]uint64{0, 3}, opens: 1},
		{name: "old_session", extra: []*p4.Update{remove(dp.PortsKey{Port: 1}.Entry(nil))}, from: addrA1, dst: "100.64.2.5", drop: dp.ReasonOldSession},
		{name: "the drop action of the port", extra: []*p4.Update{modify(dp.PortsKey{Port: 1}.Entry(dp.DropAction{Reason: 31}))}, from: addrA1, dst: "100.64.2.5", drop: 31},
		{name: "the drop action of the port with reason 0", extra: []*p4.Update{modify(dp.PortsKey{Port: 1}.Entry(dp.DropAction{}))}, from: addrA1, dst: "100.64.2.5", zero: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &countingAEAD{}
			r := newRelayAEAD(t, c, tc.extra...)
			pkt := seal(spiA1In, vniA, 3, ipv4("100.64.1.5", tc.dst, 100))
			if tc.v != 0 {
				h := psp.Header{NextHdr: psp.NextHdrV4, Version: tc.v, SPI: spiA1In, IV: 3, VNI: vniA, Flags: psp.FlagSeq, Seq: 3}
				pkt = sealWith(t, h, ipv4("100.64.1.5", tc.dst, 100))
			}
			r.receive(tc.from, pkt)
			want := map[int64]int64{}
			if tc.drop != 0 || tc.zero {
				want[int64(tc.drop)] = 1
			}
			assert.Equal(t, want, counts(t, r, dp.CounterDrops))
			assert.Equal(t, tc.rx, readRx(t, r)[spiA1In])
			assert.Equal(t, tc.opens, c.opens.Load(), "AEAD opens")
		})
	}
}

// TestSchema reads each object of the built-in schema.
func TestSchema(t *testing.T) {
	info, err := dp.P4Info()
	require.NoError(t, err)
	var reads []*p4.Entity
	for _, x := range info.GetTables() {
		reads = append(reads, &p4.Entity{Entity: &p4.Entity_TableEntry{TableEntry: &p4.TableEntry{TableId: x.GetPreamble().GetId()}}})
	}
	for _, x := range info.GetCounters() {
		reads = append(reads, &p4.Entity{Entity: &p4.Entity_CounterEntry{CounterEntry: &p4.CounterEntry{CounterId: x.GetPreamble().GetId()}}})
	}
	for _, x := range info.GetMeters() {
		reads = append(reads, &p4.Entity{Entity: &p4.Entity_MeterEntry{MeterEntry: &p4.MeterEntry{MeterId: x.GetPreamble().GetId()}}})
	}
	for _, x := range info.GetExterns() {
		for _, i := range x.GetInstances() {
			reads = append(reads, &p4.Entity{Entity: &p4.Entity_ExternEntry{ExternEntry: &p4.ExternEntry{ExternTypeId: x.GetExternTypeId(), ExternId: i.GetPreamble().GetId()}}})
		}
	}
	require.Len(t, reads, 5+3+3+1)
	r := newRelay(t)
	for _, e := range reads {
		assert.NoError(t, r.Read(t.Context(), &p4.ReadRequest{Entities: []*p4.Entity{e}}, func(*p4.Entity) {}), "%v", e)
	}
}

// TestParallelWriters runs writers in parallel with packets. Each writer ends with its own entries.
// One more writer changes the ports entry of port 1 and the out_ports entry of the trunk port 10 in
// one Write, and packets from port 1 to port 10 run until it stops: each packet reads both entries
// of one Write.
func TestParallelWriters(t *testing.T) {
	r := newRelay(t)
	const writers, rounds, packets = 8, 50, 200
	entries := func(w int) (string, *p4.TableEntry, *p4.TableEntry) {
		port := uint64(100 + w)
		md := "p/" + strconv.Itoa(int(port))
		pa := accessPort(port, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.100"), uint16(port)), uint32(port), 0)
		return md, withMetadata(dp.PortsKey{Port: port}.Entry(pa), md), withMetadata(dp.OutPortsKey{Port: port}.Entry(outPort(pa)), md)
	}
	// Write A gives the records of base: tag 7 for port 1 and the address addrT for port 10. Write B
	// gives tag 70 and addrB. A packet to the trunk has the tag of port 1 as its VNI, so the tag of
	// a packet to addrT is 7, and to addrB 70.
	addrB := netip.MustParseAddrPort("198.51.100.9:1000")
	tags := map[netip.AddrPort]uint32{addrT: 7, addrB: 70}
	pair := func(addr netip.AddrPort) []*p4.Update {
		in := accessPort(1, addrA1, tags[addr], 4001<<32|4002<<16)
		out := outPort(dp.PortAction{Trunk: true, Session: 5, Addr: addr, MTU: 9000, MeterIndex: 10})
		return []*p4.Update{modify(dp.PortsKey{Port: 1}.Entry(in)), modify(dp.OutPortsKey{Port: 10}.Entry(out))}
	}
	var wg sync.WaitGroup
	errs := make(chan error, writers+1)
	for w := range writers {
		wg.Go(func() {
			_, in, out := entries(w)
			for range rounds {
				if err := write(t.Context(), r, insert(in), insert(out)); err != nil {
					errs <- err
					return
				}
				if err := write(t.Context(), r, remove(in), remove(out)); err != nil {
					errs <- err
					return
				}
			}
			errs <- write(t.Context(), r, insert(in), insert(out))
		})
	}
	toggled := make(chan struct{})
	wg.Go(func() {
		defer close(toggled)
		for i := range 2 * rounds {
			// The last Write is B.
			addr := addrT
			if i%2 == 1 {
				addr = addrB
			}
			if err := write(t.Context(), r, pair(addr)...); err != nil {
				errs <- err
				return
			}
		}
	})
	inner := ipv4("100.64.1.5", "100.64.9.5", 100)
	n := 0
	for running := true; running || n < packets; {
		select {
		case <-toggled:
			running = false
		default:
		}
		n++
		r.receive(addrA1, seal(spiA1In, vniA, uint32(n), inner))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	// One more packet after the last Write uses the records of B.
	r.receive(addrA1, seal(spiA1In, vniA, uint32(n+1), inner))
	require.Len(t, r.sent, n+1)
	for i, s := range r.sent {
		tag, ok := tags[s.to]
		require.True(t, ok, "packet %d goes to %v", i, s.to)
		h, err := psp.ParseTrunkHeader(s.b)
		require.NoError(t, err)
		// opened checks that the VNI is the tag of the address: both entries of one Write.
		assert.Equal(t, inner, opened(t, s.b, sealedHeader(psp.NextHdrV4, spiTOut, tag, h.Seq)), "packet %d", i)
	}
	assert.Equal(t, addrB, r.sent[n].to, "the packet after the last Write")
	for w := range writers {
		md, in, out := entries(w)
		assertEntries(t, []*p4.TableEntry{in}, readTable(t, r, dp.TablePorts, md))
		assertEntries(t, []*p4.TableEntry{out}, readTable(t, r, dp.TableOutPorts, md))
	}
}

// rxEnd is an update of typ of the RX entry of spi in lane 1 of port 1 with the end time end. Only
// an INSERT has the key.
func rxEnd(typ p4.Update_Type, spi uint32, end int64) *p4.Update {
	e := &dpv1.PspSaEntry{Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spi, Port: 1, Session: 1, Lane: 1, EndUnixNano: end}
	if typ == p4.Update_INSERT {
		e.Key = key(spi)
	}
	return keys(typ, e)
}

// endOf returns the end time of the RX entry of spi as a Read gives it, and false with no entry.
func endOf(t *testing.T, tg dp.Target, spi uint32) (int64, bool) {
	t.Helper()
	got := readBack(t, tg, keys(p4.Update_INSERT, &dpv1.PspSaEntry{Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spi}).GetEntity())
	if len(got) == 0 {
		return 0, false
	}
	require.Len(t, got, 1)
	x := &dpv1.PspSaEntry{}
	require.NoError(t, got[0].GetExternEntry().GetEntry().UnmarshalTo(x))
	return x.GetEndUnixNano(), true
}

// TestRxEnd sends a PSP packet of A1 with an RX entry that has an end time: the packet goes before
// the end, and drops as an unknown SPI from the end on, with no delete of the entry.
func TestRxEnd(t *testing.T) {
	const spiEnd = 0x1b1 // A new RX entry in lane 1 of A1.
	now := time.Now()
	past, future := now.Add(-time.Second).UnixNano(), now.Add(time.Hour).UnixNano()
	cases := []struct {
		name   string
		end    int64
		modify int64 // A MODIFY to this end time after the INSERT, or 0.
		// In one Write after the INSERT: a MODIFY to an end that passed, a DELETE, and an INSERT of
		// the same SPI with this end time, or 0.
		replace int64
		goes    bool
	}{
		{name: "no end", goes: true},
		{name: "an end in the future", end: future, goes: true},
		{name: "an end that passed", end: past},
		{name: "a MODIFY to an earlier end in the future", end: now.Add(2 * time.Hour).UnixNano(), modify: future, goes: true},
		{name: "a MODIFY to an end that passed", end: future, modify: past},
		{name: "a MODIFY of an entry with no end", modify: past},
		{name: "a MODIFY, a DELETE and an INSERT of the SPI in one Write", end: future, replace: now.Add(2 * time.Hour).UnixNano(), goes: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t, rxEnd(p4.Update_INSERT, spiEnd, tc.end))
			want := tc.end
			switch {
			case tc.replace != 0:
				require.NoError(t, write(t.Context(), r, rxEnd(p4.Update_MODIFY, spiEnd, past),
					rxEnd(p4.Update_DELETE, spiEnd, 0), rxEnd(p4.Update_INSERT, spiEnd, tc.replace)))
				want = tc.replace
			case tc.modify != 0:
				require.NoError(t, write(t.Context(), r, rxEnd(p4.Update_MODIFY, spiEnd, tc.modify)))
				want = tc.modify
			}
			r.receive(addrA1, seal(spiEnd, vniA, 1, ipv4("100.64.1.5", "100.64.2.5", 100)))
			drops := map[int64]int64{}
			if !tc.goes {
				drops[int64(dp.ReasonUnknownSPI)] = 1
			}
			assert.Equal(t, drops, counts(t, r, dp.CounterDrops))
			assert.Equal(t, tc.goes, len(r.sent) == 1, "the packet goes")
			end, ok := endOf(t, r, spiEnd)
			require.True(t, ok, "the RX entry stays")
			assert.Equal(t, want, end)
			// The other RX entry of A1 has no end.
			r.receive(addrA1, seal(spiA1In, vniA, 1, ipv4("100.64.1.5", "100.64.2.5", 100)))
			assert.Equal(t, drops, counts(t, r, dp.CounterDrops))
		})
	}
}

// TestRxEndPasses sends two PSP packets of one RX entry with no Write between them: the first
// before its end time goes, and the second after it drops as an unknown SPI.
func TestRxEndPasses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const spiEnd = 0x1b1
		r := newRelay(t)
		end := time.Now().Add(time.Second)
		require.NoError(t, write(t.Context(), r, rxEnd(p4.Update_INSERT, spiEnd, end.UnixNano())))
		pkt := func(seq uint32) []byte { return seal(spiEnd, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)) }
		time.Sleep(time.Until(end) - time.Nanosecond)
		r.receive(addrA1, pkt(1))
		assert.Len(t, r.sent, 1, "the packet before the end time goes")
		time.Sleep(time.Nanosecond)
		r.receive(addrA1, pkt(2))
		assert.Len(t, r.sent, 1, "the packet at the end time drops")
		assert.Equal(t, map[int64]int64{int64(dp.ReasonUnknownSPI): 1}, counts(t, r, dp.CounterDrops))
	})
}

// TestRxEndParts sends 65 PSP packets of one RX entry in one Receive, with a fake clock that
// reaches the end time of the entry when the first part of 64 packets is sent: the packets of the
// first part go, and the packet of the second part drops as an unknown SPI.
func TestRxEndParts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const spiEnd, n = 0x1b1, 65
		r := newRelay(t)
		end := time.Now().Add(time.Second)
		require.NoError(t, write(t.Context(), r, rxEnd(p4.Update_INSERT, spiEnd, end.UnixNano())))
		r.onSend = func() {
			if len(r.batches) == 1 {
				time.Sleep(time.Until(end))
			}
		}
		rx := make([]dp.RxPacket, n)
		for i := range rx {
			rx[i] = dp.RxPacket{From: addrA1, Payload: seal(spiEnd, vniA, uint32(i+1), ipv4("100.64.1.5", "100.64.2.5", 100))}
		}
		r.Receive(rx, &dp.TxBatch{})
		assert.Equal(t, []int{n - 1}, r.batches, "the packets of each part that go")
		assert.Equal(t, map[int64]int64{int64(dp.ReasonUnknownSPI): 1}, counts(t, r, dp.CounterDrops))
	})
}

// TestRxEndModifyKeepsState checks that a MODIFY of the end time keeps the replay window and the
// counts of the RX entry.
func TestRxEndModifyKeepsState(t *testing.T) {
	const spiEnd = 0x1b1
	end := time.Now().Add(2 * time.Hour)
	r := newRelay(t, rxEnd(p4.Update_INSERT, spiEnd, end.UnixNano()))
	pkt := func(seq uint32) []byte { return seal(spiEnd, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)) }
	r.receive(addrA1, pkt(5))
	require.Len(t, r.sent, 1)
	require.NoError(t, write(t.Context(), r, rxEnd(p4.Update_MODIFY, spiEnd, end.Add(-time.Hour).UnixNano())))
	r.receive(addrA1, pkt(5))
	assert.Len(t, r.sent, 1, "the replay of packet 5 after the MODIFY drops")
	assert.Equal(t, map[int64]int64{int64(dp.ReasonOpen): 1}, counts(t, r, dp.CounterDrops))
	r.receive(addrA1, pkt(6))
	assert.Len(t, r.sent, 2, "packet 6 after the MODIFY goes")
	got := readKeys(t, r)
	assert.Contains(t, got, keyEntry{dir: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, spi: spiEnd, port: 1, session: 1, lane: 1, packets: 2, seq: 6})
}

// TestRxEndModifyConcurrent shortens the end times of two RX entries in each Write while packets
// of one entry come and a Read takes both entries: each Read sees the same end time for both.
// Each Write waits for a packet and a Read that end after the last Write.
func TestRxEndModifyConcurrent(t *testing.T) {
	const spi1, spi2, rounds = 0x1b1, 0x1b2, 200
	end := time.Now().Add(time.Hour).UnixNano()
	r := newRelay(t, rxEnd(p4.Update_INSERT, spi1, end), keys(p4.Update_INSERT, &dpv1.PspSaEntry{
		Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spi2, Key: key(spi2), Port: 1, Session: 1, Lane: 2, EndUnixNano: end,
	}))
	stop := make(chan struct{})
	received, read := make(chan struct{}, 1), make(chan struct{}, 1)
	done := func(c chan struct{}) {
		select {
		case c <- struct{}{}:
		default:
		}
	}
	var wg sync.WaitGroup
	defer func() {
		close(stop)
		wg.Wait()
	}()
	wg.Go(func() {
		for seq := uint32(1); ; seq++ {
			select {
			case <-stop:
				return
			default:
			}
			r.receive(addrA1, seal(spi1, vniA, seq, ipv4("100.64.1.5", "100.64.2.5", 100)))
			done(received)
		}
	})
	wg.Go(func() {
		all := &p4.Entity{Entity: &p4.Entity_ExternEntry{ExternEntry: &p4.ExternEntry{ExternTypeId: dp.ExternPspSa, ExternId: dp.ExternKeys}}}
		for {
			select {
			case <-stop:
				return
			default:
			}
			ends := map[uint32]int64{}
			assert.NoError(t, r.Read(t.Context(), &p4.ReadRequest{Entities: []*p4.Entity{all}}, func(e *p4.Entity) {
				x := &dpv1.PspSaEntry{}
				if e.GetExternEntry().GetEntry().UnmarshalTo(x) == nil {
					ends[x.GetSpi()] = x.GetEndUnixNano()
				}
			}))
			assert.Equal(t, ends[spi1], ends[spi2], "the end times in one Read")
			done(read)
		}
	})
	for i := range int64(rounds) {
		for _, c := range []chan struct{}{received, read} {
			select {
			case <-c:
			default:
			}
			select {
			case <-c:
			case <-time.After(10 * time.Second):
				t.Fatal("no packet or Read between two Writes")
			}
		}
		require.NoError(t, write(t.Context(), r, rxEnd(p4.Update_MODIFY, spi1, end-i-1), keys(p4.Update_MODIFY, &dpv1.PspSaEntry{
			Direction: dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, Spi: spi2, Port: 1, Session: 1, Lane: 2, EndUnixNano: end - i - 1,
		})))
	}
	for _, spi := range []uint32{spi1, spi2} {
		got, ok := endOf(t, r, spi)
		require.True(t, ok)
		assert.Equal(t, end-rounds, got, "the end time of SPI %#x", spi)
	}
}

// TestRxEndWrite checks the Writes of an end time: a MODIFY of an RX entry can only make its end
// time earlier and changes no other field, and a failed Write keeps the end time.
func TestRxEndWrite(t *testing.T) {
	const spiEnd = 0x1b1
	const end = int64(2_000_000_000_000_000_000)
	rxDir, txDir := dpv1.PspSaDirection_PSP_SA_DIRECTION_RX, dpv1.PspSaDirection_PSP_SA_DIRECTION_TX
	// modify is a MODIFY of the entry to the end time end-1, with the fields of e that are set.
	modify := func(e *dpv1.PspSaEntry) *p4.Update {
		x := &dpv1.PspSaEntry{Direction: rxDir, Spi: spiEnd, Port: 1, Session: 1, Lane: 1, EndUnixNano: end - 1}
		if e != nil {
			proto.Merge(x, e)
		}
		return keys(p4.Update_MODIFY, x)
	}
	cases := []struct {
		name    string
		end     int64 // The end time of the INSERT before the case.
		updates []*p4.Update
		details []codes.Code // The code of each update of a failed Write.
		want    int64        // The end time after the Write.
	}{
		{name: "an earlier end", end: end, updates: []*p4.Update{modify(nil)}, want: end - 1},
		{name: "the same end", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{EndUnixNano: end})}, want: end},
		{name: "an end on an entry with no end", updates: []*p4.Update{modify(nil)}, want: end - 1},
		{name: "two earlier ends in one Write", end: end, updates: []*p4.Update{modify(nil), modify(&dpv1.PspSaEntry{EndUnixNano: end - 2})}, want: end - 2},
		{name: "a later end", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{EndUnixNano: end + 1})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a later end than the MODIFY before it in the Write", end: end,
			updates: []*p4.Update{modify(&dpv1.PspSaEntry{EndUnixNano: end - 2}), modify(nil)},
			details: []codes.Code{codes.Aborted, codes.InvalidArgument}, want: end},
		{name: "no end after an end", end: end, updates: []*p4.Update{keys(p4.Update_MODIFY, &dpv1.PspSaEntry{Direction: rxDir, Spi: spiEnd, Port: 1, Session: 1, Lane: 1})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a MODIFY with a key", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{Key: key(spiEnd)})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a MODIFY of the port", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{Port: 2})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a MODIFY of the session", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{Session: 2})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a MODIFY of the lane", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{Lane: 2})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a MODIFY of an SPI with no RX entry", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{Spi: spiEnd + 1})},
			details: []codes.Code{codes.NotFound}, want: end},
		{name: "a MODIFY of lane 4 of an SPI with no RX entry", end: end, updates: []*p4.Update{modify(&dpv1.PspSaEntry{Spi: spiEnd + 1, Lane: 4})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a MODIFY of the reserved SPI with no end", end: end,
			updates: []*p4.Update{keys(p4.Update_MODIFY, &dpv1.PspSaEntry{Direction: rxDir})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a MODIFY of a TX entry", end: end,
			updates: []*p4.Update{keys(p4.Update_MODIFY, &dpv1.PspSaEntry{Direction: txDir, Spi: spiA1Out, Port: 1, Session: 1, EndUnixNano: end - 1})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a failed Write keeps the end", end: end, updates: []*p4.Update{modify(nil), rx(spiA2In, 2, 1, 0)},
			details: []codes.Code{codes.Aborted, codes.AlreadyExists}, want: end},
		{name: "an INSERT with a negative end", end: end, updates: []*p4.Update{rxEnd(p4.Update_INSERT, spiEnd+1, -1)},
			details: []codes.Code{codes.InvalidArgument}, want: end},
		{name: "a TX INSERT with an end", end: end,
			updates: []*p4.Update{keys(p4.Update_INSERT, &dpv1.PspSaEntry{Direction: txDir, Spi: 0x1b2, Key: key(0x1b2), Port: 1, Session: 1, Lane: 1, EndUnixNano: end})},
			details: []codes.Code{codes.InvalidArgument}, want: end},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRelay(t, rxEnd(p4.Update_INSERT, spiEnd, tc.end))
			err := write(t.Context(), r, tc.updates...)
			if tc.details == nil {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				var got []codes.Code
				for _, d := range status.Convert(err).Details() {
					got = append(got, codes.Code(d.(*p4.Error).GetCanonicalCode()))
				}
				assert.Equal(t, tc.details, got)
			}
			end, ok := endOf(t, r, spiEnd)
			require.True(t, ok)
			assert.Equal(t, tc.want, end)
			assert.Len(t, readKeys(t, r), len(baseKeys(t))+1, "the keys entries")
		})
	}
}
