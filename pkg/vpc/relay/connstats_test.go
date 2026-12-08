// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/vpc/internal/proc"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// TestQUICCause checks the mode and the QUIC cause of each connection state.
func TestQUICCause(t *testing.T) {
	pspHello, quicHello := &dpv1.Hello{Mode: dpv1.Mode_MODE_PSP}, &dpv1.Hello{Mode: dpv1.Mode_MODE_QUIC}
	cases := []struct {
		name  string
		conn  *connProc
		mode  dpv1.Mode
		cause QUICCause
	}{
		{name: "no probe", conn: &connProc{hello: pspHello, mode: dpv1.Mode_MODE_QUIC}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCauseNoProbe},
		{name: "probe and no rekey", conn: &connProc{hello: pspHello, mode: dpv1.Mode_MODE_QUIC, probed: true}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCauseNoRekey},
		{name: "PSP path not checked yet", conn: &connProc{hello: pspHello, mode: dpv1.Mode_MODE_PSP, probed: true}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCauseNoRekey},
		{name: "PSP mode", conn: &connProc{hello: pspHello, mode: dpv1.Mode_MODE_PSP, probed: true, pathUp: true}, mode: dpv1.Mode_MODE_PSP, cause: QUICCauseNone},
		{name: "path lost", conn: &connProc{hello: pspHello, mode: dpv1.Mode_MODE_QUIC, probed: true, lostPath: true}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCausePathLost},
		{name: "path lost and the new path not checked yet", conn: &connProc{hello: pspHello, mode: dpv1.Mode_MODE_PSP, probed: true, lostPath: true}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCausePathLost},
		{name: "agent asks for QUIC mode", conn: &connProc{hello: quicHello, mode: dpv1.Mode_MODE_QUIC}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCauseAgent},
		{name: "QUIC agent with the PSP path not checked yet", conn: &connProc{hello: quicHello, mode: dpv1.Mode_MODE_PSP, probed: true}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCauseAgent},
		{name: "QUIC agent in PSP mode", conn: &connProc{hello: quicHello, mode: dpv1.Mode_MODE_PSP, probed: true, pathUp: true}, mode: dpv1.Mode_MODE_PSP, cause: QUICCauseNone},
		{name: "QUIC agent that lost the path", conn: &connProc{hello: quicHello, mode: dpv1.Mode_MODE_QUIC, probed: true, lostPath: true}, mode: dpv1.Mode_MODE_QUIC, cause: QUICCausePathLost},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.mode, tc.conn.shownMode())
			assert.Equal(t, tc.cause, tc.conn.quicCause())
		})
	}
}

// TestPathCheck checks the mode and the QUIC cause at each path check event.
func TestPathCheck(t *testing.T) {
	cases := []struct {
		name       string
		lostPath   bool
		sendUp     bool
		sendLost   bool
		rekeyToPSP bool
		closing    bool
		mode       dpv1.Mode
		cause      QUICCause
	}{
		{name: "check passes", sendUp: true, mode: dpv1.Mode_MODE_PSP, cause: QUICCauseNone},
		{name: "check fails and never passed", sendLost: true, mode: dpv1.Mode_MODE_QUIC, cause: QUICCauseNoRekey},
		{name: "check passes and then fails", sendUp: true, sendLost: true, mode: dpv1.Mode_MODE_QUIC, cause: QUICCausePathLost},
		{name: "check fails after a lost path", lostPath: true, sendLost: true, mode: dpv1.Mode_MODE_QUIC, cause: QUICCausePathLost},
		{name: "check passes after a lost path", lostPath: true, sendUp: true, mode: dpv1.Mode_MODE_PSP, cause: QUICCauseNone},
		{name: "new offer after a lost path", sendUp: true, sendLost: true, rekeyToPSP: true, mode: dpv1.Mode_MODE_QUIC, cause: QUICCausePathLost},
		{name: "check passes while the connection closes", closing: true, sendUp: true, mode: dpv1.Mode_MODE_PSP, cause: QUICCauseNone},
		{name: "check fails while the connection closes", closing: true, sendUp: true, sendLost: true, mode: dpv1.Mode_MODE_QUIC, cause: QUICCausePathLost},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &connProc{
				hello:    &dpv1.Hello{Mode: dpv1.Mode_MODE_PSP},
				mode:     dpv1.Mode_MODE_PSP,
				lostPath: tc.lostPath,
				closing:  tc.closing,
				probed:   true,
				vbox:     proc.NewMailbox(0),
				l:        &link{},
			}
			c := &checkProc{}
			a.check = c
			a.handle(checkUp{c: &checkProc{}})
			require.False(t, a.pathUp, "the event of an old check does not count")
			if tc.sendUp {
				a.handle(checkUp{c: c})
			}
			if tc.sendLost {
				a.handle(checkLost{c: c})
			}
			if tc.rekeyToPSP {
				a.mode = dpv1.Mode_MODE_PSP
			}
			assert.Equal(t, tc.mode, a.shownMode())
			assert.Equal(t, tc.cause, a.quicCause())
		})
	}
}

// TestLostOf checks that the lost count is PacketsLost of the QUIC stats.
func TestLostOf(t *testing.T) {
	cases := []struct {
		name  string
		stats quic.ConnectionStats
		want  uint64
	}{
		{name: "no loss", stats: quic.ConnectionStats{PacketsSent: 40, PacketsReceived: 30}},
		{name: "loss", stats: quic.ConnectionStats{PacketsSent: 40, PacketsReceived: 30, PacketsLost: 3}, want: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, lostOf(tc.stats))
		})
	}
}
