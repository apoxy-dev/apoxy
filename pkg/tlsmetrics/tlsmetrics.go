// Package tlsmetrics counts the TLS handshakes of the tunnel and VPC
// connections by their key exchange group. The counts show which peers do not
// use a hybrid post-quantum group yet.
package tlsmetrics

import (
	"crypto/tls"
	"log/slog"
	"net"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// These constants are the values of the channel label.
const (
	// ChannelTunnel is a CONNECT-IP connection of an agent to the tunnel server.
	ChannelTunnel = "tunnel"
	// ChannelRelayAgent is a connection of a VPC agent to a relay (apoxy-vpc/2).
	ChannelRelayAgent = "relay_agent"
	// ChannelRelayMesh is a mesh session of a relay with another relay (apoxy-mesh/1).
	ChannelRelayMesh = "relay_mesh"
	// ChannelAgentPair is a direct connection between two VPC agents.
	ChannelAgentPair = "agent_pair"
)

// These constants are the group label values that are not a group name.
const (
	// groupNone is for a handshake with no key exchange group.
	groupNone = "none"
	// groupOther is for a group that crypto/tls has no name for.
	groupOther = "other"
)

// Handshakes counts the completed TLS handshakes on the accept side, by
// channel and key exchange group.
var Handshakes = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "apoxy_tls_handshakes_total",
	Help: "Completed TLS handshakes on the accept side, by channel and by key exchange group (for example X25519MLKEM768).",
}, []string{"channel", "group"})

func init() {
	metrics.Registry.MustRegister(Handshakes)
}

// GroupLabel returns the group label of the key exchange group id. Only the
// groups that crypto/tls has a name for get their name, so the peer cannot
// make new label values.
func GroupLabel(id tls.CurveID) string {
	if id == 0 {
		return groupNone
	}
	name := id.String()
	if strings.HasPrefix(name, "CurveID(") {
		return groupOther
	}
	return name
}

// Record counts the completed handshake cs on channel and logs its group.
// remote is the address of the peer, for the log. It can be nil.
func Record(channel string, cs tls.ConnectionState, remote net.Addr) {
	group := GroupLabel(cs.CurveID)
	Handshakes.WithLabelValues(channel, group).Inc()
	addr := ""
	if remote != nil {
		addr = remote.String()
	}
	slog.Debug("TLS handshake completed",
		slog.String("channel", channel),
		slog.String("group", group),
		slog.String("remote", addr))
}
