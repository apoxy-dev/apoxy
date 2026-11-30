package tunnel

import (
	"testing"
	"time"

	vpcrelay "github.com/apoxy-dev/apoxy/pkg/vpc/relay"
)

func TestRelayVPCPacketSize(t *testing.T) {
	if got := int(relayQUICConfig.InitialPacketSize); got < vpcrelay.MinPacketSize {
		t.Errorf("InitialPacketSize = %d, want %d or more for VPC relay sessions", got, vpcrelay.MinPacketSize)
	}
	if !relayQUICConfig.DisableECN {
		t.Error("relay packets must be Not-ECT")
	}
	if got := relayQUICConfig.MaxIncomingStreams; got < 256 {
		t.Errorf("MaxIncomingStreams = %d, want 256 or more for 128 Attach calls at a time", got)
	}
}

// TestListenConfigKeepAlive checks that the VPC listener keep-alive is the
// liveness probe of agent sessions, and that the idle timeout stays.
func TestListenConfigKeepAlive(t *testing.T) {
	c := (&Relay{vpc: &vpcrelay.Server{}}).vpcListenConfig()
	if c.KeepAlivePeriod != vpcrelay.AgentKeepAlive {
		t.Errorf("keep-alive is %s, want %s", c.KeepAlivePeriod, vpcrelay.AgentKeepAlive)
	}
	if c.MaxIdleTimeout != 15*time.Second {
		t.Errorf("idle timeout is %s, want 15s", c.MaxIdleTimeout)
	}
}
