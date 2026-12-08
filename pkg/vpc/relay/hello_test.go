// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp"
	"github.com/apoxy-dev/apoxy/pkg/vpc/relay/dp/aead"
	dpv1 "github.com/apoxy-dev/apoxy/proto/vpc/datapath/v1"
)

// TestHelloStop checks the Hellos in the queue when Run returns.
func TestHelloStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, err := NewRouter(Config{Relay: &dpv1.RelayRef{Id: "relay-1"}, Target: dp.New(dropSend{}, aead.GCM{}), Addresses: noAddresses{}})
		require.NoError(t, err)
		held := []string{"agent-1", "agent-2"}
		release := map[string]chan struct{}{}
		for _, name := range held {
			release[name] = make(chan struct{})
		}
		var got []string
		r.OnAgentHello(func(h AgentHello) {
			<-release[h.Name]
			got = append(got, h.Name)
		})
		ctx, cancel := context.WithCancel(t.Context())
		runDone := make(chan struct{})
		go func() {
			defer close(runDone)
			_ = r.Run(ctx)
		}()
		r.AttachmentStats()
		r.hellos <- AgentHello{Name: "agent-1"}
		r.hellos <- AgentHello{Name: "agent-2"}
		synctest.Wait()
		cancel()
		for _, name := range held {
			synctest.Wait()
			select {
			case <-runDone:
				t.Errorf("Run returned while the host had the Hello of %s", name)
			default:
			}
			close(release[name])
		}
		synctest.Wait()
		select {
		case <-runDone:
		default:
			t.Error("Run did not return after the host took the Hellos")
		}
		assert.Equal(t, held, got)
	})
}
