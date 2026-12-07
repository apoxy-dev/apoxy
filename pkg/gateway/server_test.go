package gateway

import (
	"testing"

	"github.com/envoyproxy/gateway/proto/extension"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials/insecure"
)

type fakeExtensionClient struct {
	extension.EnvoyGatewayExtensionClient
}

func TestExtensionServerFromOptions(t *testing.T) {
	given := &fakeExtensionClient{}
	dial := WithExtensionServer("localhost:1", insecure.NewCredentials(), false)
	dialFailOpen := WithExtensionServer("localhost:1", insecure.NewCredentials(), true)

	cases := []struct {
		name         string
		opts         []ServerOption
		wantNil      bool
		wantGiven    bool
		wantFailOpen bool
	}{
		{name: "no extension", wantNil: true},
		{
			name:         "given client",
			opts:         []ServerOption{WithExtensionClient(given, true)},
			wantGiven:    true,
			wantFailOpen: true,
		},
		{
			name:      "given client with fail-open off",
			opts:      []ServerOption{WithExtensionClient(given, false)},
			wantGiven: true,
		},
		{
			name:         "given client before server address",
			opts:         []ServerOption{WithExtensionClient(given, true), dial},
			wantGiven:    true,
			wantFailOpen: true,
		},
		{
			name:      "given client after server address",
			opts:      []ServerOption{dialFailOpen, WithExtensionClient(given, false)},
			wantGiven: true,
		},
		{name: "server address", opts: []ServerOption{dialFailOpen}, wantFailOpen: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := &serverOptions{}
			for _, opt := range tc.opts {
				opt(o)
			}
			ext, err := o.extensionServer()
			require.NoError(t, err)
			if tc.wantNil {
				require.Nil(t, ext)
				return
			}
			require.NotNil(t, ext)
			require.NotNil(t, ext.EnvoyGatewayExtensionClient)
			_, isGiven := ext.EnvoyGatewayExtensionClient.(*fakeExtensionClient)
			require.Equal(t, tc.wantGiven, isGiven)
			if tc.wantGiven {
				require.Same(t, given, ext.EnvoyGatewayExtensionClient)
			}
			require.Equal(t, tc.wantFailOpen, ext.FailOpen)
		})
	}
}
