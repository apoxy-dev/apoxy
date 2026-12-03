package ir

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTLSECDHCurves pins the key exchange groups of listeners and upstreams.
// The default list must keep the classical groups after X25519MLKEM768, so
// that peers without post-quantum support can connect. The Classical list
// must have no post-quantum group.
func TestTLSECDHCurves(t *testing.T) {
	cases := []struct {
		name   string
		curves []string
		want   []string
		wantPQ bool
	}{
		{
			name:   "default for listeners and upstreams",
			curves: DefaultTLSECDHCurves(),
			want:   []string{"X25519MLKEM768", "X25519", "P-256", "P-384"},
			wantPQ: true,
		},
		{
			name:   "classical",
			curves: ClassicalTLSECDHCurves(),
			want:   []string{"X25519", "P-256", "P-384"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.curves)
			var pq bool
			for _, c := range tc.curves {
				if strings.Contains(c, "MLKEM") || strings.Contains(c, "Kyber") {
					pq = true
				}
			}
			require.Equal(t, tc.wantPQ, pq)
		})
	}
}
