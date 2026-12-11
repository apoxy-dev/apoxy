package socksproxy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseDatagram(t *testing.T) {
	ipv6 := []byte{0xfd, 0x61, 0x70, 0x6f, 0x78, 0x79, 0, 0x12, 0, 0, 0, 0, 0, 0, 0, 9}
	cases := []struct {
		name       string
		in         []byte
		wantErr    bool
		wantFrag   byte
		wantDst    string
		wantHeader int
		wantData   string
	}{
		{name: "IPv4 with data", in: []byte{0, 0, 0, 1, 10, 0, 0, 1, 0, 53, 'h', 'i'}, wantDst: "10.0.0.1:53", wantHeader: 10, wantData: "hi"},
		{name: "IPv4 with no data", in: []byte{0, 0, 0, 1, 10, 0, 0, 1, 0, 53}, wantDst: "10.0.0.1:53", wantHeader: 10},
		{name: "IPv6 with no data", in: append(append([]byte{0, 0, 0, 4}, ipv6...), 0, 7), wantDst: "[fd61:706f:7879:12::9]:7", wantHeader: 22},
		{name: "domain name with no data", in: []byte{0, 0, 0, 3, 3, 'a', '.', 'b', 1, 0}, wantDst: "a.b:256", wantHeader: 10},
		{name: "fragment", in: []byte{0, 0, 1, 1, 10, 0, 0, 1, 0, 53, 'x'}, wantFrag: 1, wantDst: "10.0.0.1:53", wantHeader: 10, wantData: "x"},
		{name: "short IPv4", in: []byte{0, 0, 0, 1, 10, 0, 0, 1, 0}, wantErr: true},
		{name: "short IPv6", in: append([]byte{0, 0, 0, 4}, ipv6...), wantErr: true},
		{name: "short domain name", in: []byte{0, 0, 0, 3, 3, 'a', '.', 'b', 1}, wantErr: true},
		{name: "empty domain name", in: []byte{0, 0, 0, 3, 0, 0, 53}, wantErr: true},
		{name: "unknown address type", in: []byte{0, 0, 0, 2, 10, 0, 0, 1, 0, 53}, wantErr: true},
		{name: "no address type", in: []byte{0, 0, 0}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := parseDatagram(tc.in)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.wantFrag, d.frag)
			require.Equal(t, tc.wantDst, d.dst)
			require.Equal(t, tc.in[:tc.wantHeader], d.header)
			require.Equal(t, tc.wantData, string(d.data))
		})
	}
}
