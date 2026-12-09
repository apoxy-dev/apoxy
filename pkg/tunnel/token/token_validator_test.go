package token_test

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/apoxy-dev/apoxy/pkg/tunnel/token"
)

func TestStaticTokenValidator(t *testing.T) {
	v := token.NewStaticTokenValidator()
	v.SetToken("corp", "s3cret")
	v.SetToken("gone", "whatever")
	v.RemoveToken("gone")

	cases := []struct {
		name    string
		network string
		token   string
		wantErr bool
	}{
		{name: "match", network: "corp", token: "s3cret"},
		{name: "wrong token", network: "corp", token: "nope", wantErr: true},
		{name: "unknown network", network: "other", token: "s3cret", wantErr: true},
		{name: "removed network", network: "gone", token: "whatever", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authz, err := v.Validate(context.Background(), tc.network, tc.token)
			if tc.wantErr {
				require.ErrorIs(t, err, token.ErrUnauthorized)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.network, authz.Network)
			require.Empty(t, authz.AllowedLabelSets)
			require.Empty(t, authz.AllowedRoutes)
		})
	}
}

func TestAuthzResultPermits(t *testing.T) {
	bounded := &token.AuthzResult{
		Network: "corp",
		AllowedLabelSets: []map[string]string{
			{"app": "payments", "env": "prod"},
			{"app": "billing"},
		},
		AllowedRoutes: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("fd00::/64"),
		},
	}
	unbounded := &token.AuthzResult{Network: "corp"}

	routeCases := []struct {
		name  string
		authz *token.AuthzResult
		route string
		want  bool
	}{
		{name: "unbounded permits anything", authz: unbounded, route: "0.0.0.0/0", want: true},
		{name: "contained v4", authz: bounded, route: "10.1.0.0/16", want: true},
		{name: "exact match", authz: bounded, route: "10.0.0.0/8", want: true},
		{name: "wider than allowed", authz: bounded, route: "10.0.0.0/7", want: false},
		{name: "outside allowed", authz: bounded, route: "192.168.0.0/24", want: false},
		{name: "contained v6", authz: bounded, route: "fd00::1/128", want: true},
		{name: "outside v6", authz: bounded, route: "fd01::/64", want: false},
	}
	for _, tc := range routeCases {
		t.Run("route/"+tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.authz.PermitsRoute(netip.MustParsePrefix(tc.route)))
		})
	}

	labelCases := []struct {
		name   string
		authz  *token.AuthzResult
		labels map[string]string
		want   bool
	}{
		{name: "unbounded permits anything", authz: unbounded, labels: map[string]string{"x": "y"}, want: true},
		{name: "subset of first set", authz: bounded, labels: map[string]string{"app": "payments"}, want: true},
		{name: "full first set", authz: bounded, labels: map[string]string{"app": "payments", "env": "prod"}, want: true},
		{name: "subset of second set", authz: bounded, labels: map[string]string{"app": "billing"}, want: true},
		{name: "empty labels always permitted", authz: bounded, labels: nil, want: true},
		{name: "wrong value", authz: bounded, labels: map[string]string{"app": "fraud"}, want: false},
		{name: "extra key beyond any set", authz: bounded, labels: map[string]string{"app": "payments", "team": "x"}, want: false},
		{name: "mix of two sets", authz: bounded, labels: map[string]string{"app": "billing", "env": "prod"}, want: false},
	}
	for _, tc := range labelCases {
		t.Run("labels/"+tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, tc.authz.PermitsLabels(tc.labels))
		})
	}
}
