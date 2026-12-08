package apilog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

// fakeLabel is an agent label value that a log must not have.
const fakeLabel = "fake-label-for-log-test"

// errConnLost is the error of a lost apiserver connection.
var errConnLost = errors.New("http2: client connection lost")

// TestWriteErrorAttrs checks the log attributes of failed API writes.
func TestWriteErrorAttrs(t *testing.T) {
	const (
		fakeCloseReason = "fake-close-reason-for-log-test"
	)
	cases := []struct {
		name   string
		err    error
		want   string
		hidden []string
	}{
		{
			name: "a refused removal write whose error quotes a label",
			err: fmt.Errorf("failed to write the tunnel node status: %w", apierrors.NewForbidden(
				schema.GroupResource{Group: "core.apoxy.dev", Resource: "tunnelnodes"},
				"tunnel-node", fmt.Errorf("label value %q is not allowed", fakeLabel))),
			want:   "code=403 reason=Forbidden",
			hidden: []string{fakeLabel},
		},
		{
			name: "a refused Tunnel write whose error quotes an agent label",
			err: fmt.Errorf("failed to create the tunnel: %w", apierrors.NewInvalid(
				schema.GroupKind{Group: "vpc.apoxy.dev", Kind: "Tunnel"}, "tunnel-a",
				field.ErrorList{field.Invalid(field.NewPath("metadata", "labels"), fakeLabel, "label is not allowed")})),
			want:   "code=422 reason=Invalid",
			hidden: []string{fakeLabel},
		},
		{
			name: "a URL error with the close reason of a QUIC peer",
			err: fmt.Errorf("failed to write the tunnel node status: %w", &url.Error{
				Op: "Put", URL: "https://fake-apiserver/status",
				Err: &quic.ApplicationError{Remote: true, ErrorCode: 0x10c, ErrorMessage: fakeCloseReason},
			}),
			want:   "kind=write_failed",
			hidden: []string{fakeCloseReason, "fake-apiserver"},
		},
		{
			name: "a canceled write",
			err:  fmt.Errorf("failed to read the tunnel node: %w", context.Canceled),
			want: "kind=canceled",
		},
		{
			name: "a write that timed out",
			err:  &url.Error{Op: "Put", URL: "https://fake-apiserver/status", Err: context.DeadlineExceeded},
			want: "kind=timeout",
		},
		{
			name:   "an error that is not an API error",
			err:    fmt.Errorf("failed to read the tunnel node: %w", errConnLost),
			want:   "kind=write_failed",
			hidden: []string{errConnLost.Error()},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			slog.New(slog.NewTextHandler(&buf, nil)).Error("Failed to write the object",
				WriteErrorAttrs(tc.err)...)
			require.Contains(t, buf.String(), tc.want)
			for _, hidden := range tc.hidden {
				require.NotContains(t, buf.String(), hidden)
			}
		})
	}
}
