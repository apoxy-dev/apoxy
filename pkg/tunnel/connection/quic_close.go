package connection

import (
	"errors"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// QUICCloseAttrs returns the type, code and closing side of a QUIC error, or the error itself.
func QUICCloseAttrs(err error) []any {
	var h3Err *http3.Error
	var appErr *quic.ApplicationError
	var transportErr *quic.TransportError
	switch {
	case errors.As(err, &h3Err):
		return []any{"type", "http3", "code", uint64(h3Err.ErrorCode), "remote", h3Err.Remote}
	case errors.As(err, &appErr):
		return []any{"type", "application", "code", uint64(appErr.ErrorCode), "remote", appErr.Remote}
	case errors.As(err, &transportErr):
		return []any{"type", "transport", "code", uint64(transportErr.ErrorCode), "remote", transportErr.Remote}
	}
	return []any{"error", err}
}
