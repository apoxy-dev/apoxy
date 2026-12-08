// Package apilog gives the log attributes of API errors.
package apilog

import (
	"context"
	"errors"
	"log/slog"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// WriteErrorAttrs returns the code and reason of an API error, or the kind of another error.
func WriteErrorAttrs(err error) []any {
	var status apierrors.APIStatus
	switch {
	case errors.As(err, &status):
		return []any{
			slog.Int("code", int(status.Status().Code)),
			slog.String("reason", string(apierrors.ReasonForError(err))),
		}
	case errors.Is(err, context.Canceled):
		return []any{slog.String("kind", "canceled")}
	case errors.Is(err, context.DeadlineExceeded):
		return []any{slog.String("kind", "timeout")}
	}
	return []any{slog.String("kind", "write_failed")}
}
