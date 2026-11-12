// SPDX-License-Identifier: AGPL-3.0-only

package netns

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDialContextSlotWait(t *testing.T) {
	// Fill every dial slot so that each call waits for one.
	for i := 0; i < cap(dialSlots); i++ {
		dialSlots <- struct{}{}
	}
	t.Cleanup(func() {
		for len(dialSlots) > 0 {
			<-dialSlots
		}
	})

	cases := []struct {
		name    string
		ctx     func() (context.Context, context.CancelFunc)
		timeout time.Duration
		wantErr func(error) bool
	}{
		{
			name: "canceled context stops the wait",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, cancel
			},
			timeout: time.Minute,
			wantErr: func(err error) bool { return errors.Is(err, context.Canceled) },
		},
		{
			name: "context deadline stops the wait",
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 20*time.Millisecond)
			},
			timeout: time.Minute,
			wantErr: func(err error) bool { return errors.Is(err, context.DeadlineExceeded) },
		},
		{
			name:    "timeout stops the wait",
			ctx:     func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) },
			timeout: 20 * time.Millisecond,
			wantErr: func(err error) bool { return err != nil && strings.Contains(err.Error(), "dial slot") },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := tc.ctx()
			defer cancel()
			start := time.Now()
			conn, err := DialContext(ctx, "/nonexistent", "tcp", "192.0.2.1:80", tc.timeout)
			if conn != nil {
				_ = conn.Close()
				t.Fatal("DialContext returned a conn with no free slot")
			}
			if !tc.wantErr(err) {
				t.Fatalf("DialContext error = %v; want the wait to stop", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("DialContext took %v; want a prompt return", d)
			}
			if got := len(dialSlots); got != cap(dialSlots) {
				t.Fatalf("dial slots in use = %d; want %d (no slot taken or freed)", got, cap(dialSlots))
			}
		})
	}
}
