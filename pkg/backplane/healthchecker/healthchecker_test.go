package healthchecker

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

type checkFunc func() (bool, error)

func (f checkFunc) Check(context.Context) (bool, error) { return f() }

func TestServeHTTP(t *testing.T) {
	pass := checkFunc(func() (bool, error) { return true, nil })
	fail := checkFunc(func() (bool, error) { return false, nil })
	for _, tc := range []struct {
		name  string
		setup func(*AggregatedHealthChecker)
		want  int
	}{
		{name: "no checker", setup: func(*AggregatedHealthChecker) {}, want: http.StatusOK},
		{name: "all pass", setup: func(a *AggregatedHealthChecker) {
			a.Register("a", pass)
			a.Register("b", pass)
		}, want: http.StatusOK},
		{name: "one fails", setup: func(a *AggregatedHealthChecker) {
			a.Register("a", pass)
			a.Register("b", fail)
		}, want: http.StatusServiceUnavailable},
		{name: "one returns an error", setup: func(a *AggregatedHealthChecker) {
			a.Register("a", checkFunc(func() (bool, error) { return true, errors.New("failed") }))
		}, want: http.StatusServiceUnavailable},
		{name: "a checker that is registered during the request fails", setup: func(a *AggregatedHealthChecker) {
			a.Register("a", checkFunc(func() (bool, error) {
				a.Register("b", fail)
				return true, nil
			}))
		}, want: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAggregatedHealthChecker()
			tc.setup(a)
			w := httptest.NewRecorder()
			a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			require.Equal(t, tc.want, w.Code)
		})
	}
}
