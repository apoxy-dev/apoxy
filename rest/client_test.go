package rest

import (
	"cmp"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// TestRemoteUser checks that WithRemoteUser sets X-Remote-User on the requests
// to a loopback server, and that a client with no remote user sends none.
func TestRemoteUser(t *testing.T) {
	got := make(chan []string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Values(remoteUserHeader)
	}))
	t.Cleanup(srv.Close)
	k8sConfig := &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}
	base := []Option{WithBaseURL(srv.URL), WithBaseHost("localhost"), WithProjectID(uuid.New())}

	cases := []struct {
		name string
		opts []Option
		// noSendRequest is true with WithK8sConfig, which sets no base URL.
		noSendRequest bool
		want          []string
	}{
		{name: "remote user", opts: append(base, WithRemoteUser("local:alice")), want: []string{"local:alice"}},
		{name: "no remote user", opts: base},
		{name: "remote user with a Kubernetes config", opts: []Option{WithK8sConfig(k8sConfig), WithRemoteUser("local:alice")}, noSendRequest: true, want: []string{"local:alice"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewAPIClient(tc.opts...)
			require.NoError(t, err)

			httpClient, err := rest.HTTPClientFor(c.RESTConfig)
			require.NoError(t, err)
			resp, err := httpClient.Get(c.RESTConfig.Host + "/apis")
			require.NoError(t, err)
			resp.Body.Close()
			require.Equal(t, tc.want, <-got, "API client")

			if tc.noSendRequest {
				return
			}
			resp, err = c.SendRequest(http.MethodGet, "/apis", nil)
			require.NoError(t, err)
			resp.Body.Close()
			require.Equal(t, tc.want, <-got, "SendRequest")
		})
	}
	require.Nil(t, k8sConfig.WrapTransport, "the config of WithK8sConfig changed")
}

// recorder records the requests that it gets. It redirects the first request
// to redirect, if not empty.
type recorder struct {
	redirect string
	reqs     []*http.Request
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.reqs = append(r.reqs, req)
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: req}
	if r.redirect != "" && len(r.reqs) == 1 {
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", r.redirect)
	}
	return resp, nil
}

// remoteUserValues returns the values of X-Remote-User in h for each case form
// of the key, as a server that ignores the case reads them.
func remoteUserValues(h http.Header) []string {
	var out []string
	for k, v := range h {
		if strings.EqualFold(k, remoteUserHeader) {
			out = append(out, v...)
		}
	}
	return out
}

// TestRemoteUserOnlyToLoopback checks that X-Remote-User goes only to loopback
// hosts, also after a redirect, and that the request of the caller stays the same.
func TestRemoteUserOnlyToLoopback(t *testing.T) {
	c, err := NewAPIClient(WithBaseURL("https://localhost:8443"), WithBaseHost("localhost"), WithProjectID(uuid.New()), WithRemoteUser("local:alice"))
	require.NoError(t, err)
	alice := []string{"local:alice"}

	cases := []struct {
		name     string
		url      string
		redirect string
		// callerHeader is the X-Remote-User of the request of the caller,
		// put in the header map with the key callerKey (canonical if empty).
		callerHeader, callerKey string
		want                    []string
	}{
		{name: "localhost", url: "https://localhost:8443/apis", want: alice},
		{name: "loopback IPv4", url: "https://127.0.0.2:8443/apis", want: alice},
		{name: "loopback IPv6", url: "https://[::1]:8443/apis", want: alice},
		{name: "public host", url: "https://api.example.com/apis"},
		{name: "private IP", url: "https://10.0.0.1:8443/apis"},
		{name: "redirect to a public host", url: "https://localhost:8443/apis", redirect: "https://api.example.com/x"},
		{name: "redirect to localhost", url: "https://localhost:8443/apis", redirect: "https://localhost:8443/x", want: alice},
		{name: "public host, caller header", url: "https://api.example.com/apis", callerHeader: "admin"},
		{name: "localhost, caller header", url: "https://localhost:8443/apis", callerHeader: "admin", want: alice},
		{name: "redirect to a public host, caller header", url: "https://localhost:8443/apis", redirect: "https://api.example.com/x", callerHeader: "admin"},
		{name: "public host, caller header in upper case", url: "https://api.example.com/apis", callerHeader: "admin", callerKey: "X-REMOTE-USER"},
		{name: "localhost, caller header in lower case", url: "https://localhost:8443/apis", callerHeader: "admin", callerKey: "x-remote-user", want: alice},
		{name: "redirect to a public host, caller header in upper case", url: "https://localhost:8443/apis", redirect: "https://api.example.com/x", callerHeader: "admin", callerKey: "X-REMOTE-USER"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recorder{redirect: tc.redirect}
			client := &http.Client{Transport: c.RESTConfig.WrapTransport(rec)}
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			require.NoError(t, err)
			key := cmp.Or(tc.callerKey, remoteUserHeader)
			if tc.callerHeader != "" {
				req.Header[key] = []string{tc.callerHeader}
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			resp.Body.Close()

			wantReqs := 1
			if tc.redirect != "" {
				wantReqs = 2
				require.Equal(t, alice, remoteUserValues(rec.reqs[0].Header), "first request")
			}
			require.Len(t, rec.reqs, wantReqs)
			require.Equal(t, tc.want, remoteUserValues(rec.reqs[len(rec.reqs)-1].Header))
			if tc.callerHeader != "" {
				require.Equal(t, []string{tc.callerHeader}, req.Header[key], "the request of the caller changed")
			} else {
				require.Empty(t, remoteUserValues(req.Header), "the request of the caller changed")
			}
		})
	}
}
