package tunnel

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	corev1alpha "github.com/apoxy-dev/apoxy/api/core/v1alpha"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/metrics"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/token"
)

// fakeAgentToken is the token that the agent sends in the query of a connect
// request. It is not a real JWT.
const fakeAgentToken = "fake-agent-token-for-log-test"

// These are request values that the handler must not log. fakeHost and
// fakeCapsuleValue fail the parse step; fakeProcessID and fakeAttempt do not parse.
const (
	fakeHost         = "fake-host-for-log-test"
	fakeCapsuleValue = "?2fake-capsule-for-log-test"
	fakeProcessID    = "fake-process-id-for-log-test"
	fakeAttempt      = "fake-attempt-for-log-test"
	fakeKid          = "fake-kid-for-log-test"
)

// unsignedJWT returns a JWT with kid in its header and no valid signature.
func unsignedJWT(kid string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"ES256","typ":"JWT","kid":"`+kid+`"}`)) + "." +
		enc([]byte(`{"sub":"fake-subject","exp":4102444800}`)) + "." + enc([]byte("fake-signature"))
}

// syncBuffer is a bytes.Buffer that is safe for concurrent writes and reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (sb *syncBuffer) Write(data []byte) (int, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.buf.Write(data)
}

func (sb *syncBuffer) String() string {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.buf.String()
}

// captureLogs sends the output of the default slog logger to a buffer at the
// debug level until the test ends.
func captureLogs(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return buf
}

// refuseValidator refuses each token.
type refuseValidator struct{}

func (refuseValidator) Validate(context.Context, string, string) (jwt.Claims, error) {
	return nil, errors.New("token signature is invalid")
}

// receivedPath finds the logged path of a connect request.
var receivedPath = regexp.MustCompile(`msg="Received connection request".* path=(\S+)`)

// TestConnectDoesNotLogToken pins that the logs of a connect request do not contain
// the token in the query of the request URL, or the header values of the request.
func TestConnectDoesNotLogToken(t *testing.T) {
	tunUID := uuid.New()

	// The JWKS endpoint has no keys, so the kid of each token is unknown.
	jwks := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(jwks.Close)
	jwksCtx, cancelJWKS := context.WithCancel(context.Background())
	t.Cleanup(cancelJWKS)
	remoteValidator, err := token.NewRemoteValidator(jwksCtx, []string{jwks.URL})
	require.NoError(t, err)
	unknownKidToken := unsignedJWT(fakeKid)
	procID := uuid.NewString()

	cases := []struct {
		name string
		// known puts the TunnelNode in the tunnel cache of the server.
		known     bool
		validator token.JWTValidator
		// reserve is an agent process ID that holds a slot before the request is sent.
		reserve string
		// edit changes the request before it is sent.
		edit func(req *http.Request)
		// hidden are request values, other than the token, that must not be logged.
		hidden   []string
		wantCode int
		// wantLog is text that the logs must contain, so the test knows how far
		// the request went.
		wantLog string
	}{
		{
			name:      "a request for an unknown tunnel",
			validator: stubValidator{subject: tunUID.String()},
			wantCode:  http.StatusNotFound,
			wantLog:   "Tunnel not found",
		},
		{
			name:      "a request with a token that is not valid",
			known:     true,
			validator: refuseValidator{},
			wantCode:  http.StatusForbidden,
			wantLog:   "Failed to validate token",
		},
		{
			name:      "a request with a token whose kid the validator does not know",
			known:     true,
			validator: remoteValidator,
			edit: func(req *http.Request) {
				query := req.URL.Query()
				query.Set("token", unknownKidToken)
				req.URL.RawQuery = query.Encode()
			},
			hidden:   []string{fakeKid, unknownKidToken},
			wantCode: http.StatusForbidden,
			wantLog:  "reason=unverifiable",
		},
		{
			name:      "a request with a token of another tunnel",
			known:     true,
			validator: stubValidator{subject: uuid.NewString()},
			wantCode:  http.StatusForbidden,
			wantLog:   "Token subject does not match TunnelNode ID",
		},
		{
			name:      "a request whose agent status write fails",
			known:     true,
			validator: stubValidator{},
			wantCode:  http.StatusServiceUnavailable,
			wantLog:   "Failed to add the agent to the tunnel node status",
		},
		{
			// The HTTP/3 server puts the authority of a CONNECT request in all three fields.
			name:      "a request with a host that is not the proxy host",
			known:     true,
			validator: stubValidator{subject: tunUID.String()},
			edit: func(req *http.Request) {
				req.Host, req.URL.Host, req.RequestURI = fakeHost, fakeHost, fakeHost
			},
			hidden:   []string{fakeHost},
			wantCode: http.StatusBadRequest,
			wantLog:  "Failed to parse request",
		},
		{
			// For a GET, the HTTP/3 server sets these fields from the path and the query.
			name:      "a request that is not a CONNECT",
			known:     true,
			validator: stubValidator{subject: tunUID.String()},
			edit: func(req *http.Request) {
				req.Method, req.Proto, req.ProtoMajor, req.ProtoMinor = http.MethodGet, "HTTP/3.0", 3, 0
				req.URL = &url.URL{Path: req.URL.Path, RawQuery: req.URL.RawQuery}
				req.RequestURI = req.URL.RequestURI()
			},
			wantCode: http.StatusBadRequest,
			wantLog:  "parseStatus=405",
		},
		{
			name:      "a request with a capsule header that is not valid",
			known:     true,
			validator: stubValidator{subject: tunUID.String()},
			edit: func(req *http.Request) {
				req.Header.Set(http3.CapsuleProtocolHeader, fakeCapsuleValue)
			},
			hidden:   []string{fakeCapsuleValue},
			wantCode: http.StatusBadRequest,
			wantLog:  "Failed to parse request",
		},
		{
			name:      "a second request of an agent process with an attempt that does not parse",
			known:     true,
			validator: stubValidator{subject: tunUID.String()},
			reserve:   procID,
			edit: func(req *http.Request) {
				query := req.URL.Query()
				query.Set(metrics.QueryParamAgentProcessID, procID)
				query.Set(QueryParamConnAttempt, fakeAttempt)
				req.URL.RawQuery = query.Encode()
			},
			hidden:   []string{fakeAttempt},
			wantCode: http.StatusConflict,
			wantLog:  "agentProcessID=" + procID,
		},
		{
			// The process ID is dropped, so the request does not get the 409 refusal.
			name:      "a second request with a process ID that does not parse",
			known:     true,
			validator: stubValidator{subject: tunUID.String()},
			reserve:   fakeProcessID,
			edit: func(req *http.Request) {
				query := req.URL.Query()
				query.Set(metrics.QueryParamAgentProcessID, fakeProcessID)
				query.Set(QueryParamConnAttempt, fakeAttempt)
				req.URL.RawQuery = query.Encode()
			},
			hidden:   []string{fakeProcessID, fakeAttempt},
			wantCode: http.StatusServiceUnavailable,
			wantLog:  "Failed to add the agent to the tunnel node status",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tn := &corev1alpha.TunnelNode{
				ObjectMeta: metav1.ObjectMeta{Name: "tunnel-node", UID: types.UID(tunUID.String())},
				Status: corev1alpha.TunnelNodeStatus{
					Credentials: &corev1alpha.TunnelNodeCredentials{Token: fakeAgentToken},
				},
			}
			var gets, updates atomic.Int32
			clusterClient := statusWriteClient(t, tn, true, -1, &gets, &updates)

			srv, err := NewTunnelServer(&SingleClusterClientGetter{Client: clusterClient}, tc.validator, nil)
			require.NoError(t, err)
			srv.statusBackoff = testAgentStatusBackoff
			if tc.known {
				srv.tunnels.Set(tunUID.String(), tn)
			}
			if tc.reserve != "" {
				_, ok := srv.agentSlots.tryAcquire(tunUID.String(), tc.reserve, uuid.NewString(), url.Values{})
				require.True(t, ok)
			}

			logs := captureLogs(t)

			// The request context bounds the wait in rejectConnect.
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			defer cancel()
			req := connectRequest(t, ctx, tunUID, uuid.NewString(), 0)
			query := req.URL.Query()
			query.Set("token", fakeAgentToken)
			req.URL.RawQuery = query.Encode()
			req.RequestURI = req.Host
			if tc.edit != nil {
				tc.edit(req)
			}

			rec := httptest.NewRecorder()
			srv.makeSingleConnectHandler(context.Background(), stubQUICConn{})(rec, req)

			require.Equal(t, tc.wantCode, rec.Code)
			out := logs.String()
			require.NotContains(t, out, fakeAgentToken)
			for _, hidden := range tc.hidden {
				require.NotContains(t, out, hidden)
			}
			received := receivedPath.FindStringSubmatch(out)
			require.Len(t, received, 2, "the request is logged")
			require.Equal(t, "/connect/"+tunUID.String(), received[1], "only the path of the URL is logged")
			require.Contains(t, out, tc.wantLog)
		})
	}
}

// TestAgentProcessID pins that a process ID from the query is kept only when it has
// a form that the agent sends, so that raw query text is not logged or used as a label.
func TestAgentProcessID(t *testing.T) {
	cases := []struct {
		name string
		id   string
		want string
	}{
		{name: "a UUID is kept", id: "0b6f1c4e-9a43-4f7e-8d0a-3c2b1a0f9e8d", want: "0b6f1c4e-9a43-4f7e-8d0a-3c2b1a0f9e8d"},
		{name: "32 hex characters of a container ID are kept", id: "4f1d2c3b4a5968778695a4b3c2d1e0f1", want: "4f1d2c3b4a5968778695a4b3c2d1e0f1"},
		{name: "64 hex characters of a container ID from an older agent are kept", id: "4f1d2c3b4a5968778695a4b3c2d1e0f14f1d2c3b4a5968778695a4b3c2d1e0f1", want: "4f1d2c3b4a5968778695a4b3c2d1e0f14f1d2c3b4a5968778695a4b3c2d1e0f1"},
		{name: "65 hex characters are dropped", id: "4f1d2c3b4a5968778695a4b3c2d1e0f14f1d2c3b4a5968778695a4b3c2d1e0f1a", want: ""},
		{name: "no ID stays empty", id: "", want: ""},
		{name: "text that is not an ID is dropped", id: fakeProcessID, want: ""},
		{name: "bytes that are not UTF-8 are dropped", id: "\xff" + fakeAgentToken, want: ""},
		{name: "a UUID between bytes that are not UTF-8 is dropped", id: "\xff0b6f1c4e-9a43-4f7e-8d0a-3c2b1a0f9e8d\xfe", want: ""},
		{name: "a UUID in braces is dropped", id: "{0b6f1c4e-9a43-4f7e-8d0a-3c2b1a0f9e8d}", want: ""},
		{name: "a UUID with a URN prefix is dropped", id: "urn:uuid:0b6f1c4e-9a43-4f7e-8d0a-3c2b1a0f9e8d", want: ""},
		{name: "a UUID with a new line after it is dropped", id: "0b6f1c4e-9a43-4f7e-8d0a-3c2b1a0f9e8d\n", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			query := url.Values{}
			if tc.id != "" {
				query.Set(metrics.QueryParamAgentProcessID, tc.id)
			}
			require.Equal(t, tc.want, agentProcessID(query))
		})
	}
}
