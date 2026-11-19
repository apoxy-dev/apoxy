package apiserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	kuser "k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
)

// TestAPIServerIntegrationClientCertRequest checks that the server asks for a
// client certificate, accepts none, and lets only the authenticator decide.
func TestAPIServerIntegrationClientCertRequest(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "client-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	provider, err := dynamiccertificates.NewStaticCAContent("client-ca", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	require.NoError(t, err)

	// The client certificate is from a different CA: the handshake does not
	// check it.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafTmpl, leafKey.Public(), leafKey)
	require.NoError(t, err)
	otherCert := &tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	leafTmpl.SerialNumber = big.NewInt(3)
	caLeafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	require.NoError(t, err)
	caCert := &tls.Certificate{Certificate: [][]byte{caLeafDER}, PrivateKey: leafKey}

	var mu sync.Mutex
	peers := map[string]int{}
	authn := authenticator.RequestFunc(func(req *http.Request) (*authenticator.Response, bool, error) {
		if c := req.Header.Get("X-Test-Case"); c != "" {
			n := 0
			if req.TLS != nil {
				n = len(req.TLS.PeerCertificates)
			}
			mu.Lock()
			peers[c] = n
			mu.Unlock()
		}
		if req.Header.Get("X-Test-Refuse") != "" {
			return nil, false, nil
		}
		return &authenticator.Response{User: &kuser.DefaultInfo{Name: "test", Groups: []string{kuser.SystemPrivilegedGroup}}}, true, nil
	})
	srv := startTestServer(t, WithSimpleAuth(), WithAuthenticator(authn), WithClientCertRequest(provider))
	t.Cleanup(srv.cancel)

	forged := map[string]string{"X-Remote-User": "admin", "X-Remote-Group": kuser.SystemPrivilegedGroup}
	cases := []struct {
		name       string
		cert       *tls.Certificate
		refuse     bool
		headers    map[string]string
		wantStatus int
		wantPeers  int
	}{
		{name: "with-certificate", cert: otherCert, wantStatus: http.StatusOK, wantPeers: 1},
		{name: "without-certificate", wantStatus: http.StatusOK, wantPeers: 0},
		{name: "refused-certificate-of-the-ca", cert: caCert, refuse: true, wantStatus: http.StatusUnauthorized, wantPeers: 1},
		{name: "refused-certificate-of-the-ca-with-headers", cert: caCert, refuse: true, headers: forged, wantStatus: http.StatusUnauthorized, wantPeers: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var acceptable [][]byte
			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true,
					GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
						acceptable = cri.AcceptableCAs
						if tc.cert != nil {
							return tc.cert, nil
						}
						return &tls.Certificate{}, nil
					},
				}},
			}
			req, err := http.NewRequest(http.MethodGet, "https://"+srv.addr+"/version", nil)
			require.NoError(t, err)
			req.Header.Set("X-Test-Case", tc.name)
			if tc.refuse {
				req.Header.Set("X-Test-Refuse", "1")
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			resp.Body.Close()
			require.Equal(t, tc.wantStatus, resp.StatusCode)

			found := false
			for _, name := range acceptable {
				if bytes.Equal(name, ca.RawSubject) {
					found = true
				}
			}
			require.True(t, found, "the certificate request does not name the client CA")
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tc.wantPeers, peers[tc.name])
		})
	}
}
