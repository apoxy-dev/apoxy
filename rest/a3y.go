package rest

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	"k8s.io/client-go/rest"

	"github.com/apoxy-dev/apoxy/build"
)

type A3YClient struct {
}

func addSubdomain(baseURL, subdomain string) (*url.URL, error) {
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(parsedURL.Hostname(), ".")
	parts = append([]string{subdomain}, parts...)
	parsedURL.Host = strings.Join(parts, ".")
	return parsedURL, nil
}

// remoteUserHeader is the identity header of the apiserver
// (pkg/apiserver/auth.UserHeaderKey).
const remoteUserHeader = "X-Remote-User"

// remoteUserTransport sets X-Remote-User on each request to a loopback host,
// also after a redirect, and removes it from requests to other hosts.
type remoteUserTransport struct {
	roundTripper http.RoundTripper
	name         string
}

func (t *remoteUserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	// A key that a caller put in the map directly can have a different case.
	for k := range req.Header {
		if strings.EqualFold(k, remoteUserHeader) {
			delete(req.Header, k)
		}
	}
	if isLoopbackHost(req.URL.Hostname()) {
		req.Header.Set(remoteUserHeader, t.name)
	}
	return t.roundTripper.RoundTrip(req)
}

func (t *remoteUserTransport) WrappedRoundTripper() http.RoundTripper {
	return t.roundTripper
}

// isLoopbackHost reports whether host is localhost or a loopback IP address.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type headerTransport struct {
	roundTripper http.RoundTripper
	apiKey       string
	projectID    uuid.UUID
	host         string
}

var _ utilnet.RoundTripperWrapper = &headerTransport{}

// RoundTrip implements the http.RoundTripper interface.
func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("X-Apoxy-API-Key", t.apiKey)
	req.Header.Set("X-Apoxy-Project-Id", t.projectID.String())
	req.Header.Set("User-Agent", build.UserAgent())
	if t.host != "" {
		req.Host = t.host
	}
	return t.roundTripper.RoundTrip(req)
}

// WrappedRoundTripper implements the utilnet.RoundTripperWrapper interface.
func (t *headerTransport) WrappedRoundTripper() http.RoundTripper {
	return t.roundTripper
}

func newA3YRESTConfig(baseURL, baseHost, apiKey string, projectID uuid.UUID) (*rest.Config, error) {
	url, err := addSubdomain(baseURL, projectID.String())
	if err != nil {
		return nil, err
	}
	config := &rest.Config{
		Host:      fmt.Sprintf("https://%s", url.Host),
		UserAgent: build.UserAgent(),
		Timeout:   10 * time.Second,
	}
	if baseHost != "" {
		config.Host = baseURL
		config.TLSClientConfig = rest.TLSClientConfig{
			Insecure:   true,
			ServerName: fmt.Sprintf("%v.%s", projectID, baseHost),
		}
	}
	config.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		ht := &headerTransport{
			roundTripper: rt,
			apiKey:       apiKey,
			projectID:    projectID,
		}
		if baseHost != "" {
			ht.host = fmt.Sprintf("%v.%s", projectID, baseHost)
		}
		return ht
	}
	return config, nil
}
