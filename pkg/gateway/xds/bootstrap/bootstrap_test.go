package bootstrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"testing"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	protov2 "google.golang.org/protobuf/proto"
	"sigs.k8s.io/yaml"

	"github.com/apoxy-dev/apoxy/pkg/gateway/utils/proto"
)

func TestGetRenderedBootstrapConfig(t *testing.T) {
	origDetector := defaultDetector
	defer func() { defaultDetector = origDetector }()

	mockReader := &MockFileReader{
		files: map[string][]byte{
			"/sys/fs/cgroup/memory.max": []byte("2147483648\n"),
		},
	}
	mockDetector := NewCgroupMemoryDetector()
	mockDetector.fileReader = mockReader
	defaultDetector = mockDetector
	result := GetCgroupMemoryLimit()
	assert.Equal(t, uint64(2147483648), result)

	cases := []struct {
		name            string
		overrideOptions []BootstrapOption
	}{
		{
			name: "overload-manager",
			overrideOptions: []BootstrapOption{
				WithOverloadMaxHeapSizeBytes(1073741824), // 1GB
				WithOverloadMaxActiveConnections(50000),
			},
		},
		{
			name: "overload-manager-cgroup",
			overrideOptions: []BootstrapOption{
				WithOverloadMaxActiveConnections(50000),
			},
		},
		{
			name: "otel-metrics",
			overrideOptions: []BootstrapOption{
				WithOtelMetricSink("otel-collector.monitoring.svc", 4317),
				WithStatsFlushInterval(15 * time.Second),
				WithOverloadMaxActiveConnections(50000),
			},
		},
		{
			name: "otel-metrics-identity",
			overrideOptions: []BootstrapOption{
				WithOtelMetricSink("otel-collector.monitoring.svc", 4317),
				WithMetricSinkIdentity("my-proxy", "backplane-0", "3a1b2c4d-0000-0000-0000-000000000000"),
				WithOverloadMaxActiveConnections(50000),
			},
		},
		{
			name: "watchdog-custom",
			overrideOptions: []BootstrapOption{
				WithWatchdogTimeouts(500*time.Millisecond, 2*time.Second),
				WithOverloadMaxActiveConnections(50000),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := GetRenderedBootstrapConfig(tc.overrideOptions...)
			require.NoError(t, err)

			if *overrideTestData {
				// nolint:gosec
				err = os.WriteFile(path.Join("testdata", "render", fmt.Sprintf("%s.yaml", tc.name)), []byte(got), 0644)
				require.NoError(t, err)
				return
			}

			expected, err := readTestData(tc.name)
			require.NoError(t, err)
			assert.Equal(t, expected, got)

			// The golden is compared as a string, so it can drift into YAML
			// that Envoy rejects without any test noticing. Parse it as a
			// bootstrap proto to keep the render honest.
			require.NoError(t, proto.FromYAML([]byte(got), &bootstrapv3.Bootstrap{}))
		})
	}
}

func readTestData(caseName string) (string, error) {
	filename := path.Join("testdata", "render", fmt.Sprintf("%s.yaml", caseName))

	b, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// TestMetricSinkIdentityTags checks the fixed stats tags the identity renders.
// A self-hosted install has no project, which leaves that tag out.
func TestMetricSinkIdentityTags(t *testing.T) {
	cases := []struct {
		name string
		opts []BootstrapOption
		want map[string]string
	}{
		{
			name: "no identity adds no tags",
			opts: []BootstrapOption{WithOtelMetricSink("otel-collector", 4317)},
		},
		{
			name: "identity with a project",
			opts: []BootstrapOption{
				WithOtelMetricSink("otel-collector", 4317),
				WithMetricSinkIdentity("my-proxy", "backplane-0", "project-1"),
			},
			want: map[string]string{
				"apoxy.proxy":      "my-proxy",
				"apoxy.replica":    "backplane-0",
				"apoxy.project_id": "project-1",
			},
		},
		{
			name: "identity without a project leaves the tag out",
			opts: []BootstrapOption{
				WithOtelMetricSink("otel-collector", 4317),
				WithMetricSinkIdentity("my-proxy", "backplane-0", ""),
			},
			want: map[string]string{
				"apoxy.proxy":   "my-proxy",
				"apoxy.replica": "backplane-0",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := GetRenderedBootstrapConfig(tc.opts...)
			require.NoError(t, err)

			var bs bootstrapv3.Bootstrap
			require.NoError(t, proto.FromYAML([]byte(got), &bs))

			tags := map[string]string{}
			for _, tag := range bs.GetStatsConfig().GetStatsTags() {
				tags[tag.GetTagName()] = tag.GetFixedValue()
			}
			if len(tc.want) == 0 {
				assert.Empty(t, tags)
				return
			}
			assert.Equal(t, tc.want, tags)
		})
	}
}

// TestXdsClientCert renders a bootstrap with an xDS client certificate and
// checks that Envoy reads the certificate through a valid SDS file.
func TestXdsClientCert(t *testing.T) {
	cases := []struct {
		name string
		host string
		tls  bool
		// relative gives the certificate and SDS paths relative to the
		// directory of the process.
		relative bool
		// secretName is the SDS file name; the default is xds-client-cert.yaml.
		secretName   string
		wantWriteErr bool
		wantSecret   bool
		// wantAuthority is the ADS authority; the default is project.xds.example.com.
		wantAuthority string
	}{
		{name: "with TLS", host: "project.xds.example.com", tls: true, wantSecret: true},
		{name: "host with a final dot", host: "project.xds.example.com.", tls: true, wantSecret: true},
		{name: "relative paths", host: "project.xds.example.com", tls: true, relative: true, wantSecret: true},
		{name: "without TLS", host: "project.xds.example.com", tls: false, wantSecret: false},
		{name: "host with a final dot without TLS", host: "project.xds.example.com.", tls: false,
			wantSecret: false, wantAuthority: "project.xds.example.com."},
		{name: "secret path with no YAML suffix", host: "project.xds.example.com", tls: true,
			secretName: "xds-client-cert", wantWriteErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secretName := tc.secretName
			if secretName == "" {
				secretName = "xds-client-cert.yaml"
			}
			base := t.TempDir()
			certDir, secretPath := filepath.Join(base, "certs"), filepath.Join(base, secretName)
			require.NoError(t, os.Mkdir(certDir, 0o700))
			dir, secretArg := certDir, secretPath
			if tc.relative {
				t.Chdir(base)
				dir, secretArg = "certs", secretName
			}
			certPath, keyPath, wantChain := writeTestKeyPair(t, dir)

			opts := []BootstrapOption{
				WithXdsServerHost(tc.host),
				WithXdsServerPort(443),
				WithXdsClientCert(XdsClientCert{CertChainPath: certPath, KeyPath: keyPath, SecretPath: secretArg}),
			}
			if tc.tls {
				opts = append(opts, WithXdsTLS())
			}
			if tc.wantWriteErr {
				require.Error(t, WriteXdsClientCertSecret(opts...))
				return
			}
			require.NoError(t, WriteXdsClientCertSecret(opts...))
			got, err := GetRenderedBootstrapConfig(opts...)
			require.NoError(t, err)

			var bs bootstrapv3.Bootstrap
			require.NoError(t, strictFromYAML([]byte(got), &bs))
			require.NoError(t, bs.ValidateAll())

			// With TLS, the ADS authority is the host with no final dot.
			wantAuthority := tc.wantAuthority
			if wantAuthority == "" {
				wantAuthority = "project.xds.example.com"
			}
			ads := bs.GetDynamicResources().GetAdsConfig().GetGrpcServices()
			require.Len(t, ads, 1)
			assert.Equal(t, wantAuthority, ads[0].GetEnvoyGrpc().GetAuthority())

			var cluster *clusterv3.Cluster
			for _, c := range bs.GetStaticResources().GetClusters() {
				if c.GetName() == "xds_cluster" {
					cluster = c
				}
			}
			require.NotNil(t, cluster)

			if !tc.wantSecret {
				assert.Nil(t, cluster.GetTransportSocket())
				_, err := os.Stat(secretPath)
				assert.True(t, os.IsNotExist(err), "no SDS file is written without TLS")
				return
			}

			var upstream tlsv3.UpstreamTlsContext
			require.NoError(t, cluster.GetTransportSocket().GetTypedConfig().UnmarshalTo(&upstream))
			// Envoy must accept only a server certificate for the xDS host, with
			// no final dot.
			assert.Equal(t, "project.xds.example.com", upstream.GetSni())
			sans := upstream.GetCommonTlsContext().GetValidationContext().GetMatchTypedSubjectAltNames()
			require.Len(t, sans, 1)
			assert.Equal(t, tlsv3.SubjectAltNameMatcher_DNS, sans[0].GetSanType())
			assert.Equal(t, "project.xds.example.com", sans[0].GetMatcher().GetExact())
			sds := upstream.GetCommonTlsContext().GetTlsCertificateSdsSecretConfigs()
			require.Len(t, sds, 1)
			assert.Equal(t, secretPath, sds[0].GetSdsConfig().GetPathConfigSource().GetPath())

			data, err := os.ReadFile(secretPath)
			require.NoError(t, err)
			var resp discoveryv3.DiscoveryResponse
			require.NoError(t, strictFromYAML(data, &resp))
			require.Len(t, resp.GetResources(), 1)
			var secret tlsv3.Secret
			require.NoError(t, resp.GetResources()[0].UnmarshalTo(&secret))
			require.NoError(t, secret.ValidateAll())
			assert.Equal(t, sds[0].GetName(), secret.GetName())

			// The SDS file must point at the real key pair, and Envoy must
			// watch the directory where the pair is replaced.
			// Envoy runs in a different directory, so each path is absolute.
			cert := secret.GetTlsCertificate()
			assert.Equal(t, filepath.Join(certDir, "tls.crt"), cert.GetCertificateChain().GetFilename())
			assert.Equal(t, filepath.Join(certDir, "tls.key"), cert.GetPrivateKey().GetFilename())
			pair, err := tls.LoadX509KeyPair(cert.GetCertificateChain().GetFilename(), cert.GetPrivateKey().GetFilename())
			require.NoError(t, err)
			// Envoy sends the leaf and then the intermediate CA.
			assert.Equal(t, wantChain, pair.Certificate)
			assert.Equal(t, certDir, cert.GetWatchedDirectory().GetPath())
		})
	}
}

// strictFromYAML parses YAML into pb and refuses unknown fields, as Envoy does.
func strictFromYAML(content []byte, pb protov2.Message) error {
	j, err := yaml.YAMLToJSON(content)
	if err != nil {
		return err
	}
	return protojson.Unmarshal(j, pb)
}

// writeTestKeyPair writes a client certificate with its intermediate CA, and
// its key, to dir. It returns the paths and the DER of the leaf and the CA.
func writeTestKeyPair(t *testing.T, dir string) (certPath, keyPath string, chain [][]byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "xds-client-ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "xds-client"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	certPath, keyPath = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath, [][]byte{der, caDER}
}
