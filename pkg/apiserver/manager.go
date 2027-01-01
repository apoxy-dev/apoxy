package apiserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/k3s-io/kine/pkg/endpoint"
	"github.com/sirupsen/logrus"
	tclient "go.temporal.io/sdk/client"
	"golang.org/x/sync/errgroup"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/conversion"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/request/union"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/authorization/authorizerfactory"
	authzunion "k8s.io/apiserver/pkg/authorization/union"
	apiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	apiserveropts "k8s.io/apiserver/pkg/server/options"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	"k8s.io/kube-openapi/pkg/common"
	netutils "k8s.io/utils/net"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	"github.com/apoxy-dev/apoxy/api/resource"

	a3yinformers "github.com/apoxy-dev/apoxy/client/informers"
	a3yclient "github.com/apoxy-dev/apoxy/client/versioned"
	a3yscheme "github.com/apoxy-dev/apoxy/client/versioned/scheme"
	"github.com/apoxy-dev/apoxy/config"
	a3yadmission "github.com/apoxy-dev/apoxy/pkg/apiserver/admission"
	"github.com/apoxy-dev/apoxy/pkg/apiserver/auth"
	"github.com/apoxy-dev/apoxy/pkg/apiserver/controllers"
	extensionscontroller "github.com/apoxy-dev/apoxy/pkg/apiserver/extensions"
	"github.com/apoxy-dev/apoxy/pkg/apiserver/gateway"
	"github.com/apoxy-dev/apoxy/pkg/apiserver/migration"
	"github.com/apoxy-dev/apoxy/pkg/apiserver/secretstore"
	serverapiserver "github.com/apoxy-dev/apoxy/pkg/apiserver/server/apiserver"
	builder "github.com/apoxy-dev/apoxy/pkg/apiserver/server/builder"
	"github.com/apoxy-dev/apoxy/pkg/apiserver/watchmux"
	"github.com/apoxy-dev/apoxy/pkg/cryptoutils"
	"github.com/apoxy-dev/apoxy/pkg/gateway/message"
	statusrunner "github.com/apoxy-dev/apoxy/pkg/gateway/status/runner"
	"github.com/apoxy-dev/apoxy/pkg/log"
	apoxynet "github.com/apoxy-dev/apoxy/pkg/tunnel/net"
	tunnet "github.com/apoxy-dev/apoxy/pkg/tunnel/net"
	"github.com/apoxy-dev/apoxy/pkg/tunnel/token"

	computev1alpha1 "github.com/apoxy-dev/apoxy/api/compute/v1alpha1"
	coordinationv1 "github.com/apoxy-dev/apoxy/api/coordination/v1"
	corev1alpha "github.com/apoxy-dev/apoxy/api/core/v1alpha"
	corev1alpha2 "github.com/apoxy-dev/apoxy/api/core/v1alpha2"
	corev1alpha3 "github.com/apoxy-dev/apoxy/api/core/v1alpha3"
	extensionsv1alpha1 "github.com/apoxy-dev/apoxy/api/extensions/v1alpha1"
	extensionsv1alpha2 "github.com/apoxy-dev/apoxy/api/extensions/v1alpha2"
	gatewayv1 "github.com/apoxy-dev/apoxy/api/gateway/v1"
	gatewayv1alpha2 "github.com/apoxy-dev/apoxy/api/gateway/v1alpha2"
	apoxyopenapi "github.com/apoxy-dev/apoxy/api/generated"
	metricsv1alpha1 "github.com/apoxy-dev/apoxy/api/metrics/v1alpha1"
	policyv1alpha1 "github.com/apoxy-dev/apoxy/api/policy/v1alpha1"
	vpcv1alpha1 "github.com/apoxy-dev/apoxy/api/vpc/v1alpha1"
)

const (
	apiserverCA   = "apoxy-apiserver-ca"
	apiserverUser = "apoxy-apiserver"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(computev1alpha1.Install(scheme))
	utilruntime.Must(corev1alpha.Install(scheme))
	utilruntime.Must(corev1alpha2.Install(scheme))
	utilruntime.Must(corev1alpha3.Install(scheme))
	utilruntime.Must(policyv1alpha1.Install(scheme))
	utilruntime.Must(extensionsv1alpha1.Install(scheme))
	utilruntime.Must(extensionsv1alpha2.Install(scheme))
	utilruntime.Must(gatewayv1.Install(scheme))
	utilruntime.Must(gatewayv1alpha2.Install(scheme))
	utilruntime.Must(vpcv1alpha1.Install(scheme))
	utilruntime.Must(metricsv1alpha1.Install(scheme))

	gateway.Install(scheme)
	utilruntime.Must(coordinationv1.AddToScheme(scheme))
}

// registerCrossVersionConversions registers direct singular conversion
// functions between v1alpha and v1alpha2 types that chain through the v1alpha3
// hub. The k8s scheme only supports direct conversion lookups (no multi-hop),
// so when stored v1alpha2 data needs to be served as v1alpha (or vice versa),
// we need explicit conversion functions for each pair.
//
// List-type conversions are auto-registered by the builder after all types are
// in the scheme — see server/builder.registerListConversions.
func registerCrossVersionConversions(s *runtime.Scheme) error {
	if err := s.AddConversionFunc(
		&corev1alpha2.DomainZone{}, &corev1alpha.DomainZone{},
		func(from, to interface{}, _ conversion.Scope) error {
			src := from.(*corev1alpha2.DomainZone)
			dst := to.(*corev1alpha.DomainZone)
			intermediate := &corev1alpha3.DomainZone{}
			if err := src.ConvertToStorageVersion(intermediate); err != nil {
				return err
			}
			return dst.ConvertFromStorageVersion(intermediate)
		},
	); err != nil {
		return err
	}
	if err := s.AddConversionFunc(
		&corev1alpha.DomainZone{}, &corev1alpha2.DomainZone{},
		func(from, to interface{}, _ conversion.Scope) error {
			src := from.(*corev1alpha.DomainZone)
			dst := to.(*corev1alpha2.DomainZone)
			intermediate := &corev1alpha3.DomainZone{}
			if err := src.ConvertToStorageVersion(intermediate); err != nil {
				return err
			}
			return dst.ConvertFromStorageVersion(intermediate)
		},
	); err != nil {
		return err
	}
	return nil
}

func waitForReadyz(url string, timeout time.Duration) error {
	t := time.NewTimer(timeout)
	defer t.Stop()
	retryTimeout := 200 * time.Millisecond
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: retryTimeout,
	}

	for {
		resp, err := client.Get(url + "/readyz")
		if err == nil && resp.StatusCode == http.StatusOK {
			resp.Body.Close()
			return nil
		}
		if resp != nil {
			resp.Body.Close()
		}

		log.Debugf("failed readyz request: %v", err)

		select {
		case <-t.C:
			return errors.New("timed out waiting for readyz")
		case <-time.After(retryTimeout):
		}
	}
}

func waitForAPIService(ctx context.Context, c *rest.Config, groupVersion metav1.GroupVersion, timeout time.Duration) error {
	log.Infof("Waiting for API service %v ...", groupVersion)
	t := time.NewTimer(timeout)
	retryTimeout := 200 * time.Millisecond
	c.GroupVersion = &schema.GroupVersion{Group: groupVersion.Group, Version: groupVersion.Version}
	c.APIPath = "/apis"
	c.NegotiatedSerializer = a3yscheme.Codecs.WithoutConversion()
	client, err := rest.RESTClientFor(c)
	if err != nil {
		return fmt.Errorf("failed to create unversioned REST client: %w", err)
	}

	for {
		r := client.Get().RequestURI(fmt.Sprintf("/apis/%v", groupVersion)).Do(ctx)
		if r.Error() == nil {
			return nil
		}

		log.Debugf("failed to get API service: %v", r.Error())

		select {
		case <-t.C:
			return errors.New("timed out waiting for API service")
		case <-time.After(retryTimeout):
		}
	}
}

func generateSelfSignedCerts(certDir, pairName string) (certFile, keyFile string, caFile string, err error) {
	caCert, serverCert, err := cryptoutils.GenerateSelfSignedTLSCert(apiserverUser)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to generate self-signed certificate: %w", err)
	}

	if err := os.MkdirAll(certDir, 0755); err != nil {
		return "", "", "", fmt.Errorf("failed to create certificate directory: %w", err)
	}

	if err := cryptoutils.SaveCertificatePEM(caCert, certDir, "ca", true); err != nil {
		return "", "", "", fmt.Errorf("failed to save CA certificate: %w", err)
	}

	if err := cryptoutils.SaveCertificatePEM(serverCert, certDir, pairName, false); err != nil {
		return "", "", "", fmt.Errorf("failed to save server certificate: %w", err)
	}

	return filepath.Join(certDir, pairName+".crt"), filepath.Join(certDir, pairName+".key"), filepath.Join(certDir, "ca.crt"), nil
}

// Option is an API server option.
type Option func(*options)

type options struct {
	clientConfig            *rest.Config
	enableSimpleAuth        bool
	authenticator           authenticator.Request
	authorizer              authorizer.Authorizer
	clientCA                dynamiccertificates.CAContentProvider
	enableInClusterAuth     bool
	sqlitePath              string
	sqliteConnArgs          map[string]string
	certPairName, certDir   string
	bindAddress             string
	bindPort                int
	enableKubeAPI           bool
	controllerNames         []string
	additionalControllers   []CreateController
	skipBuiltinControllers  bool
	gcInterval              time.Duration
	jwtPublicKey            []byte
	jwtPrivateKey           []byte
	jwtRefreshThreshold     time.Duration
	jwksHost                string
	jwksPort                int
	resources               []resource.Object
	resourceStoragePrefixes map[schema.GroupVersionResource]string
	proxyIPAM               tunnet.IPAM
	agentIPAM               tunnet.IPAM
	skipVPCNetworkProv      bool
	tokenValidator          token.Validator
	tokenIssuer             token.TokenIssuer
	openAPIDefinitions      common.GetOpenAPIDefinitions
	addToScheme             func(*runtime.Scheme) error
	admissionPlugins        []admissionPlugin
	auditPolicyFile         string
	auditLogPath            string
	auditLogMaxAge          int // days
	auditLogMaxBackups      int
	auditLogMaxSizeMB       int // megabytes
	secretStoreMain         serverapiserver.StorageProvider
	secretStoreValues       serverapiserver.StorageProvider
	secretValuesAuthz       secretstore.ReadAuthz
	maxRequestsInFlight     int
	maxMutatingInFlight     int
	storage                 []gvrStorage
	// kineETCD is the kine backend endpoint, captured in start() so the
	// startup storage migration can read legacy keys directly.
	kineETCD endpoint.ETCDConfig
}

// gvrStorage is one custom storage mount: a StorageProvider and the GVR it is
// served at. Kept as a slice so the mounts install in the order the caller
// gave, which a subresource that shares a parent's provider depends on.
type gvrStorage struct {
	gvr schema.GroupVersionResource
	sp  serverapiserver.StorageProvider
}

// WithStorage mounts sp at gvr. A resource name containing "/" is mounted as a
// subresource. Use it for a group whose storage is not the kine-backed generic
// store -- the metrics.apoxy.dev catalog and its connect subresources, whose
// data lives in an external read model. The kind must already be in the
// apiserver scheme; every metrics.apoxy.dev kind is.
func WithStorage(gvr schema.GroupVersionResource, sp serverapiserver.StorageProvider) Option {
	return func(o *options) {
		o.storage = append(o.storage, gvrStorage{gvr: gvr, sp: sp})
	}
}

// WithSecretStoreStorage overrides the storage backing the SecretStore main
// resource and its values subresource (e.g. Kubernetes-Secret-backed storage
// in hosted deployments). By default both are served from the kine store with
// value redaction on the main resource.
func WithSecretStoreStorage(main, values serverapiserver.StorageProvider) Option {
	return func(o *options) {
		o.secretStoreMain = main
		o.secretStoreValues = values
	}
}

// WithSecretValuesAuthz restricts reads of the secretstores/values
// subresource to identities accepted by allow. The default permits all reads
// (single-node deployments are a single-user trust domain).
func WithSecretValuesAuthz(allow secretstore.ReadAuthz) Option {
	return func(o *options) {
		o.secretValuesAuthz = allow
	}
}

type admissionPlugin struct {
	name    string
	factory admission.Factory
}

// WithMaxRequestsInFlight caps the number of non-mutating and mutating
// requests served concurrently. Requests over the cap are rejected
// immediately with 429 + Retry-After instead of queueing into the backend;
// long-running requests (watches) are exempt. Zero leaves the corresponding
// generic-apiserver default (400 non-mutating / 200 mutating) in place.
//
// This is the load-shedding backstop for kine/SQLite backends: SQLite has a
// single writer, so admitting more concurrent mutations than the backend can
// serialize just queues work into request timeouts. A fast 429 is cheaper for
// the server and tells well-behaved clients to back off.
func WithMaxRequestsInFlight(nonMutating, mutating int) Option {
	return func(o *options) {
		o.maxRequestsInFlight = nonMutating
		o.maxMutatingInFlight = mutating
	}
}

// WithJWTKeys sets the JWT key pair.
func WithJWTKeys(publicKey, privateKey []byte) Option {
	return func(o *options) {
		o.jwtPublicKey = publicKey
		o.jwtPrivateKey = privateKey
	}
}

// WithJWTRefreshThreshold sets the JWT refresh threshold.
func WithJWTRefreshThreshold(threshold time.Duration) Option {
	return func(o *options) {
		o.jwtRefreshThreshold = threshold
	}
}

// WithJWKSHost sets the JWKS host.
func WithJWKSHost(host string) Option {
	return func(o *options) {
		o.jwksHost = host
	}
}

// WithJWKSPort sets the JWKS port.
func WithJWKSPort(port int) Option {
	return func(o *options) {
		o.jwksPort = port
	}
}

// WithTokenValidator sets a custom token validator for the TunnelNodeReconciler.
// If not set, a default InMemoryValidator will be created from the JWT public key.
func WithTokenValidator(v token.Validator) Option {
	return func(o *options) {
		o.tokenValidator = v
	}
}

// WithTokenIssuer sets a custom token issuer for the TunnelNodeReconciler.
// If not set, a default Issuer will be created from the JWT private key.
func WithTokenIssuer(i token.TokenIssuer) Option {
	return func(o *options) {
		o.tokenIssuer = i
	}
}

// WithClientConfig sets the client configuration.
func WithClientConfig(cfg *rest.Config) Option {
	return func(o *options) {
		o.clientConfig = cfg
	}
}

// WithAdditionalController adds an additional controller.
func WithAdditionalController(c CreateController) Option {
	return func(o *options) {
		o.additionalControllers = append(o.additionalControllers, c)
	}
}

// WithSimpleAuth enables authentication.
func WithSimpleAuth() Option {
	return func(o *options) {
		o.enableSimpleAuth = true
	}
}

// WithAuthenticator replaces the request authenticator that simple auth
// installs.
func WithAuthenticator(a authenticator.Request) Option {
	return func(o *options) {
		o.authenticator = a
	}
}

// WithClientCertRequest makes the listener ask each client for a certificate of
// the CAs in ca. The handshake does not check it; the authenticator does.
func WithClientCertRequest(ca dynamiccertificates.CAContentProvider) Option {
	return func(o *options) {
		o.clientCA = ca
	}
}

// WithAuthorizer puts a in front of the allow-all authorizer of simple auth.
// A Deny from a is final. NoOpinion allows the request.
func WithAuthorizer(a authorizer.Authorizer) Option {
	return func(o *options) {
		o.authorizer = a
	}
}

// simpleAuthAuthorizer puts allow-all last so a can deny requests.
// The union stops at the first Allow or Deny.
func simpleAuthAuthorizer(a authorizer.Authorizer) (authorizer.Authorizer, error) {
	allowAll := authorizerfactory.NewAlwaysAllowAuthorizer()
	if a == nil {
		return allowAll, nil
	}
	return authzunion.New(
		authzunion.NamedAuthorizer{AuthorizerName: "server", Authorizer: a},
		authzunion.NamedAuthorizer{AuthorizerName: "allow-all", Authorizer: allowAll},
	)
}

// WithInClusterAuth enables in-cluster authentication.
func WithInClusterAuth() Option {
	return func(o *options) {
		o.enableInClusterAuth = true
	}
}

// WithSQLitePath sets the path to the SQLite database.
// If empty, in-memory database will be used.
func WithSQLitePath(path string) Option {
	return func(o *options) {
		o.sqlitePath = path
	}
}

// WithInMemorySQLite configures the server to use an in-memory SQLite database.
func WithInMemorySQLite() Option {
	return func(o *options) {
		o.sqlitePath = "file::memory:"
	}
}

// WithCerts sets the certificate pair name and directory.
func WithCerts(certPairName, certDir string) Option {
	return func(o *options) {
		o.certPairName = certPairName
		o.certDir = certDir
	}
}

// WithSQLiteConnArgs sets the SQLite connection arguments.
// The default values are:
//
//	cache=shared
//	_journal_mode=WAL
//	_busy_timeout=30000
func WithSQLiteConnArgs(args map[string]string) Option {
	return func(o *options) {
		o.sqliteConnArgs = args
	}
}

// WithBindAddress sets the secure serving bind address.
func WithBindAddress(address string) Option {
	return func(o *options) {
		o.bindAddress = address
	}
}

// WithBindPort sets the secure serving bind port.
func WithBindPort(port int) Option {
	return func(o *options) {
		o.bindPort = port
	}
}

// WithKubeAPI enables the Kubernetes API.
func WithKubeAPI() Option {
	return func(o *options) {
		o.enableKubeAPI = true
	}
}

// WithControllerNames sets the GatewayClass controller names to watch for.
// If not set, defaults to both StandaloneControllerName and LegacyControllerName.
func WithControllerNames(names ...string) Option {
	return func(o *options) {
		o.controllerNames = names
	}
}

// WithGCInterval sets the garbage collection interval.
func WithGCInterval(interval time.Duration) Option {
	return func(o *options) {
		o.gcInterval = interval
	}
}

// WithResource registers a resource obj with APIServer.
// If not provided, default resource set will be used, otherwise
// only the provided resource will be registered.
func WithResource(obj resource.Object) Option {
	return func(o *options) {
		o.resources = append(o.resources, obj)
	}
}

// WithResourceStoragePrefix registers a resource with an internal storage
// prefix that is independent of its public GroupResource. Use this when a
// storage-layout change must not read keys from the previous layout.
func WithResourceStoragePrefix(obj resource.Object, prefix string) Option {
	return func(o *options) {
		o.resources = append(o.resources, obj)
		if o.resourceStoragePrefixes == nil {
			o.resourceStoragePrefixes = make(map[schema.GroupVersionResource]string)
		}
		o.resourceStoragePrefixes[obj.GetGroupVersionResource()] = prefix
	}
}

// WithOpenAPIDefinitions replaces all default schemas. Generate the full
// set with the same Kubernetes packages you use to build the server.
// The server cannot start if it cannot find a required schema by name.
func WithOpenAPIDefinitions(getter common.GetOpenAPIDefinitions) Option {
	return func(o *options) {
		o.openAPIDefinitions = getter
	}
}

// WithProxyIPAM sets the IPAM for proxy.
func WithProxyIPAM(ipam tunnet.IPAM) Option {
	return func(o *options) {
		o.proxyIPAM = ipam
	}
}

// WithAgentIPAM sets the IPAM for agent.
func WithAgentIPAM(ipam tunnet.IPAM) Option {
	return func(o *options) {
		o.agentIPAM = ipam
	}
}

// WithSkipBuiltinControllers skips the built-in controllers (Proxy, TunnelNode, Gateway, etc.)
// and the APIService wait. Use this when you only need the apiserver functionality without
// the full controller set, e.g., for custom apiservers that register their own resource types.
func WithSkipBuiltinControllers() Option {
	return func(o *options) {
		o.skipBuiltinControllers = true
	}
}

// WithSkipTunnelNodeIPAM disables local IPAM allocation in the TunnelNodeReconciler.
// Use this when agent addresses are managed externally (e.g., by an infra-apiserver
// Endpoint watcher that writes addresses to TunnelNode.Status.Agents).
func WithSkipTunnelNodeIPAM() Option {
	return func(o *options) {
		o.agentIPAM = nil
	}
}

// WithSkipVPCNetworkProvisioner disables the built-in (OSS/single-tenant)
// VPCNetwork provisioner. Use this when a VPCNetwork's identity and credential
// are assigned externally — in cloud the overlay /72 comes from an infra-tier
// Network object so that NetworkIDs are unique across projects, which a
// project-local assigner cannot guarantee. Exactly one provisioner must run:
// both would race to write Status.OverlayCIDR.
func WithSkipVPCNetworkProvisioner() Option {
	return func(o *options) {
		o.skipVPCNetworkProv = true
	}
}

// WithAddToScheme registers additional types with the controller-runtime scheme.
// This must be called before Start() to ensure types are available to controllers.
func WithAddToScheme(fn func(*runtime.Scheme) error) Option {
	return func(o *options) {
		o.addToScheme = fn
	}
}

// WithAdmissionPlugin registers an in-process admission plugin with the
// apiserver. The plugin factory is called during server startup and the
// resulting plugin is injected with the Apoxy SharedInformerFactory if it
// implements admission.WantsApoxyInformerFactory.
//
// Plugins run inside the apiserver request chain and can perform
// cross-resource validation or mutation that the per-resource
// resourcestrategy interfaces cannot.
func WithAdmissionPlugin(name string, factory admission.Factory) Option {
	return func(o *options) {
		o.admissionPlugins = append(o.admissionPlugins, admissionPlugin{
			name:    name,
			factory: factory,
		})
	}
}

// WithAuditPolicyFile sets the path to an audit policy YAML file.
// When set, the apiserver will emit audit events filtered by the policy.
func WithAuditPolicyFile(path string) Option {
	return func(o *options) { o.auditPolicyFile = path }
}

// WithAuditLogPath sets the file path for audit log output.
func WithAuditLogPath(path string) Option {
	return func(o *options) { o.auditLogPath = path }
}

// WithAuditLogRotation configures lumberjack-based rotation for the audit log.
func WithAuditLogRotation(maxAgeDays, maxBackups, maxSizeMB int) Option {
	return func(o *options) {
		o.auditLogMaxAge = maxAgeDays
		o.auditLogMaxBackups = maxBackups
		o.auditLogMaxSizeMB = maxSizeMB
	}
}

func defaultResources() []resource.Object {
	// Higher versions need to be registered first as storage resources.
	return []resource.Object{
		&corev1alpha3.DomainRecord{},
		&corev1alpha3.DomainZone{},

		&corev1alpha2.Backend{},
		&corev1alpha2.CloudMonitoringIntegration{},
		&corev1alpha2.DomainZone{},
		&corev1alpha2.Proxy{},

		&corev1alpha.Backend{},
		&corev1alpha.CloudMonitoringIntegration{},
		&corev1alpha.DomainZone{},
		&corev1alpha.SecretStore{},
		&corev1alpha.TunnelNode{},

		&policyv1alpha1.RateLimit{},

		&extensionsv1alpha2.DirectResponse{},
		&extensionsv1alpha2.HTTPRouteFilter{},
		&extensionsv1alpha2.EdgeFunction{},
		&extensionsv1alpha2.EdgeFunctionRevision{},

		&extensionsv1alpha1.EdgeFunction{},
		&extensionsv1alpha1.EdgeFunctionRevision{},

		&computev1alpha1.Service{},
		&computev1alpha1.ServiceRevision{},
		&computev1alpha1.Build{},
		&computev1alpha1.EgressGateway{},
		&computev1alpha1.EgressRoute{},

		&gatewayv1.GatewayClass{},
		&gatewayv1.Gateway{},
		&gatewayv1.HTTPRoute{},
		&gatewayv1.GRPCRoute{},

		&gatewayv1alpha2.TCPRoute{},
		&gatewayv1alpha2.UDPRoute{},
		&gatewayv1alpha2.TLSRoute{},

		&vpcv1alpha1.VPCNetwork{},
		&vpcv1alpha1.VPCService{},
		&vpcv1alpha1.Relay{},
		&vpcv1alpha1.Tunnel{},

		&coordinationv1.Lease{},

		// The metric catalog is the one stored kind of metrics.apoxy.dev. It
		// is a plain kine-backed resource so a recipe is watchable and
		// survives a restart; the rest of the group (sources, series,
		// snapshots) is derived on read and is mounted with WithStorage by the
		// deployment that owns the read model.
		&metricsv1alpha1.Metric{},
	}
}

// defaultOptions returns default options.
func defaultOptions(ctx context.Context) (*options, error) {
	systemULA := tunnet.NewULA(ctx, apoxynet.SystemNetworkID)
	// Agent prefixes are /96 subnets that can embed IPv4 suffixes.
	agentIPAM, err := systemULA.IPAM(ctx, 96)
	if err != nil {
		return nil, fmt.Errorf("failed to create agent IPAM: %w", err)
	}

	// Proxy prefixes are /128 leafs under reserved proxy endpoint.
	epULA, err := systemULA.WithEndpoint(ctx, apoxynet.ProxyEndpointID)
	if err != nil {
		return nil, fmt.Errorf("failed to create proxy endpoint: %w", err)
	}
	proxyIPAM, err := epULA.IPAM(ctx, 128)
	if err != nil {
		return nil, fmt.Errorf("failed to create proxy IPAM: %w", err)
	}

	opts := &options{
		clientConfig: NewClientConfig(),

		sqlitePath: config.ApoxyDir() + "/apoxy.db",
		sqliteConnArgs: map[string]string{
			"cache":         "shared",
			"_journal_mode": "WAL",
			"_busy_timeout": "30000",
		},

		enableSimpleAuth:    false,
		enableInClusterAuth: false,
		certDir:             "",
		certPairName:        "tls",
		bindAddress:         "0.0.0.0",
		bindPort:            8443,

		gcInterval: 10 * time.Minute,

		jwtRefreshThreshold: 24 * time.Hour,
		jwksHost:            "0.0.0.0",
		jwksPort:            8444,

		proxyIPAM: proxyIPAM,
		agentIPAM: agentIPAM,

		// Secret-binding validation is always on: it only rejects writes
		// that would fail at materialization time anyway, with a better
		// error at apply time.
		admissionPlugins: []admissionPlugin{{
			name:    a3yadmission.SecretBindingPluginName,
			factory: a3yadmission.NewSecretBindingPlugin(),
		}},
	}

	// Generate default JWT key pair if not provided
	if opts.jwtPublicKey == nil || opts.jwtPrivateKey == nil {
		var err error
		if opts.jwtPrivateKey, opts.jwtPublicKey, err = cryptoutils.GenerateEllipticKeyPair(); err != nil {
			return nil, fmt.Errorf("failed to generate JWT key pair: %w", err)
		}
	}

	return opts, nil
}

func (o *options) loopbackHost() string {
	ip := net.ParseIP(o.bindAddress)
	if ip != nil && ip.IsUnspecified() {
		return "localhost"
	}
	if o.bindAddress == "" {
		return "localhost"
	}
	return o.bindAddress
}

func (o *options) loopbackHostPort() string {
	return net.JoinHostPort(o.loopbackHost(), strconv.Itoa(o.bindPort))
}

// Manager manages APIServer instance as well as built-in controllers.
type Manager struct {
	ReadyCh chan error

	manager manager.Manager
}

// New creates a new API server manager.
func New() *Manager {
	return &Manager{
		ReadyCh: make(chan error),
	}
}

// Start starts the API server manager with the given options and blocks forever or
// until the context is canceled (whichever comes first).
// It returns an error if the manager fails to start.
// The manager is ready to serve when the ReadyCh channel is closed.
func (m *Manager) Start(
	ctx context.Context,
	gwResources *message.ProviderResources,
	tc tclient.Client,
	opts ...Option,
) error {
	dOpts, err := defaultOptions(ctx)
	if err != nil {
		m.ReadyCh <- err
		return err
	}
	for _, o := range opts {
		o(dOpts)
	}
	if dOpts.resources == nil {
		dOpts.resources = defaultResources()
	}

	if err = start(ctx, dOpts); err != nil {
		m.ReadyCh <- err
		return err
	}
	close(m.ReadyCh)

	// Register additional types with the scheme if provided.
	if dOpts.addToScheme != nil {
		if err := dOpts.addToScheme(scheme); err != nil {
			return fmt.Errorf("failed to add types to scheme: %w", err)
		}
	}

	whSrvOpts := webhook.Options{
		CertDir:  dOpts.certDir,
		CertName: dOpts.certPairName + ".crt",
		KeyName:  dOpts.certPairName + ".key",
	}
	m.manager, err = ctrl.NewManager(dOpts.clientConfig, ctrl.Options{
		Scheme:         scheme,
		LeaderElection: false,
		WebhookServer:  webhook.NewServer(whSrvOpts),
	})
	if err != nil {
		return fmt.Errorf("unable to start manager: %v", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g, ctx := errgroup.WithContext(ctx)

	// Skip built-in controllers if requested. This is useful for custom apiservers
	// that only need the apiserver functionality without the full controller set.
	if !dOpts.skipBuiltinControllers {
		log.Infof("Starting API server built-in controllers")

		if err := waitForAPIService(ctx, m.manager.GetConfig(), corev1alpha2.GroupVersion, 2*time.Minute); err != nil {
			return fmt.Errorf("failed to wait for APIService %s: %v", corev1alpha2.GroupVersion.Group, err)
		}

		// One-shot migration of legacy core/v1alpha2 Tunnel/TunnelAgent objects to
		// the vpc.apoxy.dev group. Runs before the controllers so the VPCNetwork
		// provisioner sees migrated networks on its first reconcile. No-op once no
		// legacy objects remain.
		log.Infof("Running legacy Tunnel storage migration")
		if err := migration.Migrate(ctx, dOpts.kineETCD, dOpts.clientConfig); err != nil {
			return fmt.Errorf("legacy Tunnel storage migration failed: %v", err)
		}

		// Start the Status Runner to write Gateway API resource statuses back to the API server.
		// This subscribes to status updates from the gateway translation pipeline and writes
		// them back to Kubernetes.
		log.Infof("Starting Gateway API Status Runner")
		statusRunner := statusrunner.New(&statusrunner.Config{
			Client:            m.manager.GetClient(),
			ProviderResources: gwResources,
		})
		if err := statusRunner.Start(ctx); err != nil {
			return fmt.Errorf("failed to start status runner: %v", err)
		}

		log.Infof("Registering Proxy controller")
		if err := controllers.NewProxyReconciler(
			ctx,
			m.manager.GetClient(),
			gwResources,
			dOpts.proxyIPAM,
			cancel,
		).SetupWithManager(ctx, m.manager); err != nil {
			return fmt.Errorf("failed to set up Proxy controller: %v", err)
		}

		// Legacy v1alpha1 TunnelNode controller
		log.Infof("Registering TunnelNode controller")
		var tunnelNodeValidator token.Validator
		if dOpts.tokenValidator != nil {
			tunnelNodeValidator = dOpts.tokenValidator
		} else {
			var err error
			tunnelNodeValidator, err = token.NewInMemoryValidator(dOpts.jwtPublicKey)
			if err != nil {
				return fmt.Errorf("failed to create tunnel node validator: %v", err)
			}
		}
		var tunnelNodeIssuer token.TokenIssuer
		if dOpts.tokenIssuer != nil {
			tunnelNodeIssuer = dOpts.tokenIssuer
		} else {
			var err error
			tunnelNodeIssuer, err = token.NewIssuer(dOpts.jwtPrivateKey)
			if err != nil {
				return fmt.Errorf("failed to create tunnel node issuer: %v", err)
			}
		}
		var ipamv4 tunnet.IPAM
		if dOpts.agentIPAM != nil {
			ipamv4 = apoxynet.NewIPAMv4(context.Background())
		}
		tunnelNodeReconciler := controllers.NewTunnelNodeReconciler(
			m.manager.GetClient(),
			tunnelNodeValidator,
			tunnelNodeIssuer,
			dOpts.jwksHost,
			dOpts.jwksPort,
			dOpts.jwtRefreshThreshold,
			dOpts.agentIPAM,
			ipamv4,
		)
		if err := tunnelNodeReconciler.SetupWithManager(m.manager); err != nil {
			return fmt.Errorf("failed to set up TunnelNode controller: %v", err)
		}
		g.Go(func() error {
			if err := tunnelNodeReconciler.ServeJWKS(ctx); err != nil {
				log.Errorf("failed to serve JWKS: %v", err)
				return fmt.Errorf("failed to serve JWKS: %v", err)
			}
			return nil
		})

		log.Infof("Registering Relay lease watcher")
		if err := controllers.NewRelayLeaseWatcher(m.manager.GetClient()).SetupWithManager(m.manager); err != nil {
			return fmt.Errorf("failed to set up Relay lease watcher: %v", err)
		}

		if dOpts.skipVPCNetworkProv {
			log.Infof("Skipping VPCNetwork provisioner (assigned externally)")
		} else {
			log.Infof("Registering VPCNetwork controller")
			if err := controllers.NewVPCNetworkReconciler(m.manager.GetClient()).SetupWithManager(m.manager); err != nil {
				return fmt.Errorf("failed to set up VPCNetwork controller: %v", err)
			}
		}

		log.Infof("Registering VPCService controller")
		if err := controllers.NewVPCServiceReconciler(m.manager.GetClient()).SetupWithManager(m.manager); err != nil {
			return fmt.Errorf("failed to set up VPCService controller: %v", err)
		}

		log.Infof("Registering Gateway controller")
		gwOpts := []gateway.Option{}
		if dOpts.enableKubeAPI {
			gwOpts = append(gwOpts, gateway.WithKubeAPI())
		}
		if len(dOpts.controllerNames) > 0 {
			gwOpts = append(gwOpts, gateway.WithControllerNames(dOpts.controllerNames...))
		}
		if err := gateway.NewGatewayReconciler(
			m.manager.GetClient(),
			gwResources,
			gwOpts...,
		).SetupWithManager(ctx, m.manager); err != nil {
			return fmt.Errorf("failed to set up Gateway controller: %v", err)
		}

		log.Infof("Registering EdgeFunction controller")
		if err := extensionscontroller.NewEdgeFunctionReconciler(
			m.manager.GetClient(),
			m.manager.GetScheme(),
			tc,
		).SetupWithManager(ctx, m.manager); err != nil {
			return fmt.Errorf("failed to set up EdgeFunction controller: %v", err)
		}
		if err := extensionscontroller.NewEdgeFunctionRevisionGCReconciler(
			m.manager.GetClient(),
			m.manager.GetScheme(),
			tc,
			dOpts.gcInterval,
		).SetupWithManager(ctx, m.manager); err != nil {
			return fmt.Errorf("failed to set up EdgeFunctionRevision GC controller: %v", err)
		}
	}

	if len(dOpts.additionalControllers) > 0 {
		log.Infof("Starting API server additional controllers")
		for _, c := range dOpts.additionalControllers {
			if err := c(m.manager.GetClient()).SetupWithManager(ctx, m.manager); err != nil {
				return fmt.Errorf("failed to set up controller: %v", err)
			}
		}
	}

	log.Infof("Starting API server manager")

	g.Go(func() error {
		return m.manager.Start(ctx)
	})

	return g.Wait()
}

// start starts the API server.
func start(
	ctx context.Context,
	opts *options,
) error {
	var (
		genCert         dynamiccertificates.CertKeyContentProvider
		localClientAuth authenticator.Request

		serverCertFile string
		serverKeyFile  string
		serverCAFile   string

		err error
	)

	if opts.certDir == "" {
		log.Infof("No certificate directory provided. Creating self-signed certificate...")
		certDir, err := os.MkdirTemp(os.TempDir(), "apoxy-cert-*")
		if err != nil {
			return fmt.Errorf("failed to create temporary directory for self-signed certificate: %v", err)
		}
		opts.certDir = certDir
		serverCertFile, serverKeyFile, serverCAFile, err = generateSelfSignedCerts(opts.certDir, opts.certPairName)
		if err != nil {
			return fmt.Errorf("failed to generate self-signed certificate: %v", err)
		}
	} else {
		log.Infof("Using certificate pair name %q and directory %q", opts.certPairName, opts.certDir)
		serverCertFile = filepath.Join(opts.certDir, opts.certPairName+".crt")
		if _, err := os.Stat(serverCertFile); err != nil {
			return fmt.Errorf("failed to stat server certificate file %q: %v", serverCertFile, err)
		}
		serverKeyFile = filepath.Join(opts.certDir, opts.certPairName+".key")
		if _, err := os.Stat(serverKeyFile); err != nil {
			return fmt.Errorf("failed to stat server key file %q: %v", serverKeyFile, err)
		}
		serverCAFile = filepath.Join(opts.certDir, "ca.crt")
		if _, err := os.Stat(serverCAFile); err != nil {
			return fmt.Errorf("failed to stat server CA file %q: %v", serverCAFile, err)
		}
	}

	// Create client for communicating with the API server locally.
	var clientConfig *rest.Config
	if opts.enableSimpleAuth {
		w := auth.NewTransportWrapperFunc(apiserverUser, []string{user.SystemPrivilegedGroup}, nil)
		clientConfig = NewClientConfig(
			WithClientHost(opts.loopbackHostPort()),
			WithTransportWrapper(w),
		)
	} else if opts.enableInClusterAuth {
		log.Infof("Using in-cluster configuration")

		genCert, err = dynamiccertificates.NewDynamicServingContentFromFiles("serving-cert", serverCertFile, serverKeyFile)
		if err != nil {
			return fmt.Errorf("failed to create dynamic serving content: %v", err)
		}

		// Generate self-signed client certificate for local client.
		tmpDir, err := os.MkdirTemp(os.TempDir(), "apoxy-client-certs-*")
		if err != nil {
			return fmt.Errorf("failed to create temp dir: %v", err)
		}
		clientCertFile, clientKeyFile, clientCAFile, err := generateSelfSignedCerts(tmpDir, "client")
		if err != nil {
			return fmt.Errorf("failed to generate self-signed certificate: %v", err)
		}
		localClientAuth, err = auth.NewX509Authenticator(clientCAFile)
		if err != nil {
			return fmt.Errorf("failed to create x509 authenticator: %v", err)
		}
		clientConfig = NewClientConfig(
			WithClientHost(opts.loopbackHostPort()),
			WithClientTLSConfig(rest.TLSClientConfig{
				CertFile: clientCertFile,
				KeyFile:  clientKeyFile,
				CAFile:   serverCAFile,
			}),
		)
	} else {
		clientConfig = NewClientConfig(WithClientHost(opts.loopbackHostPort()))
	}

	l := log.New(config.Verbose)
	ctrl.SetLogger(l)
	klog.SetLogger(l)
	// Route kine's logrus output through slog so compaction and other
	// operational messages are visible at the configured log level.
	// Use JSON format for production, plain text for development.
	kineLogLevel := log.InfoLevel
	kineLogFormat := "json"
	if config.Verbose {
		kineLogLevel = log.DebugLevel
		kineLogFormat = "plain"
	}
	logrus.SetOutput(log.NewDefaultLogWriter(kineLogLevel))

	if opts.sqlitePath != "" && !strings.Contains(opts.sqlitePath, ":memory:") {
		if _, err := os.Stat(opts.sqlitePath); os.IsNotExist(err) {
			if err := os.MkdirAll(filepath.Dir(opts.sqlitePath), 0755); err != nil {
				return fmt.Errorf("failed to create database directory: %v", err)
			}
			if _, err := os.Create(opts.sqlitePath); err != nil {
				return fmt.Errorf("failed to create database file: %v", err)
			}
		}
	}
	kineStore, etcdConfig, err := NewKineStorage(ctx, opts.sqlitePath, opts.sqliteConnArgs, kineLogFormat)
	if err != nil {
		return fmt.Errorf("failed to create kine storage: %w", err)
	}
	opts.kineETCD = etcdConfig

	srvBuilder := builder.NewServerBuilder().
		// The GatewayClass reconciler filters its watches on
		// metadata.generation, so every kind it reads must track generation.
		WithGenerationTrackingFor(append(
			[]resource.Object{&computev1alpha1.Service{}},
			gateway.GenerationTrackedObjects()...,
		)...).
		WithAdditionalSchemeInstallers(registerCrossVersionConversions, registerFieldLabelConversions)
	for _, r := range opts.resources {
		if ss, ok := r.(*corev1alpha.SecretStore); ok {
			// SecretStore values are write-only: the main resource is served
			// with value redaction, and the values subresource is the single
			// value I/O path (reads gated by opts.secretValuesAuthz at the
			// authorization layer). Hosted deployments substitute both
			// providers via WithSecretStoreStorage.
			mainSP := opts.secretStoreMain
			valuesSP := opts.secretStoreValues
			if mainSP == nil {
				base := builder.StandardStorageProvider(ss, kineStore, false)
				mainSP = secretstore.RedactedProvider(base)
				valuesSP = secretstore.ValuesProvider(base)
			}
			valuesGVR := ss.GetGroupVersionResource()
			valuesGVR.Resource += "/" + secretstore.ValuesSubResource
			srvBuilder = srvBuilder.
				WithResourceAndStorageProvider(ss, mainSP).
				WithSchemeKinds(corev1alpha.SchemeGroupVersion, &corev1alpha.SecretStoreValues{}).
				WithStorage(valuesGVR, valuesSP)
			continue
		}
		store := kineStore
		if prefix := opts.resourceStoragePrefixes[r.GetGroupVersionResource()]; prefix != "" {
			store = withResourceStoragePrefix(kineStore, prefix)
		}
		srvBuilder = srvBuilder.WithResourceAndStorage(r, store)
	}
	// The metrics.apoxy.dev kinds are always known to the apiserver scheme, so
	// a deployment that owns a ClickHouse read model can mount its own storage
	// with WithStorage. Only the Metric catalog is kine-backed; the sources and
	// the series and snapshot connect results are derived on read, so without a
	// mount the group serves the catalog alone.
	srvBuilder = srvBuilder.
		WithAdditionalSchemeInstallers(metricsv1alpha1.Install).
		WithSchemeKinds(metricsv1alpha1.SchemeGroupVersion, metricsv1alpha1.AllKinds()...).
		// Bodies of the vpcnetworks/enroll and /revoke subresources, which a
		// deployment mounts with WithStorage.
		WithSchemeKinds(vpcv1alpha1.SchemeGroupVersion, &vpcv1alpha1.AgentEnrollment{}, &vpcv1alpha1.AgentRevocation{})
	for _, st := range opts.storage {
		srvBuilder = srvBuilder.WithStorage(st.gvr, st.sp)
	}
	// Use custom OpenAPI definitions if provided, otherwise use the default.
	openAPIGetter := opts.openAPIDefinitions
	if openAPIGetter == nil {
		openAPIGetter = apoxyopenapi.GetOpenAPIDefinitions
	}
	// The WithConfigFns callback runs twice and cannot return an error.
	simpleAuthz, err := simpleAuthAuthorizer(opts.authorizer)
	if err != nil {
		return fmt.Errorf("failed to create the authorizer: %w", err)
	}
	serverOpts, err := srvBuilder.
		WithOpenAPIDefinitions("apoxy", "0.1.0", openAPIGetter).
		DisableAuthorization().
		WithOptionsFns(func(o *builder.ServerOptions) *builder.ServerOptions {
			o.StdErr = io.Discard
			o.StdOut = io.Discard

			o.RecommendedOptions.CoreAPI = nil
			o.RecommendedOptions.Authentication = nil
			o.RecommendedOptions.Authorization = nil

			// Enable admission plugin chain. CoreAPI is nil so the
			// default webhook/lifecycle plugins cannot be used; only
			// custom in-process plugins registered via
			// WithAdmissionPlugin will run.
			admissionOpts := &apiserveropts.AdmissionOptions{
				Plugins:                admission.NewPlugins(),
				RecommendedPluginOrder: make([]string, 0, len(opts.admissionPlugins)),
			}
			for _, p := range opts.admissionPlugins {
				admissionOpts.Plugins.Register(p.name, p.factory)
				admissionOpts.RecommendedPluginOrder = append(
					admissionOpts.RecommendedPluginOrder, p.name)
			}
			o.RecommendedOptions.Admission = admissionOpts

			// Inject the Apoxy SharedInformerFactory into admission
			// plugins that implement WantsApoxyInformerFactory.
			o.RecommendedOptions.ExtraAdmissionInitializers = func(
				c *apiserver.RecommendedConfig,
			) ([]admission.PluginInitializer, error) {
				a3yClient, err := a3yclient.NewForConfig(c.ClientConfig)
				if err != nil {
					return nil, fmt.Errorf("failed to create apoxy client for admission: %w", err)
				}
				a3yFactory := a3yinformers.NewSharedInformerFactory(a3yClient, 0)
				return []admission.PluginInitializer{
					a3yadmission.New(a3yFactory, a3yClient),
				}, nil
			}

			// WithLoopback sets the clock for the certificate expiry check.
			// The API server panics if it creates this check with a nil clock.
			o.RecommendedOptions.SecureServing = (&apiserveropts.SecureServingOptions{
				BindAddress: netutils.ParseIPSloppy(opts.bindAddress),
				BindPort:    opts.bindPort,
				ServerCert: apiserveropts.GeneratableKeyCert{
					GeneratedCert: genCert,
				},
			}).WithLoopback()

			if opts.enableInClusterAuth {
				o.RecommendedOptions.Authentication = apiserveropts.NewDelegatingAuthenticationOptions()
				o.RecommendedOptions.Authentication.RemoteKubeConfigFileOptional = true

				o.RecommendedOptions.Authorization = apiserveropts.NewDelegatingAuthorizationOptions()
				o.RecommendedOptions.Authorization.RemoteKubeConfigFileOptional = true
				o.RecommendedOptions.Authorization.AlwaysAllowPaths = []string{"healthz", watchmux.Path}
				o.RecommendedOptions.Authorization.AlwaysAllowGroups = []string{
					user.SystemPrivilegedGroup,
				}
			} else {
				o.RecommendedOptions.Authentication = nil
				o.RecommendedOptions.Authorization = nil
			}

			if opts.auditPolicyFile != "" {
				o.RecommendedOptions.Audit = apiserveropts.NewAuditOptions()
				o.RecommendedOptions.Audit.PolicyFile = opts.auditPolicyFile
				o.RecommendedOptions.Audit.LogOptions.Path = opts.auditLogPath
				o.RecommendedOptions.Audit.LogOptions.Format = "json"
				if opts.auditLogMaxAge > 0 {
					o.RecommendedOptions.Audit.LogOptions.MaxAge = opts.auditLogMaxAge
				}
				if opts.auditLogMaxBackups > 0 {
					o.RecommendedOptions.Audit.LogOptions.MaxBackups = opts.auditLogMaxBackups
				}
				if opts.auditLogMaxSizeMB > 0 {
					o.RecommendedOptions.Audit.LogOptions.MaxSize = opts.auditLogMaxSizeMB
				}
			}

			return o
		}).
		WithConfigFns(func(c *apiserver.RecommendedConfig) *apiserver.RecommendedConfig {
			c.ClientConfig = clientConfig
			c.SharedInformerFactory = informers.NewSharedInformerFactory(
				kubernetes.NewForConfigOrDie(c.ClientConfig),
				0,
			)
			// TODO: replace this post-hoc nil with
			// o.RecommendedOptions.Features.EnablePriorityAndFairness = false
			// in an optionsFn before ApplyTo. FeatureOptions.ApplyTo sets
			// c.FlowControl = utilflowcontrol.New(...) by default, which
			// registers an APF post-start hook that LISTs FlowSchema /
			// PriorityLevelConfiguration via loopback — APIs this embedded
			// apiserver doesn't serve — failing readyz. Disabling the feature
			// flag is the upstream-intended opt-out (same switch sample-apiserver
			// exposes) and would also let server/start.go drop its second
			// ApplyRecommendedConfigFns pass, since that pass exists only to
			// re-nil this field.
			c.FlowControl = nil

			// With FlowControl nil the handler chain falls back to the plain
			// max-in-flight filter; these caps are what it enforces.
			if opts.maxRequestsInFlight > 0 {
				c.MaxRequestsInFlight = opts.maxRequestsInFlight
			}
			if opts.maxMutatingInFlight > 0 {
				c.MaxMutatingRequestsInFlight = opts.maxMutatingInFlight
			}

			// ApplyTo sets the SecureServing info, so only the second pass
			// of the config fns sees it.
			if opts.clientCA != nil && c.SecureServing != nil {
				if c.SecureServing.ClientCA == nil {
					c.SecureServing.ClientCA = opts.clientCA
				} else {
					c.SecureServing.ClientCA = dynamiccertificates.NewUnionCAContentProvider(c.SecureServing.ClientCA, opts.clientCA)
				}
			}

			if opts.enableSimpleAuth {
				// For simple auth, we use a header authenticator and an always
				// allow authorizer — except reads of secret values, which are
				// restricted per opts.secretValuesAuthz, and requests that
				// opts.authorizer denies.
				authn := opts.authenticator
				if authn == nil {
					authn = auth.NewHeaderAuthenticator()
				}
				c.Authentication.Authenticator = authn
				c.Authorization.Authorizer = secretstore.NewValuesReadAuthorizer(
					simpleAuthz, opts.secretValuesAuthz)
			} else if opts.enableInClusterAuth {
				// For in-cluster auth, we use the default delegating (to the kube-apiserver)
				// authenticator and authorizer.
				// The union authenticator will try authenticators in order until one succeeds.
				c.Authentication.Authenticator = union.New(
					localClientAuth,
					c.Authentication.Authenticator,
				)
				// Secret values stay write-only here too: kube RBAC grants on
				// the aggregated group are commonly wildcards, so without this
				// gate any RBAC-admitted identity could read values back.
				// Default to privileged (loopback) identities only unless the
				// caller configured a broader allow via WithSecretValuesAuthz.
				valuesAuthz := opts.secretValuesAuthz
				if valuesAuthz == nil {
					valuesAuthz = func(u user.Info) bool {
						if u == nil {
							return false
						}
						for _, g := range u.GetGroups() {
							if g == user.SystemPrivilegedGroup {
								return true
							}
						}
						return false
					}
				}
				c.Authorization.Authorizer = secretstore.NewValuesReadAuthorizer(
					c.Authorization.Authorizer, valuesAuthz)
			}

			return c
		}).
		WithoutEtcd().
		Build()
	if err != nil {
		return fmt.Errorf("failed to build APIServer: %w", err)
	}

	if _, err := serverOpts.RunApoxyServer(ctx); err != nil {
		return fmt.Errorf("failed to start APIServer: %w", err)
	}

	if err := waitForReadyz("https://"+opts.loopbackHostPort(), 300*time.Second); err != nil {
		return fmt.Errorf("failed to wait for /readyz endpoint: %v", err)
	}

	log.Infof("APIServer is ready")

	return nil
}
