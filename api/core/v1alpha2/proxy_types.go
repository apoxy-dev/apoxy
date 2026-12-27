package v1alpha2

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	runtime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/registry/rest"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/apoxy-dev/apoxy/api/resource"
	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
)

const (
	ProxyFinalizer = "proxy.core.apoxy.dev/finalizer"

	// DefaultDrainTimeout is the default duration to drain connections before terminating the proxy.
	// +kubebuilder:validation:Format=duration
	DefaultDrainTimeout = 30 * time.Second
)

// InfraProvider defines the infrastructure provider where the proxy will be deployed.
type InfraProvider string

const (
	// InfraProviderCloud is the cloud provider.
	// This provider deploys proxies within Apoxy Edge.
	InfraProviderCloud InfraProvider = "cloud"
	// InfraProviderKubernetes is the kubernetes provider.
	// This provider is used to deploy the proxy as a kubernetes pod.
	InfraProviderKubernetes InfraProvider = "kubernetes"
	// InfraProviderUnmanaged is the unmanaged provider.
	// This provider is used for proxies that are deployed by users themselves and
	// are not managed by Apoxy Control Plane.
	InfraProviderUnmanaged InfraProvider = "unmanaged"
)

type ShutdownConfig struct {
	// DrainTimeout is the amount of time to wait before terminating the proxy.
	// Defaults to 30s.
	// +optional
	DrainTimeout *metav1.Duration `json:"drainTimeout,omitempty"`

	// MinimumDrainTime is the minimum amount of time to wait before terminating the proxy.
	// This is useful for ensuring downstream loadbalancers have enough time to
	// pick up healthcheck status and drain the backend target.
	// Can not be less than DrainTimeout.
	// Defaults to 30s.
	// +optional
	MinimumDrainTime *metav1.Duration `json:"minimumDrainTime,omitempty"`
}

// ProxyListener holds the settings for the Gateway listeners on one port.
type ProxyListener struct {
	// Port is the port of the Gateway listener that these settings apply to.
	Port gwapiv1.PortNumber `json:"port"`

	// HTTP2 sets the HTTP/2 behavior for client connections on this port.
	// +optional
	HTTP2 *ListenerHTTP2 `json:"http2,omitempty"`
}

// InvalidMessageAction selects what the proxy closes when a client sends an
// invalid HTTP/2 message.
type InvalidMessageAction string

const (
	// InvalidMessageTerminateConnection closes the connection and all its streams.
	InvalidMessageTerminateConnection InvalidMessageAction = "TerminateConnection"
	// InvalidMessageTerminateStream resets only the stream that has the invalid message.
	InvalidMessageTerminateStream InvalidMessageAction = "TerminateStream"
)

// ListenerHTTP2 holds the HTTP/2 settings of one listener port.
type ListenerHTTP2 struct {
	// AllowConnect accepts extended CONNECT (RFC 8441), which carries a
	// WebSocket upgrade over HTTP/2. Defaults to false.
	// +optional
	AllowConnect bool `json:"allowConnect,omitempty"`

	// OnInvalidMessage is the action for an invalid HTTP/2 message.
	// Defaults to TerminateConnection. Use TerminateStream only on a port whose
	// clients are trusted proxies.
	// +optional
	OnInvalidMessage InvalidMessageAction `json:"onInvalidMessage,omitempty"`
}

type ProxyAccessLogs struct {
	// If set, additional fields to add to the default Envoy access logs.
	// Envoy [command operators](https://www.envoyproxy.io/docs/envoy/latest/configuration/observability/access_log/usage#command-operators)
	// can be used as values for fields. Note that attempting to override
	// default fields will not have any effect.
	JSON map[string]string `json:"json,omitempty"`

	// TODO: support additional sinks.
}

type ProxyContentLogs struct {
	// Enable request body content logging.
	RequestBodyEnabled bool `json:"requestBodyEnabled"`

	// Enable response body content logging.
	ResponseBodyEnabled bool `json:"responseBodyEnabled"`
}

type ProxyTracing struct {
	// Enable tracing.
	Enabled bool `json:"enabled"`

	// Additional tags to populate on the traces.
	Tags map[string]ProxyTracingTagValue `json:"tags,omitempty"`
}

// ProxyTracingTagValue defines a tag value to populate on the traces.
type ProxyTracingTagValue struct {
	// Value is a string value for the tag.
	// This may be set with a Header as a fallback/default value.
	Value string `json:"value"`

	// Header is a request header who's value should be set as this tag's value.
	Header string `json:"header"`
}

// ProxyTelementry defines the monitoring configuration for a Proxy.
type ProxyTelementry struct {
	// AccessLogs configures how access logs are handled.
	// Note that access logs cannot be disabled.
	AccessLogs *ProxyAccessLogs `json:"accessLogs,omitempty"`

	// ContentLogs configures how request and response body content are handled.
	// Also refered to as Taps in Envoy. Disabled by default.
	ContentLogs *ProxyContentLogs `json:"contentLogs,omitempty"`

	// Tracing configures how tracing is handled.
	// Disabled by default.
	Tracing *ProxyTracing `json:"tracing,omitempty"`

	// Custom OpenTelemetry collector configuration.
	// Only supported for unmanaged proxies.
	// This must be a ConfigMap or a Secret in the same namespace as Backplane.
	OtelCollectorConfig *LocalObjectReference `json:"otelCollectorConfig,omitempty"`

	// For enabling third party integrations.
	// This is only supported for cloud proxies.
	ThirdPartySinks *ThirdPartySinks `json:"thirdPartySinks,omitempty"`
}

type APIKey struct {
	// Key is the API key.
	Key string `json:"key,omitempty"`

	// KeyData is the base64 encoded API key.
	KeyData []byte `json:"keyData,omitempty"`
}

type ThirdPartySinks struct {
	// AxiomLogs is the API key for Axiom logs.
	AxiomLogs *APIKey `json:"axiomLogs,omitempty"`

	// AxiomTraces is the API key for Axiom traces.
	AxiomTraces *APIKey `json:"axiomTraces,omitempty"`

	// DatadogLogs is the API key for Datadog logs.
	DatadogLogs *APIKey `json:"datadogLogs,omitempty"`

	// DatadogTraces is the API key for Datadog traces.
	DatadogTraces *APIKey `json:"datadogTraces,omitempty"`

	// OpenTelemetrySink is the OpenTelemetry sink.
	OpenTelemetrySinks []OpenTelemetrySink `json:"openTelemetrySinks,omitempty"`
}

// OpenTelemetrySink defines the OpenTelemetry sink.
// This uses oltphttp
type OpenTelemetrySink struct {
	// OTLP Endpoint to send the traces to.
	Endpoint string `json:"endpoint"`

	// Headers to send with the request
	// +optional
	Headers map[string]string `json:"headers,omitempty"`

	// Compression setting
	// +optional
	Compression string `json:"compression,omitempty"`
}

// ProxySpec defines the desired specification of a Proxy.
type ProxySpec struct {
	// Provider is the infrastructure provider where the proxy will be deployed.
	// Defaults to "cloud" provider.
	Provider InfraProvider `json:"provider,omitempty"`

	// Listeners holds settings for the listeners of the Gateways that refer to
	// this Proxy. The port selects the Gateway listener. Each port can have one
	// entry. A Gateway listener with no entry here uses the defaults.
	// +optional
	Listeners []ProxyListener `json:"listeners,omitempty"`

	// Shutdown configuration for the proxy.
	// +optional
	Shutdown *ShutdownConfig `json:"shutdown,omitempty"`

	// Telemetry configures telemetry for the Proxy.
	// +optional
	Telemetry *ProxyTelementry `json:"telemetry,omitempty"`

	// Envoy selects the Envoy binary that unmanaged replicas run.
	// Not configurable for cloud proxies.
	// +optional
	Envoy *EnvoyConfig `json:"envoy,omitempty"`
}

// EnvoyConfig selects the Envoy release for a Proxy.
type EnvoyConfig struct {
	// Version is the Envoy release tag, for example "v1.35.13". The
	// backplane downloads the matching GitHub release unless ReleaseURL is set.
	// +optional
	Version string `json:"version,omitempty"`

	// ReleaseURL is a direct URL of a static Envoy binary. It takes
	// precedence over Version. When "<ReleaseURL>.sha256" exists, the
	// backplane checks the download against it.
	// +optional
	ReleaseURL string `json:"releaseURL,omitempty"`
}

// ReplicaAddressType represents the type of address for a proxy replica.
type ReplicaAddressType string

const (
	// ReplicaExternalIP is the external IP address of the replica reachable by clients.
	ReplicaExternalIP ReplicaAddressType = "ExternalIP"
	// ReplicaInternalIP is the internal/private IP address of the node running the replica.
	ReplicaInternalIP ReplicaAddressType = "InternalIP"
	// ReplicaInternalULA is the internal IPv6 ULA address used for overlay networking.
	ReplicaInternalULA ReplicaAddressType = "InternalULA"
)

// ReplicaAddress represents an address assigned to a proxy replica.
type ReplicaAddress struct {
	// Type of the address.
	Type ReplicaAddressType `json:"type"`

	// Address is the actual address value.
	Address string `json:"address"`
}

// ProxyReplicaStatus defines the status of a proxy replica.
// This is used to track the status of individual proxy replicas.
type ProxyReplicaStatus struct {
	// Name of the replica.
	Name string `json:"name"`

	// Timestamp when the replica connected to the management server.
	ConnectedAt metav1.Time `json:"connectedAt"`

	// Locality specifies the location of the replica.
	// +optional
	Locality string `json:"locality,omitempty,omitzero"`

	// Addresses is a list of addresses assigned to the replica.
	// +optional
	Addresses []ReplicaAddress `json:"addresses,omitempty"`

	// EnvoyRestarts counts Envoy starts after an exit since the backplane started.
	// +optional
	EnvoyRestarts int32 `json:"envoyRestarts,omitempty"`

	// LastEnvoyExit describes the last exit of the Envoy process.
	// +optional
	LastEnvoyExit *EnvoyExit `json:"lastEnvoyExit,omitempty"`
}

// EnvoyExit records one exit of the Envoy process.
type EnvoyExit struct {
	// Time is when the process exited.
	Time metav1.Time `json:"time"`

	// Reason is one of exit, signal, oom_kill, start_failed.
	Reason string `json:"reason"`

	// Code is the exit status for exit, or the signal name for signal and oom_kill.
	// +optional
	Code string `json:"code,omitempty"`
}

// ProxyStatus defines the observed state of Proxy.
type ProxyStatus struct {
	// Addresses is the list of externally-reachable IP addresses for this Proxy.
	// Written by the backplane (shared mode) or apiserver (dedicated mode)
	// from Global Accelerator anycast IPs.
	// +optional
	Addresses []string `json:"addresses,omitempty"`

	// Replicas are statuses of the individual proxy replicas.
	Replicas []*ProxyReplicaStatus `json:"replicas,omitempty"`
}

var _ resource.StatusSubResource = &ProxyStatus{}

func (ps *ProxyStatus) SubResourceName() string {
	return "status"
}

func (ps *ProxyStatus) CopyTo(obj resource.ObjectWithStatusSubResource) {
	parent, ok := obj.(*Proxy)
	if ok {
		parent.Status = *ps
	}
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:subresource:log

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

type Proxy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ProxySpec   `json:"spec,omitempty"`
	Status ProxyStatus `json:"status,omitempty"`
}

var (
	_ runtime.Object                       = &Proxy{}
	_ resource.Object                      = &Proxy{}
	_ resource.ObjectWithStatusSubResource = &Proxy{}
	_ rest.SingularNameProvider            = &Proxy{}
	_ resourcestrategy.TableConverter      = &Proxy{}
)

func (p *Proxy) GetObjectMeta() *metav1.ObjectMeta {
	return &p.ObjectMeta
}

func (p *Proxy) NamespaceScoped() bool {
	return false
}

func (p *Proxy) New() runtime.Object {
	return &Proxy{}
}

func (p *Proxy) NewList() runtime.Object {
	return &ProxyList{}
}

func (p *Proxy) GetGroupVersionResource() schema.GroupVersionResource {
	return schema.GroupVersionResource{
		Group:    SchemeGroupVersion.Group,
		Version:  SchemeGroupVersion.Version,
		Resource: "proxies",
	}
}

func (p *Proxy) IsStorageVersion() bool {
	return true
}

func (p *Proxy) GetSingularName() string {
	return "proxy"
}

func (p *Proxy) GetStatus() resource.StatusSubResource {
	return &p.Status
}

// getProxyStatusSummary returns a summary of proxy status.
func getProxyStatusSummary(status ProxyStatus) string {
	count := len(status.Replicas)
	if count == 0 {
		return "NotReady"
	}
	return fmt.Sprintf("Ready (%d)", count)
}

// getProxyRestarts returns the sum of the Envoy restarts of every replica.
func getProxyRestarts(status ProxyStatus) string {
	var restarts int32
	for _, replica := range status.Replicas {
		restarts += replica.EnvoyRestarts
	}
	return fmt.Sprintf("%d", restarts)
}

func proxyToTable(proxy *Proxy, tableOptions runtime.Object) (*metav1.Table, error) {
	table := &metav1.Table{}

	// Add column definitions (unless NoHeaders is set)
	if opt, ok := tableOptions.(*metav1.TableOptions); !ok || !opt.NoHeaders {
		table.ColumnDefinitions = []metav1.TableColumnDefinition{
			{Name: "Name", Type: "string", Format: "name", Description: "Name of the proxy"},
			{Name: "Provider", Type: "string", Description: "Infrastructure provider"},
			{Name: "Status", Type: "string", Description: "Status of the proxy"},
			{Name: "Restarts", Type: "string", Description: "Envoy restarts over all replicas"},
			{Name: "Telemetry", Type: "string", Description: "Telemetry configuration"},
			{Name: "Age", Type: "string", Description: "Time since creation"},
		}
	}

	// Add row data
	table.Rows = append(table.Rows, metav1.TableRow{
		Cells: []interface{}{
			proxy.Name,
			getProxyProvider(proxy),
			getProxyStatusSummary(proxy.Status),
			getProxyRestarts(proxy.Status),
			getProxyTelemetryInfo(proxy),
			formatAge(proxy.CreationTimestamp.Time),
		},
		Object: runtime.RawExtension{Object: proxy},
	})

	// Set resource version
	table.ResourceVersion = proxy.ResourceVersion

	return table, nil
}

// getProxyProvider returns the infrastructure provider for the proxy
func getProxyProvider(proxy *Proxy) string {
	if proxy.Spec.Provider == "" {
		return string(InfraProviderCloud)
	}
	return string(proxy.Spec.Provider)
}

// getProxyTelemetryInfo returns a summary of telemetry configuration
func getProxyTelemetryInfo(proxy *Proxy) string {
	if proxy.Spec.Telemetry == nil {
		return "Default"
	}

	var features []string

	if proxy.Spec.Telemetry.AccessLogs != nil && len(proxy.Spec.Telemetry.AccessLogs.JSON) > 0 {
		features = append(features, "AccessLogs")
	}

	if proxy.Spec.Telemetry.ContentLogs != nil {
		if proxy.Spec.Telemetry.ContentLogs.RequestBodyEnabled || proxy.Spec.Telemetry.ContentLogs.ResponseBodyEnabled {
			features = append(features, "ContentLogs")
		}
	}

	if proxy.Spec.Telemetry.Tracing != nil && proxy.Spec.Telemetry.Tracing.Enabled {
		features = append(features, "Tracing")
	}

	if len(features) == 0 {
		return "Default"
	}

	return fmt.Sprintf("%v", features)
}

// ConvertToTable implements rest.TableConvertor that handles table pretty printing.
func (p *Proxy) ConvertToTable(ctx context.Context, tableOptions runtime.Object) (*metav1.Table, error) {
	return proxyToTable(p, tableOptions)
}

// +kubebuilder:object:root=true
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// ProxyList contains a list of Proxy objects.
type ProxyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Proxy `json:"items"`
}

var (
	_ resource.ObjectList             = &ProxyList{}
	_ resourcestrategy.TableConverter = &ProxyList{}
)

func (pl *ProxyList) GetListMeta() *metav1.ListMeta {
	return &pl.ListMeta
}

func proxyListToTable(list *ProxyList, tableOptions runtime.Object) (*metav1.Table, error) {
	table := &metav1.Table{}

	// Add column definitions
	if opt, ok := tableOptions.(*metav1.TableOptions); !ok || !opt.NoHeaders {
		table.ColumnDefinitions = []metav1.TableColumnDefinition{
			{Name: "Name", Type: "string", Format: "name", Description: "Name of the proxy"},
			{Name: "Provider", Type: "string", Description: "Infrastructure provider"},
			{Name: "Status", Type: "string", Description: "Status of the proxy"},
			{Name: "Restarts", Type: "string", Description: "Envoy restarts over all replicas"},
			{Name: "Telemetry", Type: "string", Description: "Telemetry configuration"},
			{Name: "Age", Type: "string", Description: "Time since creation"},
		}
	}

	// Add rows for each item
	for i := range list.Items {
		proxy := &list.Items[i]
		table.Rows = append(table.Rows, metav1.TableRow{
			Cells: []interface{}{
				proxy.Name,
				getProxyProvider(proxy),
				getProxyStatusSummary(proxy.Status),
				getProxyRestarts(proxy.Status),
				getProxyTelemetryInfo(proxy),
				formatAge(proxy.CreationTimestamp.Time),
			},
			Object: runtime.RawExtension{Object: proxy},
		})
	}

	// Set list metadata
	table.ResourceVersion = list.ResourceVersion
	table.Continue = list.Continue
	table.RemainingItemCount = list.RemainingItemCount

	return table, nil
}

// ConvertToTable implements rest.TableConvertor that handles table pretty printing.
func (pl *ProxyList) ConvertToTable(ctx context.Context, tableOptions runtime.Object) (*metav1.Table, error) {
	return proxyListToTable(pl, tableOptions)
}
