package v1alpha1

import (
	"context"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	runtime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/registry/rest"

	"github.com/apoxy-dev/apoxy/api/resource"
	"github.com/apoxy-dev/apoxy/api/resource/resourcestrategy"
)

const (
	// LabelNetwork is set by the relay on every Tunnel to the name of the
	// VPCNetwork of the attachment. Scopes VPCService selection.
	LabelNetwork = "vpc.apoxy.dev/network"

	// LabelTunnelName is set by the relay to the name that the agent gave.
	// Migration-minted VPCServices select on it so legacy DNS names keep
	// resolving.
	LabelTunnelName = "tunnel.apoxy.dev/name"
)

// TunnelSpec carries the immutable joins of the attachment, set by the owning
// relay at create.
type TunnelSpec struct {
	// The VPCNetwork of the attachment.
	// +required
	NetworkRef VPCNetworkRef `json:"networkRef"`

	// The relay that holds the attachment.
	// +required
	RelayRef RelayRef `json:"relayRef"`
}

type TunnelStatus struct {
	// Overlay addresses of the attachment. The owning relay gives one IPv6 ULA
	// /96 from its leased blocks.
	// +optional
	Addresses []string `json:"addresses,omitempty,omitzero"`

	// IPv6 prefixes behind this attachment that the agent advertises and the
	// relay accepts. The relay refuses a default route, an IPv4 prefix and a
	// prefix that overlaps the VPC.
	// +optional
	AdvertisedRoutes []string `json:"advertisedRoutes,omitempty,omitzero"`
}

var _ resource.StatusSubResource = &TunnelStatus{}

func (ps *TunnelStatus) SubResourceName() string {
	return "status"
}

func (ps *TunnelStatus) CopyTo(obj resource.ObjectWithStatusSubResource) {
	parent, ok := obj.(*Tunnel)
	if ok {
		parent.Status = *ps
	}
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

// +genclient
// +genclient:nonNamespaced
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// Tunnel tracks one VPC attachment of a host - the Endpoints analog to
// VPCService's Service. The relay creates it complete when the host attaches
// and deletes it when the attachment ends. It is never patched in steady
// state and never user-authored. The name is the attachment ID; metadata
// labels carry the agent-declared labels plus the relay identity labels
// (LabelNetwork, LabelTunnelName).
type Tunnel struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Spec is the specification of the attachment.
	// +required
	Spec TunnelSpec `json:"spec,omitempty"`

	// Status is the status of the attachment.
	// +optional
	Status TunnelStatus `json:"status,omitempty"`
}

var (
	_ runtime.Object                       = &Tunnel{}
	_ resource.Object                      = &Tunnel{}
	_ resource.ObjectWithStatusSubResource = &Tunnel{}
	_ rest.SingularNameProvider            = &Tunnel{}
	_ resourcestrategy.TableConverter      = &Tunnel{}
)

func (t *Tunnel) GetObjectMeta() *metav1.ObjectMeta {
	return &t.ObjectMeta
}

func (t *Tunnel) NamespaceScoped() bool {
	return false
}

func (t *Tunnel) New() runtime.Object {
	return &Tunnel{}
}

func (t *Tunnel) NewList() runtime.Object {
	return &TunnelList{}
}

func (t *Tunnel) GetGroupVersionResource() schema.GroupVersionResource {
	return schema.GroupVersionResource{
		Group:    SchemeGroupVersion.Group,
		Version:  SchemeGroupVersion.Version,
		Resource: "tunnels",
	}
}

func (t *Tunnel) IsStorageVersion() bool {
	return true
}

func (t *Tunnel) GetSingularName() string {
	return "tunnel"
}

func (t *Tunnel) GetStatus() resource.StatusSubResource {
	return &t.Status
}

func tunnelColumns() []metav1.TableColumnDefinition {
	return []metav1.TableColumnDefinition{
		{Name: "Name", Type: "string", Format: "name", Description: "Attachment ID"},
		{Name: "Network", Type: "string", Description: "Owning VPCNetwork"},
		{Name: "Relay", Type: "string", Description: "Relay that holds the attachment"},
		{Name: "Addresses", Type: "string", Description: "Overlay addresses"},
		{Name: "Age", Type: "string", Description: "Time since attach"},
	}
}

func tunnelRow(t *Tunnel) metav1.TableRow {
	return metav1.TableRow{
		Cells: []interface{}{
			t.Name,
			t.Spec.NetworkRef.Name,
			t.Spec.RelayRef.Name,
			strings.Join(t.Status.Addresses, ","),
			formatAge(t.CreationTimestamp.Time),
		},
		Object: runtime.RawExtension{Object: t},
	}
}

// ConvertToTable implements rest.TableConvertor that handles table pretty printing.
func (t *Tunnel) ConvertToTable(ctx context.Context, tableOptions runtime.Object) (*metav1.Table, error) {
	table := &metav1.Table{}
	if !noHeaders(tableOptions) {
		table.ColumnDefinitions = tunnelColumns()
	}
	table.Rows = append(table.Rows, tunnelRow(t))
	table.ResourceVersion = t.ResourceVersion
	return table, nil
}

// +kubebuilder:object:root=true
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

// TunnelList contains a list of Tunnel objects.
type TunnelList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Tunnel `json:"items"`
}

var (
	_ resource.ObjectList             = &TunnelList{}
	_ resourcestrategy.TableConverter = &TunnelList{}
)

func (tl *TunnelList) GetListMeta() *metav1.ListMeta {
	return &tl.ListMeta
}

// ConvertToTable implements rest.TableConvertor that handles table pretty printing.
func (tl *TunnelList) ConvertToTable(ctx context.Context, tableOptions runtime.Object) (*metav1.Table, error) {
	table := &metav1.Table{}
	if !noHeaders(tableOptions) {
		table.ColumnDefinitions = tunnelColumns()
	}
	for i := range tl.Items {
		table.Rows = append(table.Rows, tunnelRow(&tl.Items[i]))
	}
	setListMeta(table, &tl.ListMeta)
	return table, nil
}

// TunnelRef is a reference to a Tunnel.
type TunnelRef struct {
	// Name of the Tunnel. Required.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}
