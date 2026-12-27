package kvstore

import (
	"context"
	"errors"
	"fmt"
	stdlog "log"
	"net"
	"net/netip"
	"time"

	"github.com/mitchellh/mapstructure"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/apoxy-dev/apoxy/pkg/log"
)

// listPodsTimeout bounds one pod list, so that an API server that does not
// answer cannot stop the join attempts.
const listPodsTimeout = 5 * time.Second

type k8sProvider struct {
	namespace     string
	labelSelector string
}

// NewK8sServiceDiscovery creates a new k8s service discovery plugin.
func NewK8sServiceDiscovery(namespace, labelSelector string) map[string]interface{} {
	return map[string]interface{}{
		"plugin":        &k8sProvider{},
		"provider":      "k8s",
		"namespace":     namespace,
		"labelSelector": labelSelector,
	}
}

func (p *k8sProvider) Initialize() error { return nil }

func (p *k8sProvider) SetLogger(_ *stdlog.Logger) {}

func (p *k8sProvider) SetConfig(cfg map[string]interface{}) error {
	c := struct {
		Provider      string
		Namespace     interface{}
		LabelSelector interface{}
	}{}
	err := mapstructure.Decode(cfg, &c)
	if err != nil {
		return err
	}

	if c.Provider != "k8s" {
		return fmt.Errorf("provider must be k8s")
	}
	log.Infof("Provider: %s", c.Provider)

	var ok bool
	p.namespace, ok = c.Namespace.(string)
	if !ok {
		return fmt.Errorf("namespace must be a string")
	}
	log.Infof("Namespace: %s", p.namespace)

	p.labelSelector, ok = c.LabelSelector.(string)
	if !ok {
		return fmt.Errorf("labelSelector must be a string")
	}
	log.Infof("LabelSelector: %s", p.labelSelector)

	return nil
}

// DiscoverPeers returns the addresses of the other pods to join. Olric calls it
// for each join attempt, and forms a new cluster when all the attempts fail.
func (p *k8sProvider) DiscoverPeers() ([]string, error) {
	own, err := interfaceAddrs()
	if err != nil {
		return nil, err
	}
	pods, err := p.listPods()
	if err != nil {
		return nil, err
	}
	peers := peerAddrs(pods, own)
	if len(peers) == 0 {
		return nil, errors.New("no peer found")
	}
	log.Infof("Found K/V peers: %v", peers)
	return peers, nil
}

func (p *k8sProvider) listPods() ([]corev1.Pod, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load the in-cluster config: %w", err)
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create the Kubernetes client: %w", err)
	}

	namespace := p.namespace
	if namespace == "" {
		namespace = metav1.NamespaceDefault
	}
	ctx, cancel := context.WithTimeout(context.Background(), listPodsTimeout)
	defer cancel()
	// Set no resource version: the API server then returns the newest state.
	pods, err := client.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: p.labelSelector})
	if err != nil {
		return nil, fmt.Errorf("failed to list the K/V peer pods: %w", err)
	}
	return pods.Items, nil
}

// peerAddrs returns the IP addresses of the Ready pods, or of all the running
// pods when none is Ready: pods that start together must find each other. A
// terminating pod counts, because it stays a member until it exits.
//
// It ignores a pod with an own address. A join to the own pod always succeeds,
// and olric then makes no more attempts.
func peerAddrs(pods []corev1.Pod, own map[netip.Addr]bool) []string {
	var ready, notReady []string
	for i := range pods {
		pod := &pods[i]
		if pod.Status.Phase != corev1.PodRunning {
			continue
		}
		addr, err := netip.ParseAddr(pod.Status.PodIP)
		if err != nil || own[addr.Unmap()] {
			continue
		}
		switch {
		case isTrue(pod, corev1.PodReady):
			ready = append(ready, pod.Status.PodIP)
		case isTrue(pod, corev1.ContainersReady) && len(pod.Spec.ReadinessGates) == 0:
			// The node is dead: the node controller sets only Ready to False.
			// Each dial to this pod would wait for the full timeout.
		default:
			notReady = append(notReady, pod.Status.PodIP)
		}
	}
	if len(ready) > 0 {
		return ready
	}
	return notReady
}

func isTrue(pod *corev1.Pod, condition corev1.PodConditionType) bool {
	for _, c := range pod.Status.Conditions {
		if c.Type == condition {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// interfaceAddrs returns the addresses of this network namespace. They identify
// the own pod also with hostNetwork, where the hostname is not the pod name.
func interfaceAddrs() (map[netip.Addr]bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("failed to read the interface addresses: %w", err)
	}
	own := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
			own[addr.Unmap()] = true
		}
	}
	return own, nil
}

func (p *k8sProvider) Register() error   { return nil }
func (p *k8sProvider) Deregister() error { return nil }
func (p *k8sProvider) Close() error      { return nil }
