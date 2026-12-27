package kvstore

import (
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func testPod(ip string, phase corev1.PodPhase, ready corev1.ConditionStatus) corev1.Pod {
	pod := corev1.Pod{Status: corev1.PodStatus{Phase: phase, PodIP: ip}}
	if ready != "" {
		pod.Status.Conditions = []corev1.PodCondition{
			{Type: corev1.PodInitialized, Status: corev1.ConditionTrue},
			{Type: corev1.PodReady, Status: ready},
		}
	}
	return pod
}

func terminating(pod corev1.Pod) corev1.Pod {
	pod.DeletionTimestamp = &metav1.Time{Time: time.Now().Add(time.Hour)}
	return pod
}

func containersReady(pod corev1.Pod, readinessGates ...corev1.PodReadinessGate) corev1.Pod {
	pod.Spec.ReadinessGates = readinessGates
	pod.Status.Conditions = append(pod.Status.Conditions,
		corev1.PodCondition{Type: corev1.ContainersReady, Status: corev1.ConditionTrue})
	return pod
}

func TestPeerAddrs(t *testing.T) {
	const (
		running = corev1.PodRunning
		yes     = corev1.ConditionTrue
		no      = corev1.ConditionFalse
	)

	cases := []struct {
		name string
		pods []corev1.Pod
		own  []string
		want []string
	}{
		{
			name: "no pods",
			own:  []string{"10.0.0.1"},
		},
		{
			name: "only the own pod",
			pods: []corev1.Pod{testPod("10.0.0.1", running, no)},
			own:  []string{"127.0.0.1", "10.0.0.1"},
		},
		{
			name: "own pod still Ready after a container restart",
			pods: []corev1.Pod{testPod("10.0.0.1", running, yes), testPod("10.0.0.2", running, no)},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.2"},
		},
		{
			name: "pods that start together",
			pods: []corev1.Pod{
				testPod("10.0.0.1", running, no),
				testPod("10.0.0.2", running, no),
				testPod("10.0.0.3", running, no),
			},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.2", "10.0.0.3"},
		},
		{
			name: "only the Ready pods when one is Ready",
			pods: []corev1.Pod{
				testPod("10.0.0.1", running, no),
				testPod("10.0.0.2", running, no),
				testPod("10.0.0.3", running, yes),
			},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.3"},
		},
		{
			name: "unknown or absent Ready condition is not Ready",
			pods: []corev1.Pod{
				testPod("10.0.0.2", running, corev1.ConditionUnknown),
				testPod("10.0.0.3", running, ""),
			},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.2", "10.0.0.3"},
		},
		{
			name: "terminating pods, Ready",
			pods: []corev1.Pod{
				terminating(testPod("10.0.0.2", running, yes)),
				testPod("10.0.0.3", running, no),
			},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.2"},
		},
		{
			name: "terminating pods, not Ready",
			pods: []corev1.Pod{terminating(testPod("10.0.0.2", running, no))},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.2"},
		},
		{
			name: "pod on a dead node",
			pods: []corev1.Pod{
				containersReady(testPod("10.0.0.2", running, no)),
				testPod("10.0.0.3", running, no),
			},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.3"},
		},
		{
			name: "pod that waits for a readiness condition of its spec",
			pods: []corev1.Pod{
				containersReady(testPod("10.0.0.2", running, no), corev1.PodReadinessGate{ConditionType: "example.com/ready"}),
			},
			own:  []string{"10.0.0.1"},
			want: []string{"10.0.0.2"},
		},
		{
			name: "pods that do not run or have no IP",
			pods: []corev1.Pod{
				testPod("10.0.0.2", corev1.PodPending, no),
				testPod("10.0.0.3", corev1.PodSucceeded, no),
				testPod("10.0.0.4", corev1.PodFailed, no),
				testPod("", running, yes),
			},
			own: []string{"10.0.0.1"},
		},
		{
			name: "hostNetwork pod on the same node",
			pods: []corev1.Pod{
				testPod("192.168.0.1", running, yes),
				testPod("192.168.0.1", running, no),
				testPod("192.168.0.2", running, no),
			},
			own:  []string{"127.0.0.1", "192.168.0.1", "10.0.0.1"},
			want: []string{"192.168.0.2"},
		},
		{
			name: "IPv6 with a different spelling of the own address",
			pods: []corev1.Pod{
				testPod("fd00:0:0:0::1", running, no),
				testPod("fd00::2", running, no),
			},
			own:  []string{"::1", "fd00::1"},
			want: []string{"fd00::2"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			own := make(map[netip.Addr]bool)
			for _, a := range tc.own {
				own[netip.MustParseAddr(a)] = true
			}
			assert.Equal(t, tc.want, peerAddrs(tc.pods, own))
		})
	}
}

func TestInterfaceAddrs(t *testing.T) {
	own, err := interfaceAddrs()
	require.NoError(t, err)
	// The IPv4 form must match the form that peerAddrs looks up.
	assert.True(t, own[netip.MustParseAddr("127.0.0.1")], "addresses: %v", own)
}
