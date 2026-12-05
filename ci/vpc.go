package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"dagger/apoxy-cli/internal/dagger"
)

// vpcPkgs are the VPC packages that the VPC test lanes run.
var vpcPkgs = []string{"./pkg/vpc/...", "./proto/vpc/..."}

// vpcPrivilegedPkgRe matches the VPC packages with tests that need root: they make network
// namespaces, TUN and veth devices, AF_XDP sockets and bpffs pins. TestVpcPrivileged runs them.
var vpcPrivilegedPkgRe = regexp.MustCompile(`/pkg/vpc/(agent|relay/dp|transport/psp|transport/udpbatch)$`)

// vpcNoRootTests are tests in the packages that need root that also check a process with no
// CAP_NET_ADMIN. TestVpc runs them, and fails if one of them does not pass.
var vpcNoRootTests = map[string]string{"./pkg/vpc/transport/psp": "TestSockBufs"}

// skipRe finds the names of the tests that skipped in the verbose output of go test.
var skipRe = regexp.MustCompile(`(?m)^\s*--- SKIP: (\S+)`)

// vpcAllowedSkips are the tests, and their subtests, that may skip, with the reason.
var vpcAllowedSkips = map[string]string{
	"TestRoamNetns": "the kernel of the Blacksmith runner has no netem qdisc",
}

// allowedSkip reports whether the test name or a test that holds it is in vpcAllowedSkips.
func allowedSkip(name string) bool {
	for {
		if _, ok := vpcAllowedSkips[name]; ok {
			return true
		}
		i := strings.LastIndex(name, "/")
		if i < 0 {
			return false
		}
		name = name[:i]
	}
}

// TestVpc runs the tests of the VPC packages that need no root, with the race detector and
// BoringSSL. TestVpcPrivileged runs the other VPC packages.
func (m *ApoxyCli) TestVpc(ctx context.Context, src *dagger.Directory) (string, error) {
	return m.testVpc(ctx, src, false)
}

// TestVpcPrivileged runs the tests of the VPC packages that need root, with the race detector,
// BoringSSL and the root capability set, on the kernel of the host.
func (m *ApoxyCli) TestVpcPrivileged(ctx context.Context, src *dagger.Directory) (string, error) {
	return m.testVpc(ctx, src, true)
}

// testVpc runs the VPC packages that vpcPrivilegedPkgRe matches when privileged is true, and the
// other VPC packages when it is false.
func (m *ApoxyCli) testVpc(ctx context.Context, src *dagger.Directory, privileged bool) (string, error) {
	c := m.withBoringSSL(m.BuilderContainer(ctx, src), "")
	out, err := c.WithExec(append([]string{"go", "list"}, vpcPkgs...)).Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("list the VPC packages: %w", err)
	}
	var pkgs []string
	for _, p := range strings.Fields(out) {
		if vpcPrivilegedPkgRe.MatchString(p) == privileged {
			pkgs = append(pkgs, p)
		}
	}
	if len(pkgs) == 0 {
		return "", errors.New("no VPC packages to test")
	}
	// The agent tests take about 6 min with -race, more than half of the default 10 min limit.
	args := []string{"go", "test", "-race", "-count=1", "-v", "-timeout=20m"}
	// Each command has the test that its output must show as a pass, or no test.
	type command struct {
		argv []string
		pass string
	}
	cmds := []command{{argv: append(slices.Clone(args), pkgs...)}}
	if privileged {
		// The relay pins its maps on bpffs, which the container does not mount.
		cmds[0].argv = append([]string{"sh", "-c", `mount -t bpf bpf /sys/fs/bpf && exec "$@"`, "sh"}, cmds[0].argv...)
	} else {
		for _, pkg := range slices.Sorted(maps.Keys(vpcNoRootTests)) {
			name := vpcNoRootTests[pkg]
			cmds = append(cmds, command{argv: append(slices.Clone(args), "-run", "^"+name+"$", pkg), pass: name})
		}
	}
	var all strings.Builder
	for _, cmd := range cmds {
		c = c.WithExec(cmd.argv, dagger.ContainerWithExecOpts{InsecureRootCapabilities: privileged})
		res, err := c.Stdout(ctx)
		if err != nil {
			// Dagger keeps the output of a failed command only in the ExecError.
			var ee *dagger.ExecError
			if errors.As(err, &ee) {
				res = ee.Stdout + ee.Stderr
			}
			return all.String() + res, err
		}
		all.WriteString(res)
		// A run pattern that finds no test passes, so the output must show the pass of the test.
		if cmd.pass != "" && !strings.Contains(res, "--- PASS: "+cmd.pass+" ") {
			return all.String(), fmt.Errorf("no pass of %s", cmd.pass)
		}
	}
	// Each lane gives its tests the rights that they need, so a skip is a test that did not run.
	var skipped []string
	for _, m := range skipRe.FindAllStringSubmatch(all.String(), -1) {
		if !allowedSkip(m[1]) {
			skipped = append(skipped, m[1])
		}
	}
	if len(skipped) > 0 {
		return all.String(), fmt.Errorf("tests skipped: %s", strings.Join(skipped, ", "))
	}
	return all.String(), nil
}
