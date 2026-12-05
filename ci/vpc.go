package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"dagger/apoxy-cli/internal/dagger"
	"dagger/apoxy-cli/internal/perfsuite"
)

// vpcPkgs are the VPC packages that the VPC test lanes run.
var vpcPkgs = []string{"./pkg/vpc/...", "./proto/vpc/..."}

// vpcPrivilegedPkgRe matches the VPC packages with tests that need root: they make network
// namespaces, TUN and veth devices, AF_XDP sockets and bpffs pins. TestVpcPrivileged and
// TestVpcPrivilegedAws run them.
var vpcPrivilegedPkgRe = regexp.MustCompile(`/pkg/vpc/(agent|relay/dp|transport/psp|transport/udpbatch)$`)

// vpcNoRootTests are tests in the packages that need root that also check a process with no
// CAP_NET_ADMIN. TestVpc runs them, and fails if one of them does not pass.
var vpcNoRootTests = map[string]string{"./pkg/vpc/transport/psp": "TestSockBufs"}

// skipRe and failRe find the names of the tests that skipped or failed in the verbose output of
// go test. passRe finds the tests at the top level that passed.
var (
	skipRe = regexp.MustCompile(`(?m)^\s*--- SKIP: (\S+)`)
	failRe = regexp.MustCompile(`(?m)^\s*--- FAIL: (\S+)`)
	passRe = regexp.MustCompile(`(?m)^--- PASS: `)
)

// vpcTestTimeout is the time limit of one VPC package. The agent tests take about 6 min with
// -race, more than half of the default 10 min limit.
const vpcTestTimeout = "20m"

// vpcEc2Deadline is the time for the tests on EC2, from the launch of the instance. The AWS
// credentials of the job last 1 h, and the build and the uploads also use that time.
const vpcEc2Deadline = "30m"

// TestVpc runs the tests of the VPC packages that need no root, with the race detector and
// BoringSSL. TestVpcPrivileged runs the other VPC packages.
func (m *ApoxyCli) TestVpc(ctx context.Context, src *dagger.Directory) (string, error) {
	return m.testVpc(ctx, src, false)
}

// TestVpcPrivileged runs the tests of the VPC packages that need root, with the race detector,
// BoringSSL and the root capability set, on the kernel of the host. CI runs these tests on EC2
// with TestVpcPrivilegedAws.
func (m *ApoxyCli) TestVpcPrivileged(ctx context.Context, src *dagger.Directory) (string, error) {
	return m.testVpc(ctx, src, true)
}

// testVpc runs the VPC packages that vpcPrivilegedPkgRe matches when privileged is true, and the
// other VPC packages when it is false.
func (m *ApoxyCli) testVpc(ctx context.Context, src *dagger.Directory, privileged bool) (string, error) {
	c := m.withBoringSSL(m.BuilderContainer(ctx, src), "")
	pkgs, err := vpcPackages(ctx, c.WithExec(append([]string{"go", "list"}, vpcPkgs...)), privileged)
	if err != nil {
		return "", err
	}
	args := []string{"go", "test", "-race", "-count=1", "-v", "-timeout=" + vpcTestTimeout}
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
	if skipped := testNames(skipRe, all.String()); len(skipped) > 0 {
		return all.String(), fmt.Errorf("tests skipped: %s", strings.Join(skipped, ", "))
	}
	return all.String(), nil
}

// TestVpcPrivilegedAws runs the tests of TestVpcPrivileged as root on a new EC2 instance of the
// perf module, on the kernel of the instance (netem, AF_XDP, bpffs). It returns the outputs of
// the perf module with test.log, summary.md and verdict. A failed test does not fail it, but
// TestVpcPrivilegedCheck then fails.
func (m *ApoxyCli) TestVpcPrivilegedAws(
	ctx context.Context,
	src *dagger.Directory,
	// Names the run in S3 and the tags, for example RUN_ID-ATTEMPT-JOB.
	runTag string,
	// The bench bucket.
	bucket string,
	// +default="us-west-2"
	region string,
	awsAccessKeyId *dagger.Secret,
	awsSecretAccessKey *dagger.Secret,
	// +optional
	awsSessionToken *dagger.Secret,
	// The bench role can launch only the instance types of its policy.
	// +default="c7a.8xlarge"
	instanceType string,
) (*dagger.Directory, error) {
	pkgs, err := vpcPackages(ctx, m.perfCgo(src, "amd64", "list", vpcPkgs...), true)
	if err != nil {
		return nil, err
	}
	// go test -c names each binary after the last element of its package path.
	tests := m.perfCgo(src, "amd64", "test", append([]string{"-c", "-race", "-o", "/out/"}, pkgs...)...).Directory("/out")
	bins := m.perfBins(src, "amd64", []string{"perfagent"}).WithDirectory(".", tests)
	// perfagent runs the packages one at a time, as root. It loads sch_netem for the roam tests.
	plan := perfsuite.Plan{Modules: []string{"sch_netem"}, Tun: true}
	for _, p := range pkgs {
		name := path.Base(p)
		plan.Rows = append(plan.Rows, perfsuite.Row{ID: name, Group: "test", Bin: name + ".test",
			Args: []string{"-test.v", "-test.count=1", "-test.timeout=" + vpcTestTimeout, "-test.paniconexit0"}})
	}
	js, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	out, err := dag.Perf().Ec2(bins, string(js), runTag, bucket, awsAccessKeyId, awsSecretAccessKey, dagger.PerfEc2Opts{
		Region:       region,
		SessionToken: awsSessionToken,
		InstanceType: instanceType,
		Deadline:     vpcEc2Deadline,
	}).Sync(ctx)
	if err != nil {
		return nil, err
	}
	return vpcEc2Results(ctx, out, pkgs)
}

// vpcEc2Results adds test.log, summary.md and verdict to the outputs of TestVpcPrivilegedAws.
// verdict is "pass", or why the tests did not pass.
func vpcEc2Results(ctx context.Context, out *dagger.Directory, pkgs []string) (*dagger.Directory, error) {
	var rep perfsuite.Report
	data, err := out.File("agent.json").Contents(ctx)
	if err == nil {
		rep, err = perfsuite.ParseReport(data)
	}
	if err != nil {
		rep.InfraError = fmt.Sprintf("read agent.json: %v", err)
	}
	var problems []string
	if rep.InfraError != "" {
		problems = append(problems, "infra error: "+rep.InfraError)
	}
	results := map[string]perfsuite.RowResult{}
	for _, r := range rep.Rows {
		results[r.ID] = r
	}
	logs, err := out.Glob(ctx, "logs/*.log")
	if err != nil {
		return nil, err
	}
	var all, table strings.Builder
	table.WriteString("| Package | Exit code | Tests passed | Time |\n|---|---|---|---|\n")
	passed, seconds := 0, 0.0
	for _, p := range pkgs {
		id, text := path.Base(p), ""
		if slices.Contains(logs, "logs/"+id+".log") {
			if text, err = out.File("logs/" + id + ".log").Contents(ctx); err != nil {
				return nil, err
			}
		}
		fmt.Fprintf(&all, "=== %s\n%s\n", p, text)
		r, ok := results[id]
		n := len(passRe.FindAllString(text, -1))
		passed, seconds = passed+n, seconds+r.Seconds
		switch {
		case !ok:
			problems = append(problems, id+" did not run")
		case r.ExitCode != 0:
			msg := fmt.Sprintf("%s exited with code %d", id, r.ExitCode)
			if r.Error != "" {
				msg += " (" + r.Error + ")"
			}
			problems = append(problems, msg)
		case n == 0:
			// A binary with no test to run passes, so the output must show a pass.
			problems = append(problems, "no test of "+id+" passed")
		}
		fmt.Fprintf(&table, "| %s | %d | %d | %.0f s |\n", p, r.ExitCode, n, r.Seconds)
	}
	if failed := testNames(failRe, all.String()); len(failed) > 0 {
		problems = append(problems, "tests failed: "+strings.Join(failed, ", "))
	}
	// The instance has netem, so no test of these packages may skip.
	if skipped := testNames(skipRe, all.String()); len(skipped) > 0 {
		problems = append(problems, "tests skipped: "+strings.Join(skipped, ", "))
	}
	verdict, status := "pass", "PASS"
	if len(problems) > 0 {
		verdict, status = strings.Join(problems, "; "), "FAIL"
	}
	var md strings.Builder
	fmt.Fprintf(&md, "## Privileged VPC tests on EC2: %s\n\n", status)
	if e := rep.Host.EC2; e != nil {
		fmt.Fprintf(&md, "Instance %s (%s), image %s, kernel %s, %d CPUs.\n\n", e.InstanceType, e.InstanceID, e.AMI, rep.Host.Kernel, rep.Host.CPUs)
	}
	fmt.Fprintf(&md, "%s\n%d tests passed in %.0f s.\n\n", table.String(), passed, seconds)
	if len(problems) > 0 {
		fmt.Fprintf(&md, "%s.\n", verdict)
	}
	return out.
		WithNewFile("test.log", all.String()).
		WithNewFile("summary.md", md.String()).
		WithNewFile("verdict", verdict+"\n"), nil
}

// TestVpcPrivilegedCheck fails when the tests of TestVpcPrivilegedAws results did not pass.
func (m *ApoxyCli) TestVpcPrivilegedCheck(ctx context.Context, results *dagger.Directory) (string, error) {
	v, err := results.File("verdict").Contents(ctx)
	if err != nil {
		return "", fmt.Errorf("the results have no verdict: %w", err)
	}
	if v = strings.TrimSpace(v); v != "pass" {
		return "", errors.New(v)
	}
	return "The privileged VPC tests passed.", nil
}

// TestVpcPrivilegedNotify posts one Slack message about a failed job of TestVpcPrivilegedAws.
func (m *ApoxyCli) TestVpcPrivilegedNotify(
	ctx context.Context,
	// The results, when the run step gave them.
	// +optional
	results *dagger.Directory,
	webhook *dagger.Secret,
	// Link to the workflow run.
	runUrl string,
	// Commit of the run.
	sha string,
) (string, error) {
	v := "the job failed before the tests ended"
	if results != nil {
		if data, err := results.File("verdict").Contents(ctx); err == nil {
			v = strings.TrimSpace(data)
		}
	}
	text := fmt.Sprintf("Privileged VPC tests FAIL on apoxy@%s <%s|Run>\n%s.", sha[:min(len(sha), 7)], runUrl, v)
	return text, postSlack(ctx, webhook, text)
}

// vpcPackages returns the VPC packages that vpcPrivilegedPkgRe matches when privileged is true,
// and the other VPC packages when it is false. list prints the VPC packages.
func vpcPackages(ctx context.Context, list *dagger.Container, privileged bool) ([]string, error) {
	out, err := list.Stdout(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the VPC packages: %w", err)
	}
	var pkgs []string
	for _, p := range strings.Fields(out) {
		if vpcPrivilegedPkgRe.MatchString(p) == privileged {
			pkgs = append(pkgs, p)
		}
	}
	if len(pkgs) == 0 {
		return nil, errors.New("no VPC packages to test")
	}
	return pkgs, nil
}

// testNames returns the test names that re finds in the verbose output of go test.
func testNames(re *regexp.Regexp, out string) []string {
	var names []string
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		names = append(names, m[1])
	}
	return names
}
