package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"dagger/apoxy-cli/internal/dagger"
	"dagger/apoxy-cli/internal/perfsuite"
)

// perfBaseline is the baseline file of the perf suites.
const perfBaseline = "cmd/perfrig/baseline.json"

// perfCompareImage runs "perfrig compare".
const perfCompareImage = "alpine:3.22"

// motoImage is a local AWS fake for the tests of the aws module.
const motoImage = "motoserver/moto:5.2.3"

// PerfCompare compares perf results (a directory of perfrig JSON files) with
// cmd/perfrig/baseline.json. It fails when throughput drops or CPU per Gbps
// rises by more than the baseline tolerance. A result with no baseline entry
// passes.
func (m *ApoxyCli) PerfCompare(
	ctx context.Context,
	src *dagger.Directory,
	results *dagger.Directory,
) (string, error) {
	return m.BuilderContainer(ctx, src).
		WithEnvVariable("CGO_ENABLED", "0").
		WithDirectory("/perf", results).
		WithExec([]string{"go", "run", "./cmd/perfrig", "compare", "-baseline", perfBaseline, "/perf"}).
		Stdout(ctx)
}

// PerfNetns runs the netns + netem rig rows with iperf3 (cmd/perfrig), all of
// which are floor rows. It returns the results with summary.md and
// floor-exit: 0 pass, 1 regression or no result, 3 infra error. A failed row
// does not fail it.
func (m *ApoxyCli) PerfNetns(
	ctx context.Context,
	src *dagger.Directory,
	// local: a privileged container on the engine host. ec2: a new EC2 instance.
	// +default="local"
	where string,
	// Measured run length of each row. The baseline keys include it.
	// +default="30s"
	duration string,
	// Reps of each row. The result is the median.
	// +default=3
	reps int,
	// Infra error when the host has fewer CPUs. Lower it only for local smoke runs.
	// +default=16
	minCpus int,
	// Run only these row IDs (default: all rows).
	// +optional
	rows []string,
	// ec2: names the run in S3 and the tags, for example RUN_ID-ATTEMPT-JOB.
	// +optional
	runTag string,
	// ec2: the bench bucket.
	// +optional
	bucket string,
	// +default="us-west-2"
	region string,
	// +optional
	awsAccessKeyId *dagger.Secret,
	// +optional
	awsSecretAccessKey *dagger.Secret,
	// +optional
	awsSessionToken *dagger.Secret,
) (*dagger.Directory, error) {
	o := perfsuite.Options{Duration: duration, Reps: reps, MinCPUs: minCpus, Only: rows}
	e := perfEC2{runTag: runTag, bucket: bucket, region: region, id: awsAccessKeyId, secret: awsSecretAccessKey, token: awsSessionToken}
	return m.perfRun(ctx, src, perfsuite.Netns, where, o, e)
}

// PerfVpc runs the VPC rows (cmd/vpcbench through the relay, 4 flows, 20 ms
// RTT): one floor row and info rows that run one time. It returns the results
// with summary.md and floor-exit: 0 pass or no floor row selected, 1 regression
// or no floor result, 3 infra error. A failed row does not fail it. The node
// rows (-2node, -3node) run on their own EC2 hosts only when rows names them.
func (m *ApoxyCli) PerfVpc(
	ctx context.Context,
	src *dagger.Directory,
	// local: a privileged container on the engine host. ec2: a new EC2 instance.
	// +default="local"
	where string,
	// Measured run length of each row. The baseline keys include it.
	// +default="30s"
	duration string,
	// Reps of the floor row.
	// +default=3
	reps int,
	// Infra error when the host has fewer CPUs. Lower it only for local smoke runs.
	// +default=16
	minCpus int,
	// Run only these row IDs, for example netstack-psp-relay (default: all
	// rows of the netns rig, with no node rows).
	// +optional
	rows []string,
	// ec2: names the run in S3 and the tags, for example RUN_ID-ATTEMPT-JOB.
	// +optional
	runTag string,
	// ec2: the bench bucket.
	// +optional
	bucket string,
	// +default="us-west-2"
	region string,
	// +optional
	awsAccessKeyId *dagger.Secret,
	// +optional
	awsSecretAccessKey *dagger.Secret,
	// +optional
	awsSessionToken *dagger.Secret,
	// Write CPU, block and mutex profiles, a short runtime trace and the kernel
	// counters of each vpcbench process into the results. It costs some
	// throughput, so do not compare to the baseline.
	// +optional
	profile bool,
	// ec2: the instance type of the hosts. The baseline has c7a.8xlarge only.
	// +default="c7a.8xlarge"
	instanceType string,
	// ec2: the time for the perf test cases, from the launch of the first host (default:
	// the default of the perf module). The instances live 60m, so keep it at
	// 50m or less.
	// +optional
	deadline string,
	// ec2: the image of the relay host of the perf test cases with the relay ENI (default:
	// the Amazon Linux 2023 image of the perf module).
	// +optional
	relayImage string,
) (*dagger.Directory, error) {
	o := perfsuite.Options{Duration: duration, Reps: reps, MinCPUs: minCpus, Only: rows, Profile: profile}
	e := perfEC2{runTag: runTag, bucket: bucket, region: region, instanceType: instanceType, deadline: deadline, relayImage: relayImage,
		id: awsAccessKeyId, secret: awsSecretAccessKey, token: awsSessionToken}
	return m.perfRun(ctx, src, perfsuite.VPC, where, o, e)
}

// PerfCleanup terminates the instances of a PerfNetns, PerfVpc or TestVpcPrivilegedAws run on
// EC2 and deletes its placement group, its network interfaces and its inputs in S3. Run it after
// the run step in all cases: a cancel stops the run before its own cleanup. With nothing left, it
// does nothing.
func (m *ApoxyCli) PerfCleanup(
	ctx context.Context,
	// The run tag of the run.
	runTag string,
	// The bench bucket.
	bucket string,
	// +default="us-west-2"
	region string,
	awsAccessKeyId *dagger.Secret,
	awsSecretAccessKey *dagger.Secret,
	// +optional
	awsSessionToken *dagger.Secret,
) (string, error) {
	return dag.Perf().Ec2Cleanup(ctx, runTag, bucket, awsAccessKeyId, awsSecretAccessKey, dagger.PerfEc2CleanupOpts{
		Region:       region,
		SessionToken: awsSessionToken,
	})
}

// perfEC2 has the EC2 arguments of a perf run.
type perfEC2 struct {
	runTag, bucket, region, instanceType string
	deadline, relayImage                 string
	id, secret, token                    *dagger.Secret
}

func (m *ApoxyCli) perfRun(ctx context.Context, src *dagger.Directory, s perfsuite.Suite, where string, o perfsuite.Options, e perfEC2) (*dagger.Directory, error) {
	var goarch string
	switch where {
	case "local":
		p, err := dag.DefaultPlatform(ctx)
		if err != nil {
			return nil, err
		}
		goarch = archOf(p)
	case "ec2":
		if e.runTag == "" || e.bucket == "" || e.id == nil || e.secret == nil {
			return nil, errors.New("ec2 needs --run-tag, --bucket, --aws-access-key-id and --aws-secret-access-key")
		}
		goarch = "amd64"
		o.Host = true
	default:
		return nil, fmt.Errorf("bad where %q: want local or ec2", where)
	}
	plan, err := s.Plan(o)
	if err != nil {
		return nil, err
	}
	nodePlans, err := s.NodePlans(o)
	if err != nil {
		return nil, err
	}
	switch {
	case nodePlans != "" && where != "ec2":
		return nil, errors.New("the node rows run on EC2 only: use --where=ec2")
	case nodePlans != "" && plan != "":
		return nil, errors.New("the node rows and the netns rig rows run in separate calls: select one kind with --rows")
	}
	bins := m.perfBins(src, goarch, append([]string{"perfagent", "perfrig"}, s.Bins...))
	files := dag.Directory().WithFile("baseline.json", src.File(perfBaseline))
	var out *dagger.Directory
	switch {
	case where == "local":
		out = dag.Perf().Local(bins, plan, dagger.PerfLocalOpts{Files: files})
	case nodePlans != "":
		eni, err := s.RelayENI(o)
		if err != nil {
			return nil, err
		}
		out = dag.Perf().Ec2Nodes(bins, nodePlans, e.runTag, e.bucket, e.id, e.secret, dagger.PerfEc2NodesOpts{
			Files:        files,
			Region:       e.region,
			SessionToken: e.token,
			InstanceType: e.instanceType,
			Deadline:     e.deadline,
			RelayEni:     eni,
			RelayImage:   e.relayImage,
		})
	default:
		out = dag.Perf().Ec2(bins, plan, e.runTag, e.bucket, e.id, e.secret, dagger.PerfEc2Opts{
			Files:        files,
			Region:       e.region,
			SessionToken: e.token,
			InstanceType: e.instanceType,
			Deadline:     e.deadline,
		})
	}
	return m.perfSummarize(ctx, src, s, o, out)
}

// perfGo is a Go container with no C toolchain, for the perf binaries and tests.
func perfGo(src *dagger.Directory) *dagger.Container {
	return perfGoOn(src, "")
}

// perfGoOn is perfGo in a container of platform (the engine platform when empty).
func perfGoOn(src *dagger.Directory, platform dagger.Platform) *dagger.Container {
	return dag.Container(dagger.ContainerOpts{Platform: platform}).
		From("golang:1.27.4-bookworm").
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod")).
		WithEnvVariable("GOMODCACHE", "/go/pkg/mod").
		WithMountedCache("/go/build-cache", dag.CacheVolume("go-build")).
		WithEnvVariable("GOCACHE", "/go/build-cache").
		WithEnvVariable("CGO_ENABLED", "0").
		WithDirectory("/src", src, dagger.ContainerWithDirectoryOpts{Exclude: []string{"secrets/**"}}).
		WithWorkdir("/src")
}

// perfBins builds static linux binaries of the commands for goarch. vpcbench builds with cgo and
// BoringSSL in a container of goarch, for the relay AES-GCM of dp/aead; the others with no cgo.
func (m *ApoxyCli) perfBins(src *dagger.Directory, goarch string, cmds []string) *dagger.Directory {
	ctr := perfGo(src).
		WithEnvVariable("GOOS", "linux").
		WithEnvVariable("GOARCH", goarch).
		WithExec([]string{"mkdir", "-p", "/out"})
	for _, c := range cmds {
		if c != "vpcbench" {
			ctr = ctr.WithExec([]string{"go", "build", "-o", "/out/" + c, "./cmd/" + c})
			continue
		}
		bin := m.perfCgo(src, goarch, "build", "-o", "/out/"+c, "./cmd/"+c).File("/out/" + c)
		ctr = ctr.WithFile("/out/"+c, bin)
	}
	return ctr.Directory("/out")
}

// perfCgo runs "go CMD ARGS" with the flags of a static linux binary with cgo and BoringSSL, in a
// Go container of goarch. The binaries write to /out.
func (m *ApoxyCli) perfCgo(src *dagger.Directory, goarch, cmd string, args ...string) *dagger.Container {
	platform := dagger.Platform("linux/" + goarch)
	argv := append([]string{"go", cmd, "-tags", "netgo,osusergo", "-ldflags", "-linkmode=external -extldflags=-static"}, args...)
	return m.withBoringSSL(perfGoOn(src, platform), platform).
		WithExec([]string{"mkdir", "-p", "/out"}).
		WithExec(argv)
}

// perfSummarize compares each result group with the baseline and adds
// summary.md, floor-exit and compare-GROUP.txt to the outputs.
func (m *ApoxyCli) perfSummarize(ctx context.Context, src *dagger.Directory, s perfsuite.Suite, o perfsuite.Options, out *dagger.Directory) (*dagger.Directory, error) {
	// The perf module gives an infra error in agent.json. Its own errors fail the call.
	out, err := out.Sync(ctx)
	if err != nil {
		return nil, err
	}
	var rep perfsuite.Report
	data, err := out.File("agent.json").Contents(ctx)
	if err == nil {
		rep, err = perfsuite.ParseReport(data)
	}
	if err != nil {
		rep.InfraError = fmt.Sprintf("read agent.json: %v", err)
	}
	console := ""
	if names, _ := out.Glob(ctx, "console.txt"); len(names) > 0 {
		console, _ = out.File("console.txt").Contents(ctx)
	}

	p, err := dag.DefaultPlatform(ctx)
	if err != nil {
		return nil, err
	}
	perfrig := m.perfBins(src, archOf(p), []string{"perfrig"}).File("perfrig")
	ctr := dag.Container().From(perfCompareImage).
		WithFile("/usr/local/bin/perfrig", perfrig).
		WithDirectory("/perf", out).
		WithFile("/perf/baseline.json", src.File(perfBaseline)).
		WithWorkdir("/perf")
	var compares []perfsuite.Compare
	for _, g := range s.Groups() {
		c := perfsuite.Compare{Group: g, Unselected: !s.Selects(o, g)}
		matches, err := out.Glob(ctx, "results/"+g+"/*.json")
		if err != nil {
			return nil, err
		}
		if len(matches) > 0 {
			md := "summary-" + g + ".md"
			run := ctr.WithExec([]string{"perfrig", "compare", "-baseline", "baseline.json", "-summary", md, "results/" + g},
				dagger.ContainerWithExecOpts{Expect: dagger.ReturnTypeAny})
			c.Ran = true
			if c.Code, err = run.ExitCode(ctx); err != nil {
				return nil, err
			}
			c.Stdout, _ = run.Stdout(ctx)
			c.Stderr, _ = run.Stderr(ctx)
			c.Markdown, _ = run.File(md).Contents(ctx)
			// A failed perfrig compare writes its report to stderr too. Keep one copy in the file.
			out = out.WithNewFile("compare-"+g+".txt", c.Stdout+strings.Replace(c.Stderr, c.Stdout, "", 1))
		}
		compares = append(compares, c)
	}
	exit := perfsuite.FloorExit(rep, compares[0])
	summary := perfsuite.Summary(s, rep, compares, console)
	// The hosts of a multi-node run: the client host results at the top and the others under nodes/.
	var nodes []string
	for _, pattern := range []string{"results/*/*.json", "nodes/*/results/*/*.json"} {
		names, err := out.Glob(ctx, pattern)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			data, err := out.File(n).Contents(ctx)
			if err != nil {
				return nil, err
			}
			nodes = append(nodes, data)
		}
	}
	summary += perfsuite.Nodes(nodes)
	return out.
		WithNewFile("summary.md", summary).
		WithNewFile("floor-exit", strconv.Itoa(exit)+"\n"), nil
}

// PerfSummary returns summary.md of PerfNetns, PerfVpc or TestVpcPrivilegedAws results, for
// $GITHUB_STEP_SUMMARY.
func (m *ApoxyCli) PerfSummary(results *dagger.Directory) *dagger.File {
	return results.File("summary.md")
}

// PerfCheck fails when the floor check of PerfNetns or PerfVpc results did not pass.
func (m *ApoxyCli) PerfCheck(ctx context.Context, results *dagger.Directory) (string, error) {
	code, err := results.File("floor-exit").Contents(ctx)
	if err != nil {
		return "", fmt.Errorf("the results have no floor-exit: %w", err)
	}
	switch strings.TrimSpace(code) {
	case "0":
		return "The floor check passed.", nil
	case "3":
		return "", errors.New("the floor check has an infra error: see the job summary")
	default:
		return "", fmt.Errorf("the floor check failed (exit %s): see the job summary and compare-floor.txt", strings.TrimSpace(code))
	}
}

// PerfNotify posts one Slack line about a failed perf job of PerfNetns or PerfVpc results.
func (m *ApoxyCli) PerfNotify(
	ctx context.Context,
	results *dagger.Directory,
	// netns or vpc.
	suite string,
	webhook *dagger.Secret,
	// Link to the workflow run.
	runUrl string,
	// Commit of the run.
	sha string,
) (string, error) {
	var s perfsuite.Suite
	switch suite {
	case perfsuite.Netns.Name:
		s = perfsuite.Netns
	case perfsuite.VPC.Name:
		s = perfsuite.VPC
	default:
		return "", fmt.Errorf("bad suite %q: want netns or vpc", suite)
	}
	exit := -1
	if code, err := results.File("floor-exit").Contents(ctx); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(code)); err == nil {
			exit = n
		}
	}
	var rep perfsuite.Report
	if data, err := results.File("agent.json").Contents(ctx); err == nil {
		rep, _ = perfsuite.ParseReport(data)
	}
	var floor []perfsuite.Result
	names, err := results.Glob(ctx, "results/floor/*.json")
	if err != nil {
		return "", err
	}
	for _, n := range names {
		data, err := results.File(n).Contents(ctx)
		if err != nil {
			return "", err
		}
		var r perfsuite.Result
		if err := json.Unmarshal([]byte(data), &r); err != nil {
			return "", fmt.Errorf("parse %s: %w", n, err)
		}
		floor = append(floor, r)
	}
	compareFloor := ""
	if names, _ := results.Glob(ctx, "compare-floor.txt"); len(names) > 0 {
		compareFloor, _ = results.File("compare-floor.txt").Contents(ctx)
	}
	text := perfsuite.SlackText(s, exit, rep, floor, compareFloor, "apoxy@"+sha[:min(len(sha), 7)], runUrl)
	return text, postSlack(ctx, webhook, text)
}

// postSlack posts the text to the Slack webhook, with 3 tries.
func postSlack(ctx context.Context, webhook *dagger.Secret, text string) error {
	url, err := webhook.Plaintext(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	for i := range 3 {
		if i > 0 {
			time.Sleep(time.Duration(i) * 2 * time.Second)
		}
		var resp *http.Response
		resp, err = client.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			// The error has the webhook URL. Do not return it.
			err = errors.New("post to the Slack webhook failed")
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		err = fmt.Errorf("the Slack webhook returned HTTP %d", resp.StatusCode)
	}
	return err
}

// PerfAwsTest runs the tests of the aws module against a local AWS fake.
func (m *ApoxyCli) PerfAwsTest(ctx context.Context, src *dagger.Directory) (string, error) {
	moto := dag.Container().From(motoImage).WithExposedPort(5000).AsService()
	return perfGo(src).
		WithServiceBinding("moto", moto).
		WithEnvVariable("AWS_ENDPOINT_URL", "http://moto:5000").
		WithWorkdir("/src/ci/modules/aws").
		WithExec([]string{"go", "test", "-count=1", "-v", "./awsx/..."}).
		Stdout(ctx)
}
