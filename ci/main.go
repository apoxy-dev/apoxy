// A generated module for ApoxyCli functions
//
// This module has been generated via dagger init and serves as a reference to
// basic module structure as you get started with Dagger.
//
// Two functions have been pre-created. You can modify, delete, or add to them,
// as needed. They demonstrate usage of arguments and return types using simple
// echo and grep commands. The functions can be called from the dagger CLI or
// from one of the SDKs.
//
// The first line in this comment block is a short description line and the
// rest is a long description with more detail on the module's purpose or usage,
// if appropriate. All modules should have a short description.

package main

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/containerd/platforms"

	"dagger/apoxy-cli/internal/cabundle"
	"dagger/apoxy-cli/internal/dagger"
	"dagger/apoxy-cli/internal/helmrules"
)

const ZigVersion = "0.14.1"
const RcodesignVersion = "0.29.0"

// Pinned to an index carrying ca-certificates-bundle 20260909-r3, which drops the compromised emSign roots.
const wolfiBase = "cgr.dev/chainguard/wolfi-base@sha256:81211e15a86ea1d5357f284482af45730c51de45eaf10ad9ce205d6bfc2df323"

// Fails the apk step if the repo cannot satisfy the eMudhra-free bundle.
const caBundleFloor = "ca-certificates-bundle>=20260909-r3"

const caBundlePath = "/etc/ssl/certs/ca-certificates.crt"

// apkAddLegacyIptables returns an exec that installs pkgs and points the
// iptables and ip6tables commands at the legacy binary. Wolfi iptables
// 1.8.13-r7 points them at the nft binary, but all earlier images used legacy.
func apkAddLegacyIptables(pkgs ...string) []string {
	script := `apk add -u "$@" && test -x /usr/bin/xtables-legacy-multi && ` +
		`for n in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do ` +
		`ln -sf xtables-legacy-multi /usr/bin/$n || exit 1; done`
	return append([]string{"sh", "-c", script, "sh"}, pkgs...)
}

type ApoxyCli struct{}

func canonArchFromGoArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return goarch
	}
}

func hostArch() string {
	return canonArchFromGoArch(runtime.GOARCH)
}

// This wrapper script pretends to be Gold linker (see issue link bellow).
// TODO(dilyevsky): When Go team finally gets around fixing their
// https://github.com/golang/go/issues/22040 hack, we can undo this hack.
var zigWrapperScript = `#!/bin/sh

# Find the real zig executable
REAL_ZIG=$(which -a zig | grep -v "$0" | head -1)

# Check if the command contains both required arguments
case "$*" in
    *-fuse-ld=gold*-Wl,--version* | *-Wl,--version*-fuse-ld=gold*)
        echo "GNU gold"
        exit 0
        ;;
    *)
        # Forward all other commands to the real zig
        exec "$REAL_ZIG" "$@"
        ;;
esac
`

// BuilderContainer builds a containers for compiling go binaries.
func (m *ApoxyCli) BuilderContainer(ctx context.Context, src *dagger.Directory) *dagger.Container {
	return dag.Container().
		From("golang:1.27.4-bookworm").
		WithWorkdir("/").
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod")).
		WithEnvVariable("GOMODCACHE", "/go/pkg/mod").
		WithMountedCache("/go/build-cache", dag.CacheVolume("go-build")).
		WithEnvVariable("GOCACHE", "/go/build-cache").
		// Install Zig toolchain.
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{
			"apt-get", "install", "-yq", "xz-utils", "clang",
		}).
		WithExec([]string{
			"wget", fmt.Sprintf("https://ziglang.org/download/%s/zig-%s-linux-%s.tar.xz", ZigVersion, hostArch(), ZigVersion),
		}).
		WithExec([]string{
			"tar", "-xf", fmt.Sprintf("zig-%s-linux-%s.tar.xz", hostArch(), ZigVersion),
		}).
		WithExec([]string{
			"ln", "-s", fmt.Sprintf("/zig-%s-linux-%s/zig", hostArch(), ZigVersion), "/bin/zig",
		}).
		WithNewFile("/bin/zig-wrapper", zigWrapperScript, dagger.ContainerWithNewFileOpts{
			Permissions: 0755,
		}).
		WithDirectory("/src", src,
			dagger.ContainerWithDirectoryOpts{
				Exclude: []string{"secrets/**"}, // exclude secrets from build context
			}).
		WithWorkdir("/src")
}

// DarwinBuilderContainer creates a container for building on macOS.
func (m *ApoxyCli) DarwinBuilderContainer(ctx context.Context, src *dagger.Directory) *dagger.Container {
	return m.BuilderContainer(ctx, src).
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-yq", "gcc", "g++", "zlib1g-dev", "libmpc-dev", "libmpfr-dev", "libgmp-dev"}).
		WithExec([]string{
			"wget", fmt.Sprintf("https://apoxy-public-build-tools.s3.us-west-2.amazonaws.com/MacOSX14.sdk.tar.xz"),
		}).
		WithExec([]string{
			"tar", "-xf", "MacOSX14.sdk.tar.xz",
		}).
		WithExec([]string{
			"mv", "MacOSX14.sdk", "/macsdk",
		})
}

// PublishBuilderContainer publishes a container for compiling go binaries.
func (m *ApoxyCli) PublishBuilderContainer(
	ctx context.Context,
	src *dagger.Directory,
	gcrCreds *dagger.Secret,
) error {
	_, err := m.BuilderContainer(ctx, src).
		WithRegistryAuth(GARRegistry, "_json_key", gcrCreds).
		Publish(ctx, PublicGARRepo+"/gobuilder:latest")
	return err
}

// BuildCLI builds a CLI binary.
func (m *ApoxyCli) BuildCLI(
	ctx context.Context,
	src *dagger.Directory,
	// +optional
	platform string,
	// +optional
	tag string,
	// +optional
	sha string,
) *dagger.Container {
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	if tag == "" {
		tag = "latest"
	}
	if sha == "" {
		sha = "unknown"
	}
	p := dagger.Platform(platform)
	goarch := archOf(p)
	os := osOf(p)

	pkg := "github.com/apoxy-dev/apoxy"
	ldFlags := []string{
		fmt.Sprintf("-X '%s/build.BuildVersion=%s'", pkg, tag),
		fmt.Sprintf("-X '%s/build.BuildDate=%s'", pkg, time.Now().Format("2006-01-02T15:04:05Z")),
		fmt.Sprintf("-X '%s/build.CommitHash=%s'", pkg, sha),
		"-w", // disable DWARF
		// Before you think about adding -s here, see https://github.com/ziglang/zig/issues/22844
	}

	targetArch := canonArchFromGoArch(goarch)
	zigTarget := fmt.Sprintf("%s-linux-musl", targetArch)
	var builder *dagger.Container

	if os == "darwin" {
		zigTarget = fmt.Sprintf("%s-macos", targetArch)
		builder = m.DarwinBuilderContainer(ctx, src)
	} else {
		builder = m.BuilderContainer(ctx, src)
	}

	return builder.
		WithEnvVariable("GOARCH", goarch).
		WithEnvVariable("GOOS", os).
		WithEnvVariable("CGO_ENABLED", "1").
		WithEnvVariable("CC", strings.Join([]string{
			"zig-wrapper cc",
			"--target=" + zigTarget,
			//"--sysroot=/macsdk",
			"-I/macsdk/usr/include",
			"-L/macsdk/usr/lib",
			"-F/macsdk/System/Library/Frameworks",
			"-Wno-expansion-to-defined",
			"-Wno-availability",
			"-Wno-nullability-completeness",
			"-Wno-macro-redefined",
			"-Wno-typedef-redefinition",
			"-DZIG_STATIC_ZLIB=on",
		}, " ")).
		WithEnvVariable("CXX", strings.Join([]string{
			"zig-wrapper c++",
			"--target=" + zigTarget,
			//"--sysroot=/macsdk",
			"-I/macsdk/usr/include",
			"-L/macsdk/usr/lib",
			"-F/macsdk/System/Library/Frameworks",
			"-Wno-expansion-to-defined",
			"-Wno-availability",
			"-Wno-nullability-completeness",
			"-Wno-macro-redefined",
			"-Wno-typedef-redefinition",
			"-DZIG_STATIC_ZLIB=on",
		}, " ")).
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod-"+goarch)).
		WithEnvVariable("GOMODCACHE", "/go/pkg/mod").
		WithMountedCache("/go/build-cache", dag.CacheVolume("go-build-"+goarch)).
		WithEnvVariable("GOCACHE", "/go/build-cache").
		WithExec([]string{"go", "build", "-o", "/apoxy", "-ldflags", strings.Join(ldFlags, " "), "-tags", "netgo,sqlite_enable_dbstat_vtab", "."})
}

// BuildCLIRelease builds a CLI container for release.
func (m *ApoxyCli) BuildCLIRelease(
	ctx context.Context,
	src *dagger.Directory,
	platform string,
	tag, sha string,
) *dagger.Container {
	buildCtr := m.BuildCLI(ctx, src, platform, tag, sha)
	return dag.Container(dagger.ContainerOpts{Platform: dagger.Platform(platform)}).
		From(wolfiBase).
		WithExec(apkAddLegacyIptables(caBundleFloor, "iptables", "ip6tables", "iproute2", "net-tools", "sed", "coreutils")).
		WithFile("/bin/apoxy", buildCtr.File("/apoxy")).
		WithEntrypoint([]string{"/bin/apoxy"})
}

// rcTag matches a release candidate tag, for example v0.24.3-rc00.
var rcTag = regexp.MustCompile(`-rc[0-9]+$`)

// githubReleaseArgs returns the command that makes the GitHub release. A
// release candidate is a pre-release, so that install.sh, "apoxy upgrade" and
// the latest release do not select it.
func githubReleaseArgs(tag, notes string) []string {
	args := []string{
		"gh", "release", "create",
		tag,
		"--notes", notes,
		"--title", tag,
		"--repo", "github.com/apoxy-dev/apoxy",
	}
	if rcTag.MatchString(tag) {
		args = append(args, "--prerelease")
	}
	return args
}

// GenerateReleaseNotes uses an LLM to generate release notes from git commits.
// The notes start at the last final release: release candidate tags are skipped.
func (m *ApoxyCli) GenerateReleaseNotes(
	ctx context.Context,
	src *dagger.Directory,
	newTag string,
) (string, error) {
	gitCtr := dag.Container().
		From("alpine/git:latest").
		WithDirectory("/src", src).
		WithWorkdir("/src")

	previousTag, err := gitCtr.
		WithExec([]string{"git", "describe", "--tags", "--abbrev=0", "--exclude", "*-rc[0-9]*", newTag + "^"}).
		Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to find the tag before %s: %w", newTag, err)
	}
	previousTag = strings.TrimSpace(previousTag)

	commitLog, err := gitCtr.
		WithExec([]string{"git", "log", fmt.Sprintf("%s..HEAD", previousTag), "--oneline"}).
		Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to get git log: %w", err)
	}

	prompt := fmt.Sprintf(`Generate release notes for version %s based on these git commits.

Instructions:
- Write the line `+releaseNotesSep+` on its own first. Write the release notes after it, and nothing before it.
- Start with a 1-2 sentence summary of the most important changes in this release.
- Then group changes by category: Features, Bug Fixes, Improvements, Infrastructure
- Only include categories that have changes.
- Be concise but informative
- Use markdown formatting with ## headers for categories
- Each item should be a bullet point with a descriptive title, optionally grouping related commits
- After each title, include commit link(s) in the format: ([hash](https://github.com/apoxy-dev/apoxy/commit/<hash>))
- For grouped items with multiple commits, list all links: ([hash1](url1), [hash2](url2))
- Extract commit hashes from the beginning of each commit line
- Focus on user-facing changes, skip minor refactors
- Previous version: %s

Commits:
%s`, newTag, previousTag, commitLog)

	result, err := dag.LLM(dagger.LLMOpts{Model: changelogModel}).
		WithPrompt(prompt).
		LastReply(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to generate release notes: %w", err)
	}

	return parseReleaseNotes(result)
}

// releaseNotesSep starts the release notes in the model reply. The text
// before it is dropped, because the model can put commentary there.
const releaseNotesSep = "===NOTES==="

func parseReleaseNotes(reply string) (string, error) {
	i := strings.Index(reply, releaseNotesSep)
	if i < 0 {
		return "", fmt.Errorf("release notes reply has no %s line", releaseNotesSep)
	}
	notes := strings.TrimSpace(reply[i+len(releaseNotesSep):])
	if notes == "" {
		return "", fmt.Errorf("release notes reply is empty after %s", releaseNotesSep)
	}
	return notes, nil
}

// SignDarwinBinary signs and notarizes a macOS binary using rcodesign.
// This runs entirely on Linux using rcodesign (Rust reimplementation of Apple codesign).
func (m *ApoxyCli) SignDarwinBinary(
	ctx context.Context,
	binary *dagger.File,
	appleP12 *dagger.Secret,
	appleP12Password *dagger.Secret,
	appleNotaryKey *dagger.Secret,
) *dagger.File {
	rcodesignURL := fmt.Sprintf(
		"https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign%%2F%s/apple-codesign-%s-x86_64-unknown-linux-musl.tar.gz",
		RcodesignVersion, RcodesignVersion,
	)

	return dag.Container().
		From("ubuntu:22.04").
		WithEnvVariable("DEBIAN_FRONTEND", "noninteractive").
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "wget", "zip", "openssl"}).
		// Install rcodesign.
		WithExec([]string{"sh", "-c", fmt.Sprintf(
			"wget -qO- '%s' | tar xzf - -C /usr/local/bin --strip-components=1 --wildcards '*/rcodesign'",
			rcodesignURL,
		)}).
		// Mount secrets.
		WithMountedSecret("/secrets/developer-id.p12", appleP12).
		WithMountedSecret("/secrets/p12-password", appleP12Password).
		WithMountedSecret("/secrets/notary-key.json", appleNotaryKey).
		// Extract leaf cert and key from .p12 (avoids rcodesign picking the intermediate cert).
		WithExec([]string{"sh", "-c", "openssl pkcs12 -in /secrets/developer-id.p12 -clcerts -nokeys -passin file:/secrets/p12-password -out /tmp/cert.pem -legacy"}).
		WithExec([]string{"sh", "-c", "openssl pkcs12 -in /secrets/developer-id.p12 -nocerts -nodes -passin file:/secrets/p12-password -out /tmp/key.pem -legacy"}).
		// Copy unsigned binary.
		WithFile("/work/apoxy", binary).
		// Sign with hardened runtime using extracted PEM files.
		WithExec([]string{
			"rcodesign", "sign",
			"--pem-source", "/tmp/cert.pem",
			"--pem-source", "/tmp/key.pem",
			"--code-signature-flags", "runtime",
			"--timestamp-url", "http://timestamp.apple.com/ts01",
			"/work/apoxy",
		}).
		// Notarize: wrap in ZIP (required by Apple), submit, and wait.
		WithExec([]string{"sh", "-c", "cd /work && zip apoxy.zip apoxy"}).
		WithExec([]string{
			"rcodesign", "notary-submit",
			"--api-key-path", "/secrets/notary-key.json",
			"--max-wait-seconds", "1800",
			"--wait",
			"/work/apoxy.zip",
		}).
		// Return the signed binary (not the ZIP).
		File("/work/apoxy")
}

// PublishGithubRelease publishes a CLI binary to GitHub releases.
func (m *ApoxyCli) PublishGithubRelease(
	ctx context.Context,
	src *dagger.Directory,
	githubToken *dagger.Secret,
	tag, sha string,
	// +optional
	appleP12 *dagger.Secret,
	// +optional
	appleP12Password *dagger.Secret,
	// +optional
	appleNotaryKey *dagger.Secret,
) (*dagger.Container, error) {
	// Make the notes first. When this fails, the run fails and publishes no
	// release.
	releaseNotes, err := m.GenerateReleaseNotes(ctx, src, tag)
	if err != nil {
		return nil, err
	}

	cliCtrLinuxAmd64 := m.BuildCLI(ctx, src, "linux/amd64", tag, sha)
	cliCtrLinuxArm64 := m.BuildCLI(ctx, src, "linux/arm64", tag, sha)
	cliCtrMacosAmd64 := m.BuildCLI(ctx, src, "darwin/amd64", tag, sha)
	cliCtrMacosArm64 := m.BuildCLI(ctx, src, "darwin/arm64", tag, sha)

	darwinAmd64Binary := cliCtrMacosAmd64.File("/apoxy")
	darwinArm64Binary := cliCtrMacosArm64.File("/apoxy")
	if appleP12 != nil && appleP12Password != nil && appleNotaryKey != nil {
		darwinAmd64Binary = m.SignDarwinBinary(ctx, darwinAmd64Binary, appleP12, appleP12Password, appleNotaryKey)
		darwinArm64Binary = m.SignDarwinBinary(ctx, darwinArm64Binary, appleP12, appleP12Password, appleNotaryKey)
	}

	return dag.Container().
		From("ubuntu:22.04").
		WithEnvVariable("DEBIAN_FRONTEND", "noninteractive").
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "curl", "wget", "tar"}).
		WithExec([]string{"wget", "https://github.com/cli/cli/releases/download/v2.62.0/gh_2.62.0_linux_amd64.tar.gz"}).
		WithExec([]string{"tar", "xzf", "gh_2.62.0_linux_amd64.tar.gz"}).
		WithExec([]string{"mv", "gh_2.62.0_linux_amd64/bin/gh", "/usr/local/bin/gh"}).
		WithExec([]string{"rm", "-rf", "gh_2.62.0_linux_amd64", "gh_2.62.0_linux_amd64.tar.gz"}).
		WithSecretVariable("GITHUB_TOKEN", githubToken).
		WithFile("/apoxy-linux-amd64", cliCtrLinuxAmd64.File("/apoxy")).
		WithFile("/apoxy-linux-arm64", cliCtrLinuxArm64.File("/apoxy")).
		WithFile("/apoxy-darwin-amd64", darwinAmd64Binary).
		WithFile("/apoxy-darwin-arm64", darwinArm64Binary).
		// Create tarballs for each platform. The Homebrew-style (x86_64) names
		// feed the brew formula; we also emit goarch-named (amd64) copies for
		// `apoxy upgrade` (getsavvyinc/upgrade-cli) to match against. The arm64
		// Homebrew names already match the upgrader's (case-insensitive) matcher,
		// so we don't duplicate them — GitHub asset names are case-insensitive
		// for uniqueness and `apoxy_Linux_arm64` / `apoxy_linux_arm64` would collide.
		WithExec([]string{"sh", "-c", "cd /tmp && cp /apoxy-linux-amd64 apoxy && tar czf /apoxy_Linux_x86_64.tar.gz apoxy && cp /apoxy_Linux_x86_64.tar.gz /apoxy_linux_amd64.tar.gz && rm apoxy"}).
		WithExec([]string{"sh", "-c", "cd /tmp && cp /apoxy-linux-arm64 apoxy && tar czf /apoxy_Linux_arm64.tar.gz apoxy && rm apoxy"}).
		WithExec([]string{"sh", "-c", "cd /tmp && cp /apoxy-darwin-amd64 apoxy && tar czf /apoxy_Darwin_x86_64.tar.gz apoxy && cp /apoxy_Darwin_x86_64.tar.gz /apoxy_darwin_amd64.tar.gz && rm apoxy"}).
		WithExec([]string{"sh", "-c", "cd /tmp && cp /apoxy-darwin-arm64 apoxy && tar czf /apoxy_Darwin_arm64.tar.gz apoxy && rm apoxy"}).
		// Compute SHA256 checksums for all tarballs. Run from / so the file
		// names in checksums.txt have no leading slash, which is what the
		// upgrade-cli parser expects.
		WithExec([]string{"sh", "-c", "cd / && sha256sum apoxy_*.tar.gz > /checksums.txt && cat /checksums.txt"}).
		WithExec(githubReleaseArgs(tag, releaseNotes)).
		WithExec(append([]string{
			"gh", "release", "upload", tag,
			"--clobber", "--repo", "github.com/apoxy-dev/apoxy",
		},
			// Raw binaries for install.sh.
			"/apoxy-linux-amd64",
			"/apoxy-linux-arm64",
			"/apoxy-darwin-amd64",
			"/apoxy-darwin-arm64",
			// Homebrew-style tarballs.
			"/apoxy_Linux_x86_64.tar.gz",
			"/apoxy_Linux_arm64.tar.gz",
			"/apoxy_Darwin_x86_64.tar.gz",
			"/apoxy_Darwin_arm64.tar.gz",
			// goarch-named tarballs + checksums.txt for `apoxy upgrade`.
			"/apoxy_linux_amd64.tar.gz",
			"/apoxy_darwin_amd64.tar.gz",
			"/checksums.txt",
		)), nil
}

// homebrewFormulaTemplate is the template for the Homebrew formula.
// It is written fresh each release so we don't depend on placeholder values
// surviving in the homebrew-tap repository between releases.
const homebrewFormulaTemplate = `# This file is generated automatically by the Apoxy release pipeline.
# Do not edit manually — the source of truth is in the apoxy repo at ci/main.go.
class Apoxy < Formula
  desc "Apoxy CLI - cloud-native API proxy"
  homepage "https://apoxy.dev"
  version "{{VERSION}}"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/apoxy-dev/apoxy/releases/download/{{TAG}}/apoxy_Darwin_arm64.tar.gz"
      sha256 "{{SHA_DARWIN_ARM64}}"
    else
      url "https://github.com/apoxy-dev/apoxy/releases/download/{{TAG}}/apoxy_Darwin_x86_64.tar.gz"
      sha256 "{{SHA_DARWIN_X86_64}}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/apoxy-dev/apoxy/releases/download/{{TAG}}/apoxy_Linux_arm64.tar.gz"
      sha256 "{{SHA_LINUX_ARM64}}"
    else
      url "https://github.com/apoxy-dev/apoxy/releases/download/{{TAG}}/apoxy_Linux_x86_64.tar.gz"
      sha256 "{{SHA_LINUX_X86_64}}"
    end
  end

  def install
    bin.install "apoxy"
  end

  test do
    system "#{bin}/apoxy", "version"
  end
end
`

const (
	homebrewTapRepo     = "apoxy-dev/homebrew-tap"
	homebrewTapBranch   = "main"
	homebrewFormulaPath = "Formula/apoxy.rb"
)

// homebrewTarballs maps each SHA placeholder of the formula to its release
// tarball.
var homebrewTarballs = map[string]string{
	"{{SHA_DARWIN_ARM64}}":  "apoxy_Darwin_arm64.tar.gz",
	"{{SHA_DARWIN_X86_64}}": "apoxy_Darwin_x86_64.tar.gz",
	"{{SHA_LINUX_ARM64}}":   "apoxy_Linux_arm64.tar.gz",
	"{{SHA_LINUX_X86_64}}":  "apoxy_Linux_x86_64.tar.gz",
}

// PublishHomebrewFormula writes the formula for tag to homebrew-tap main. The
// commit goes through createCommitOnBranch, because main accepts only signed
// commits.
func (m *ApoxyCli) PublishHomebrewFormula(
	ctx context.Context,
	tag string,
	githubToken *dagger.Secret,
	homebrewToken *dagger.Secret,
) (string, error) {
	tapToken, err := homebrewToken.Plaintext(ctx)
	if err != nil {
		return "", fmt.Errorf("read homebrew-tap token: %w", err)
	}

	sums, err := dag.Container().
		From("ubuntu:22.04").
		WithEnvVariable("DEBIAN_FRONTEND", "noninteractive").
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "curl", "wget", "tar"}).
		WithExec([]string{"wget", "https://github.com/cli/cli/releases/download/v2.62.0/gh_2.62.0_linux_amd64.tar.gz"}).
		WithExec([]string{"tar", "xzf", "gh_2.62.0_linux_amd64.tar.gz"}).
		WithExec([]string{"mv", "gh_2.62.0_linux_amd64/bin/gh", "/usr/local/bin/gh"}).
		WithExec([]string{"rm", "-rf", "gh_2.62.0_linux_amd64", "gh_2.62.0_linux_amd64.tar.gz"}).
		WithSecretVariable("GITHUB_TOKEN", githubToken).
		WithExec([]string{"sh", "-c", "mkdir -p /releases && cd /releases && gh release download " + tag + " -R github.com/apoxy-dev/apoxy -p 'apoxy_*.tar.gz' && sha256sum apoxy_*.tar.gz"}).
		Stdout(ctx)
	if err != nil {
		return "", fmt.Errorf("download %s tarballs: %w", tag, err)
	}
	formula, err := renderHomebrewFormula(tag, sums)
	if err != nil {
		return "", err
	}

	gh := &githubGraphQL{url: githubGraphQLURL, token: tapToken, client: http.DefaultClient}
	repo := dag.Git("https://github.com/"+homebrewTapRepo+".git", dagger.GitOpts{
		HTTPAuthUsername: "x-access-token",
		HTTPAuthToken:    homebrewToken,
	})
	prepare := func(ctx context.Context, head string) (branchChange, error) {
		old, err := optionalFileContents(ctx, repo.Commit(head).Tree(), homebrewFormulaPath)
		if err != nil {
			return branchChange{}, err
		}
		return homebrewChange(old, formula), nil
	}
	oid, err := commitOnBranch(ctx, gh, homebrewTapRepo, homebrewTapBranch, "apoxy "+tag, prepare)
	if err != nil {
		return "", err
	}
	if oid == "" {
		return fmt.Sprintf("Formula for %s did not change; skipping commit.\n%s", tag, formula), nil
	}
	return fmt.Sprintf("Committed the formula for %s to %s@%s as %s.\n%s", tag, homebrewTapRepo, homebrewTapBranch, oid, formula), nil
}

// homebrewChange returns no change when the formula in the tap is already
// formula.
func homebrewChange(old, formula string) branchChange {
	if old == formula {
		return branchChange{}
	}
	return branchChange{writes: map[string]string{homebrewFormulaPath: formula}}
}

// renderHomebrewFormula fills the formula template for tag. sums is the
// output of sha256sum for the release tarballs.
func renderHomebrewFormula(tag, sums string) (string, error) {
	byFile := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(sums), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) != 64 {
			return "", fmt.Errorf("unexpected sha256sum line %q", line)
		}
		byFile[strings.TrimPrefix(f[1], "*")] = f[0]
	}
	repl := []string{"{{VERSION}}", strings.TrimPrefix(tag, "v"), "{{TAG}}", tag}
	for placeholder, file := range homebrewTarballs {
		sum, ok := byFile[file]
		if !ok {
			return "", fmt.Errorf("no sha256 for %s", file)
		}
		repl = append(repl, placeholder, sum)
	}
	return strings.NewReplacer(repl...).Replace(homebrewFormulaTemplate), nil
}

// EdgeRuntimeVersion is the version of the Apoxy edge-runtime fork.
const EdgeRuntimeVersion = "v0.1.0"

// GARRegistry is the Google Artifact Registry for internal images.
const GARRegistry = "us-west1-docker.pkg.dev"

// PublicGARRepo is the public Artifact Registry repo Apoxy's published images
// live in (anonymous-pullable; same repo clrk publishes to). Replaces Docker Hub.
// The CLI pulls from this same repo — keep in sync with pkg/drivers.imageRegistry.
const PublicGARRepo = GARRegistry + "/apoxy-dev/public"

// linuxPlatforms are the OS/arch targets every multi-arch image is built for.
var linuxPlatforms = []string{"linux/amd64", "linux/arm64"}

func (m *ApoxyCli) BuildEdgeRuntime(
	ctx context.Context,
	platform string,
	// +optional
	src *dagger.Directory,
) *dagger.Container {
	if src == nil {
		src = dag.Git("https://github.com/apoxy-dev/edge-runtime").
			Branch("main").
			Tree()
	}
	p := dagger.Platform(platform)
	goarch := archOf(p)
	targetArch := canonArchFromGoArch(goarch)

	builder := dag.Container(dagger.ContainerOpts{Platform: p}).
		From("rust:1.82.0-bookworm").
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "llvm-dev", "libclang-dev", "gcc", "cmake", "binutils", "clang", "mold", "curl"}).
		// Install sccache for compilation caching (0.11.0 is compatible with rustc 1.82.0).
		WithExec([]string{"sh", "-c", "curl -fsSL https://github.com/mozilla/sccache/releases/download/v0.11.0/sccache-v0.11.0-$(uname -m)-unknown-linux-musl.tar.gz | tar xzf - -C /usr/local/bin --strip-components=1 --wildcards '*/sccache'"}).
		WithEnvVariable("RUSTC_WRAPPER", "/usr/local/bin/sccache").
		// Configure mold as linker for faster linking.
		WithEnvVariable("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "clang").
		WithEnvVariable("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-C link-arg=-fuse-ld=mold").
		WithEnvVariable("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER", "clang").
		WithEnvVariable("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-C link-arg=-fuse-ld=mold").
		WithMountedCache("/usr/local/cargo/registry", dag.CacheVolume("cargo-registry-"+goarch)).
		WithMountedCache("/src/target", dag.CacheVolume("cargo-target-"+goarch)).
		WithMountedCache("/root/.cache/sccache", dag.CacheVolume("sccache-"+targetArch)).
		WithWorkdir("/src").
		WithDirectory("/src", src)

	return builder.WithExec([]string{"cargo", "build", "--release"})
}

// edgeRuntimeTag returns the GAR tag for an edge-runtime commit. The tag comes
// from the edge-runtime commit, so apoxy commits that do not change edge-runtime
// use the same image and do not push a new one.
func edgeRuntimeTag(rev string) string {
	if len(rev) > 7 {
		rev = rev[:7]
	}
	return "er-" + rev
}

// imageExists reports whether ref is in the registry. A failed lookup counts as
// missing, so the caller builds the image again.
func (m *ApoxyCli) imageExists(ctx context.Context, gcrCreds *dagger.Secret, ref string) bool {
	out, err := m.CraneContainer(ctx, gcrCreds).
		// Do not use a cached result from an earlier run.
		WithEnvVariable("CACHE_BUST", time.Now().String()).
		WithExec([]string{"sh", "-c", `crane digest "$0" >/dev/null 2>&1 && echo found || echo missing`, ref}).
		Stdout(ctx)
	return err == nil && strings.TrimSpace(out) == "found"
}

// PublishEdgeRuntime builds edge-runtime at commit rev for the host architecture
// and publishes it to GAR. It does nothing if the image for rev already exists.
// This should be run on native arch workers (amd64 and arm64) in parallel.
func (m *ApoxyCli) PublishEdgeRuntime(
	ctx context.Context,
	gcrCreds *dagger.Secret,
	// Full commit SHA of github.com/apoxy-dev/edge-runtime.
	rev string,
) error {
	platform := hostPlatform()
	goarch := runtime.GOARCH

	ref := fmt.Sprintf("%s/apoxy-internal/cloud/edge-runtime:%s-%s", GARRegistry, edgeRuntimeTag(rev), goarch)
	if m.imageExists(ctx, gcrCreds, ref) {
		fmt.Printf("Image %s exists, skipping edge-runtime build\n", ref)
		return nil
	}

	// Build edge-runtime and copy binary out of cache mount.
	src := dag.Git("https://github.com/apoxy-dev/edge-runtime").Commit(rev).Tree()
	builder := m.BuildEdgeRuntime(ctx, platform, src).
		WithExec([]string{"cp", "/src/target/release/edge-runtime", "/edge-runtime"})

	// Create container with edge-runtime binary.
	ctr := dag.Container().
		From("debian:bookworm-slim").
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "libssl-dev", "ca-certificates"}).
		WithExec([]string{"rm", "-rf", "/var/lib/apt/lists/*"}).
		WithFile("/usr/local/bin/edge-runtime", builder.File("/edge-runtime"))

	// Publish to GAR with arch-specific tag.
	addr, err := ctr.
		WithRegistryAuth(GARRegistry, "_json_key", gcrCreds).
		Publish(ctx, ref)
	if err != nil {
		return fmt.Errorf("failed to publish edge-runtime: %w", err)
	}

	fmt.Printf("Published edge-runtime image to %s\n", addr)
	return nil
}

// PublishEdgeRuntimeMultiarch combines arch-specific edge-runtime images into a multi-arch manifest in GAR.
func (m *ApoxyCli) PublishEdgeRuntimeMultiarch(
	ctx context.Context,
	gcrCreds *dagger.Secret,
	// Full commit SHA of github.com/apoxy-dev/edge-runtime.
	rev string,
) error {
	manifest := fmt.Sprintf("%s/apoxy-internal/cloud/edge-runtime:%s", GARRegistry, edgeRuntimeTag(rev))
	if m.imageExists(ctx, gcrCreds, manifest) {
		fmt.Printf("Image %s exists, skipping edge-runtime manifest\n", manifest)
		return nil
	}

	crane := m.CraneContainer(ctx, gcrCreds)
	craneCmd := []string{
		"crane", "index", "append",
		"--manifest", manifest + "-amd64",
		"--manifest", manifest + "-arm64",
		"--tag", manifest,
	}

	output, err := crane.WithExec(craneCmd).Stdout(ctx)
	if err != nil {
		return fmt.Errorf("failed to create multi-arch manifest for edge-runtime: %w", err)
	}
	fmt.Printf("Published multi-arch edge-runtime image: %s\n", output)
	return nil
}

// PullEdgeRuntime pulls edge-runtime from GAR or builds from source.
// If edgeRuntimeTag is provided, pulls from GAR.
// Otherwise builds from source (slow, avoid in CI).
func (m *ApoxyCli) PullEdgeRuntime(
	ctx context.Context,
	// +default=linux/arm64
	platform dagger.Platform,
	// +optional
	apoxyCliSrc *dagger.Directory,
	// +optional
	edgeRuntimeTag string,
	// +optional
	gcrCreds *dagger.Secret,
) *dagger.Container {
	goarch := archOf(platform)

	var edgeRuntimeBinary *dagger.File

	if edgeRuntimeTag != "" {
		// Pull pre-built edge-runtime from GAR.
		edgeRuntimeCtr := dag.Container(dagger.ContainerOpts{Platform: platform}).
			WithRegistryAuth(GARRegistry, "_json_key", gcrCreds).
			From(fmt.Sprintf("%s/apoxy-internal/cloud/edge-runtime:%s", GARRegistry, edgeRuntimeTag))
		edgeRuntimeBinary = edgeRuntimeCtr.File("/usr/local/bin/edge-runtime")
	} else {
		// Build from source (fallback for local dev).
		targetArch := canonArchFromGoArch(goarch)
		edgeRuntimeSrc := dag.Git("https://github.com/apoxy-dev/edge-runtime").
			Branch("main").
			Tree()

		builder := dag.Container(dagger.ContainerOpts{Platform: platform}).
			From("rust:1.82.0-bookworm").
			WithExec([]string{"apt-get", "update"}).
			WithExec([]string{"apt-get", "install", "-y", "llvm-dev", "libclang-dev", "gcc", "cmake", "binutils", "clang", "mold", "curl"}).
			WithExec([]string{"sh", "-c", "curl -fsSL https://github.com/mozilla/sccache/releases/download/v0.11.0/sccache-v0.11.0-$(uname -m)-unknown-linux-musl.tar.gz | tar xzf - -C /usr/local/bin --strip-components=1 --wildcards '*/sccache'"}).
			WithEnvVariable("RUSTC_WRAPPER", "/usr/local/bin/sccache").
			WithEnvVariable("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "clang").
			WithEnvVariable("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-C link-arg=-fuse-ld=mold").
			WithEnvVariable("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER", "clang").
			WithEnvVariable("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-C link-arg=-fuse-ld=mold").
			WithMountedCache("/usr/local/cargo/registry", dag.CacheVolume("cargo-registry-"+goarch)).
			WithMountedCache("/src/target", dag.CacheVolume("cargo-target-"+goarch)).
			WithMountedCache("/root/.cache/sccache", dag.CacheVolume("sccache-"+targetArch)).
			WithWorkdir("/src").
			WithDirectory("/src", edgeRuntimeSrc)

		builder = builder.WithExec([]string{"cargo", "build", "--release"})
		edgeRuntimeBinary = builder.File("/src/target/release/edge-runtime")
	}

	// Create container with the binary and main service.
	ctr := dag.Container(dagger.ContainerOpts{Platform: platform}).
		From("debian:bookworm-slim").
		WithExec([]string{"apt-get", "update"}).
		WithExec([]string{"apt-get", "install", "-y", "libssl-dev", "ca-certificates"}).
		WithExec([]string{"rm", "-rf", "/var/lib/apt/lists/*"}).
		WithFile("/usr/local/bin/edge-runtime", edgeRuntimeBinary).
		WithExec([]string{"mkdir", "-p", "/etc/main"})

	if apoxyCliSrc != nil {
		ctr = ctr.WithFile("/etc/main/index.ts", apoxyCliSrc.File("pkg/edgefunc/mainservice/main-service.ts"))
	}

	return ctr
}

// BuildAPIServer builds an API server binary.
func (m *ApoxyCli) BuildAPIServer(
	ctx context.Context,
	src *dagger.Directory,
	// +optional
	platform string,
	// +optional
	edgeRuntimeTag string,
	// +optional
	gcrCreds *dagger.Secret,
) *dagger.Container {
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	p := dagger.Platform(platform)
	goarch := archOf(p)

	builder := m.BuilderContainer(ctx, src).
		WithEnvVariable("GOARCH", goarch).
		WithEnvVariable("GOOS", "linux").
		WithEnvVariable("CGO_ENABLED", "1").
		WithEnvVariable("CC", fmt.Sprintf("zig-wrapper cc --target=%s-linux-musl", canonArchFromGoArch(goarch))).
		WithExec([]string{"go", "build", "-tags", "sqlite_enable_dbstat_vtab", "-o", "apiserver", "./cmd/apiserver"})

	runtimeCtr := m.PullEdgeRuntime(ctx, p, src, edgeRuntimeTag, gcrCreds)

	return dag.Container(dagger.ContainerOpts{Platform: p}).
		From(wolfiBase).
		WithExec([]string{"apk", "add", "-u", caBundleFloor}).
		WithFile("/bin/apiserver", builder.File("/src/apiserver")).
		WithFile("/bin/edge-runtime", runtimeCtr.File("/usr/local/bin/edge-runtime")).
		WithDirectory("/etc/main", runtimeCtr.Directory("/etc/main")).
		WithEntrypoint([]string{"/bin/apiserver"})
}

func archOf(p dagger.Platform) string {
	return platforms.MustParse(string(p)).Architecture
}

func osOf(p dagger.Platform) string {
	return platforms.MustParse(string(p)).OS
}

// hostPlatform returns the host platform string (e.g., "linux/amd64").
func hostPlatform() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// CraneContainer returns a container with crane installed and authenticated to GAR.
func (m *ApoxyCli) CraneContainer(ctx context.Context, gcrCreds *dagger.Secret) *dagger.Container {
	cranePlatform := "x86_64"
	if runtime.GOARCH == "arm64" {
		cranePlatform = "arm64"
	}

	return dag.Container(dagger.ContainerOpts{Platform: dagger.Platform(hostPlatform())}).
		From("alpine:latest").
		WithExec([]string{"apk", "add", "--no-cache", "curl"}).
		WithExec([]string{
			"sh", "-c",
			fmt.Sprintf("curl -sL https://github.com/google/go-containerregistry/releases/latest/download/go-containerregistry_Linux_%s.tar.gz | tar xzf - -C /usr/local/bin crane", cranePlatform),
		}).
		WithSecretVariable("GCR_CREDS", gcrCreds).
		WithExec([]string{
			"sh", "-c",
			fmt.Sprintf(`echo "$GCR_CREDS" | crane auth login %s -u _json_key --password-stdin`, GARRegistry),
		})
}

// BuildBackplane builds a backplane binary.
func (m *ApoxyCli) BuildBackplane(
	ctx context.Context,
	src *dagger.Directory,
	// +optional
	platform string,
	// +optional
	edgeRuntimeTag string,
	// +optional
	gcrCreds *dagger.Secret,
) *dagger.Container {
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	p := dagger.Platform(platform)
	goarch := archOf(p)

	bpOut := filepath.Join("build", "backplane-"+goarch)
	dsOut := filepath.Join("build", "dial-stdio-"+goarch)
	otelOut := filepath.Join("build", "otel-collector-"+goarch)

	builder := m.BuilderContainer(ctx, src).
		WithEnvVariable("GOARCH", goarch).
		WithEnvVariable("GOOS", "linux").
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod-"+goarch)).
		WithEnvVariable("GOMODCACHE", "/go/pkg/mod").
		WithMountedCache("/go/build-cache", dag.CacheVolume("go-build-"+goarch)).
		WithEnvVariable("GOCACHE", "/go/build-cache").
		WithEnvVariable("CGO_ENABLED", "1").
		WithEnvVariable("CC", fmt.Sprintf("zig-wrapper cc --target=%s-linux-musl", canonArchFromGoArch(goarch))).
		WithExec([]string{"go", "build", "-tags", "sqlite_enable_dbstat_vtab", "-ldflags", "-v -linkmode=external", "-o", bpOut, "./cmd/backplane"}).
		WithExec([]string{"go", "build", "-ldflags", "-v -linkmode=external", "-o", dsOut, "./cmd/dial-stdio"}).
		WithExec([]string{"wget", "https://github.com/apoxy-dev/otel-collector/archive/refs/tags/v1.2.0.tar.gz"}).
		WithExec([]string{"tar", "-xvf", "v1.2.0.tar.gz"}).
		WithExec([]string{"mkdir", "-p", "/src/github.com/apoxy-dev"}).
		WithExec([]string{"mv", "otel-collector-1.2.0", "/src/github.com/apoxy-dev/otel-collector"}).
		WithEnvVariable("CGO_ENABLED", "0").
		WithWorkdir("/src/github.com/apoxy-dev/otel-collector/otelcol-apoxy").
		WithExec([]string{"go", "build", "-o", "/src/" + otelOut}).
		WithWorkdir("/src")

	runtimeCtr := m.PullEdgeRuntime(ctx, p, src, edgeRuntimeTag, gcrCreds)

	return dag.Container(dagger.ContainerOpts{Platform: p}).
		From(wolfiBase).
		WithExec(apkAddLegacyIptables(caBundleFloor, "iptables", "ip6tables", "iproute2", "net-tools")).
		WithFile("/bin/backplane", builder.File(bpOut)).
		WithFile("/bin/dial-stdio", builder.File(dsOut)).
		WithFile("/bin/otel-collector", builder.File(otelOut)).
		WithFile("/bin/edge-runtime", runtimeCtr.File("/usr/local/bin/edge-runtime")).
		WithDirectory("/etc/main", runtimeCtr.Directory("/etc/main")).
		WithExec([]string{
			"/bin/backplane",
			"--project_id=apoxy",
			"--proxy=apoxy",
			"--replica=apoxy",
			"--apiserver_addr=localhost:8443",
			"--use_envoy_contrib=true",
			"--download_envoy_only=true",
		}).
		WithEntrypoint([]string{"/bin/backplane"})
}

// BuildTunnelproxy builds a tunnel proxy binary.
func (m *ApoxyCli) BuildTunnelproxy(
	ctx context.Context,
	src *dagger.Directory,
	// +optional
	platform string,
) *dagger.Container {
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	p := dagger.Platform(platform)
	goarch := archOf(p)

	tpOut := filepath.Join("build", "tunnelproxy-"+goarch)

	builder := m.BuilderContainer(ctx, src).
		WithEnvVariable("GOARCH", goarch).
		WithEnvVariable("GOOS", "linux").
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod-"+goarch)).
		WithEnvVariable("GOMODCACHE", "/go/pkg/mod").
		WithMountedCache("/go/build-cache", dag.CacheVolume("go-build-"+goarch)).
		WithEnvVariable("GOCACHE", "/go/build-cache").
		WithEnvVariable("CGO_ENABLED", "1").
		WithEnvVariable("CC", fmt.Sprintf("zig-wrapper cc --target=%s-linux-musl", canonArchFromGoArch(goarch))).
		WithExec([]string{"go", "build", "-tags", "sqlite_enable_dbstat_vtab", "-ldflags", "-v -linkmode=external", "-o", tpOut, "./cmd/tunnelproxy"}).
		WithWorkdir("/src")

	return dag.Container(dagger.ContainerOpts{Platform: p}).
		From(wolfiBase).
		WithExec(apkAddLegacyIptables(caBundleFloor, "iptables", "ip6tables", "iproute2", "net-tools", "sed", "coreutils")).
		WithFile("/bin/tunnelproxy", builder.File(tpOut)).
		WithEntrypoint([]string{"/bin/tunnelproxy"})
}

// consoleDriftScript regenerates the console's committed codegen artifacts and
// fails if either is stale. It diffs against snapshots (cmp) rather than
// `git diff`, so it does not depend on a .git checkout being in the build
// context. The Go-rendered spec is mounted at /tmp/fresh-openapi.json.
const consoleDriftScript = `set -eu
if ! cmp -s /src/console/openapi.json /tmp/fresh-openapi.json; then
  echo "::error::console/openapi.json is stale. Regenerate: go run ./cmd/openapi-dump -o console/openapi.json -title \"Apoxy Console API\" -version v0"
  diff /src/console/openapi.json /tmp/fresh-openapi.json | head -40 || true
  exit 1
fi
cp /src/console/apps/apoxy-console/src/schema/schema.d.ts /tmp/schema.committed.d.ts
cp /src/console/apps/apoxy-console/src/schema/resource-schemas.ts /tmp/resource-schemas.committed.ts
pnpm -C /src/console codegen
if ! cmp -s /src/console/apps/apoxy-console/src/schema/schema.d.ts /tmp/schema.committed.d.ts; then
  echo "::error::console schema.d.ts is stale. Regenerate: pnpm -C console codegen"
  exit 1
fi
if ! cmp -s /src/console/apps/apoxy-console/src/schema/resource-schemas.ts /tmp/resource-schemas.committed.ts; then
  echo "::error::console resource-schemas.ts is stale. Regenerate: pnpm -C console codegen"
  exit 1
fi
echo "console: no codegen drift"
`

// Test runs the tunnel data path and TLS metric tests with the race detector on BoringSSL.
// It also runs the CI tests that need no generated Dagger code.
func (m *ApoxyCli) Test(ctx context.Context, src *dagger.Directory) (string, error) {
	// The tunnel tests use the VPC test relay, which links BoringSSL.
	return m.withBoringSSL(m.BuilderContainer(ctx, src), "").
		WithExec([]string{"go", "test", "-race", "-short", "./pkg/net/...", "./pkg/netstack/...", "./pkg/tunnel/...", "./pkg/tlsmetrics/..."}).
		WithWorkdir("/src/ci").
		// The version check reads files outside the ci module, which the test cache does not follow.
		WithExec([]string{"go", "test", "-count=1", "./internal/helmrules/...", "./internal/daggerversion/...", "./internal/perfsuite/...", "./internal/cabundle/..."}).
		// The perf modules are Go modules of their own.
		WithWorkdir("/src/ci/modules/aws").
		WithExec([]string{"go", "test", "-count=1", "./awsx/..."}).
		WithWorkdir("/src/ci/modules/perf").
		WithExec([]string{"go", "test", "-count=1", "./perfspec/..."}).
		Stdout(ctx)
}

// Console installs the console pnpm workspace, type-checks, tests and builds it,
// then verifies the committed OpenAPI/TS codegen is not stale. The OpenAPI spec
// is rendered from the Go API types in the Go builder (the codegen source of
// truth) and compared against the committed artifacts in a Node container, so
// the whole check runs hermetically in Dagger — the daggerized form of the
// `console-check` job.
func (m *ApoxyCli) Console(ctx context.Context, src *dagger.Directory) (string, error) {
	freshSpec := m.BuilderContainer(ctx, src).
		WithExec([]string{
			"go", "run", "./cmd/openapi-dump",
			"-o", "/tmp/openapi.json",
			"-title", "Apoxy Console API",
			"-version", "v0",
		}).
		File("/tmp/openapi.json")

	return dag.Container().
		From("node:20-bookworm").
		WithEnvVariable("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0").
		// Pin the exact pnpm from package.json's packageManager so the committed
		// lockfile is read by a compatible pnpm (the bundled corepack default is
		// an older major and rejects the lockfile).
		WithExec([]string{"corepack", "enable"}).
		WithExec([]string{"corepack", "prepare", "pnpm@10.11.0", "--activate"}).
		WithMountedCache("/pnpm-store", dag.CacheVolume("pnpm-store")).
		// Exclude host node_modules/dist: they are platform-specific (macOS) and
		// carry their own incompatible internal lockfile, which breaks install.
		WithDirectory("/src", src, dagger.ContainerWithDirectoryOpts{
			Exclude: []string{"secrets/**", "**/node_modules/**", "**/dist/**"},
		}).
		WithWorkdir("/src/console").
		WithExec([]string{"pnpm", "config", "set", "store-dir", "/pnpm-store"}).
		WithExec([]string{"pnpm", "install", "--frozen-lockfile"}).
		WithExec([]string{"pnpm", "-r", "typecheck"}).
		WithExec([]string{"pnpm", "-r", "test"}).
		WithExec([]string{"pnpm", "-C", "apps/apoxy-console", "build"}).
		WithFile("/tmp/fresh-openapi.json", freshSpec).
		WithExec([]string{"sh", "-c", consoleDriftScript}).
		Stdout(ctx)
}

// buildWorkerdManager builds the workerd-manager runtime container: the APO-796
// ServiceManager data plane. It is its own runsc re-exec target
// (sandbox.DispatchRunsc) and runs stock workerd in a gVisor sandbox. It is not a
// standalone dagger function (no dagger.gen.go case) — the publish loop calls it
// directly — because regenerating the dagger bindings is out of band; promote it
// to an exported dagger function via codegen when convenient.
func (m *ApoxyCli) buildWorkerdManager(
	ctx context.Context,
	src *dagger.Directory,
	platform string,
	clrkSrc *dagger.Directory,
	githubToken *dagger.Secret,
) *dagger.Container {
	return m.buildRunscBinaryImage(ctx, src, platform, clrkSrc, githubToken, "./cmd/workerd-manager", "workerd-manager")
}

// buildRunscBinaryImage builds a static, runsc-capable container for the
// workerd-manager DispatchRunsc binary. The binary is its own runsc re-exec
// target, so the image entrypoint and /proc/self/exe must be the same stable
// path. CGO is off (the gVisor systrap runtime + in-Sentry netstack link without
// cgo), matching the GOOS=linux cross-compile.
//
// clrk is a private module. For local builds, pass clrkSrc to mount a sibling
// clrk checkout and replace the go.mod pin. For CI, pass githubToken so the
// builder can fetch the pinned clrk commit over HTTPS.
func (m *ApoxyCli) buildRunscBinaryImage(
	ctx context.Context,
	src *dagger.Directory,
	platform string,
	clrkSrc *dagger.Directory,
	githubToken *dagger.Secret,
	cmdPath string,
	binName string,
) *dagger.Container {
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	p := dagger.Platform(platform)
	goarch := archOf(p)

	out := filepath.Join("build", binName+"-"+goarch)

	builder := m.BuilderContainer(ctx, src).
		WithEnvVariable("GOARCH", goarch).
		WithEnvVariable("GOOS", "linux").
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-mod-"+goarch)).
		WithEnvVariable("GOMODCACHE", "/go/pkg/mod").
		WithMountedCache("/go/build-cache", dag.CacheVolume("go-build-"+goarch)).
		WithEnvVariable("GOCACHE", "/go/build-cache").
		WithEnvVariable("CGO_ENABLED", "0")

	// Private apoxy-dev/* modules (the gvisor/quic-go forks and clrk) are fetched
	// over HTTPS with the token; configure it independently of the clrk override.
	if githubToken != nil {
		builder = builder.
			WithEnvVariable("GOPRIVATE", "github.com/apoxy-dev/*").
			WithSecretVariable("GITHUB_TOKEN", githubToken).
			WithExec([]string{"sh", "-c",
				`git config --global url."https://x-access-token:${GITHUB_TOKEN}@github.com/".insteadOf "https://github.com/"`})
	}
	// Override the clrk pin with a local sibling checkout when provided (local
	// builds, or iterating on clrk alongside the runtime).
	if clrkSrc != nil {
		builder = builder.
			WithMountedDirectory("/clrk", clrkSrc).
			WithExec([]string{"go", "mod", "edit", "-replace", "github.com/apoxy-dev/clrk=/clrk"})
	}

	builder = builder.
		WithExec([]string{"go", "build", "-ldflags", "-v", "-o", out, cmdPath}).
		WithWorkdir("/src")

	return dag.Container(dagger.ContainerOpts{Platform: p}).
		From(wolfiBase).
		// runsc needs a real rootfs (the Sentry chroot reads /etc/localtime) plus
		// basic net tooling for sandbox setup and the resident egress path.
		WithExec(apkAddLegacyIptables(caBundleFloor, "iptables", "ip6tables", "iproute2")).
		WithFile("/bin/"+binName, builder.File(out)).
		WithEntrypoint([]string{"/bin/" + binName})
}

// buildWorkerd builds the stock upstream workerd OCI image the APO-796 resident
// runs (referenced via `apoxy dev --workerd-image` and the manager's
// --workerd_image). It does NOT compile workerd: it lifts the prebuilt
// @cloudflare/workerd-linux-<arch> binary from npm into a minimal wolfi image
// with `workerd` on PATH. The npm package name encodes the target arch, so the
// fetch container's own platform is irrelevant. Pin `version` for reproducibility;
// it must support the WorkerLoader binding the resident dispatcher uses.
func (m *ApoxyCli) buildWorkerd(
	ctx context.Context,
	platform string,
	// +optional
	version string,
) *dagger.Container {
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	if version == "" {
		version = "latest"
	}
	p := dagger.Platform(platform)
	npmArch := "64"
	if archOf(p) == "arm64" {
		npmArch = "arm64"
	}
	npmPkg := "@cloudflare/workerd-linux-" + npmArch

	workerdBin := dag.Container().
		From("node:22-bookworm-slim").
		// --force bypasses npm's EBADPLATFORM check so the target-arch
		// prebuilt installs on a different-arch builder (the arm64 package
		// on the amd64 runner, which otherwise fails with "Unsupported
		// platform ... wanted cpu arm64, current x64" and reds every push).
		// We only extract the binary here, never execute it, so no emulation
		// is needed; npm's --os/--cpu flags do NOT override this check for a
		// directly-named package.
		WithExec([]string{"npm", "install", "--no-save", "--force", "--prefix", "/w", npmPkg + "@" + version}).
		File("/w/node_modules/" + npmPkg + "/bin/workerd")

	return dag.Container(dagger.ContainerOpts{Platform: p}).
		From(wolfiBase).
		// workerd is dynamically linked against libstdc++/libgcc.
		WithExec([]string{"apk", "add", "-u", caBundleFloor, "libstdc++", "libgcc"}).
		WithFile("/usr/bin/workerd", workerdBin).
		WithEntrypoint([]string{"/usr/bin/workerd"})
}

// caBundleVariants reads each variant's CA bundle for cabundle.CheckImage.
func caBundleVariants(ctx context.Context, variants []*dagger.Container) ([]cabundle.Variant, error) {
	var out []cabundle.Variant
	for _, v := range variants {
		platform, err := v.Platform(ctx)
		if err != nil {
			return nil, err
		}
		found, err := v.Rootfs().Glob(ctx, strings.TrimPrefix(caBundlePath, "/"))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", platform, err)
		}
		if len(found) == 0 {
			out = append(out, cabundle.Variant{Platform: string(platform), Missing: true})
			continue
		}
		bundle, err := v.File(caBundlePath).Contents(ctx)
		if err != nil {
			return nil, fmt.Errorf("%s: read %s: %w", platform, caBundlePath, err)
		}
		out = append(out, cabundle.Variant{Platform: string(platform), Bundle: []byte(bundle)})
	}
	return out, nil
}

// verifyCABundles fails if any variant lacks a CA bundle or trusts a compromised eMudhra CA.
func verifyCABundles(ctx context.Context, name string, variants []*dagger.Container) error {
	vs, err := caBundleVariants(ctx, variants)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return cabundle.CheckImage(name, vs, false)
}

// publishMultiarch publishes a multi-arch image — one OCI manifest spanning the
// given per-platform variants — to the public GAR repo as <name>:<tag>.
func publishMultiarch(ctx context.Context, gcrCreds *dagger.Secret, name, tag string, variants []*dagger.Container) error {
	if err := verifyCABundles(ctx, name, variants); err != nil {
		return err
	}
	addr, err := dag.Container().
		WithRegistryAuth(GARRegistry, "_json_key", gcrCreds).
		Publish(ctx, PublicGARRepo+"/"+name+":"+tag, dagger.ContainerPublishOpts{
			PlatformVariants: variants,
		})
	if err != nil {
		return err
	}
	fmt.Printf("Published %s image to %s\n", name, addr)
	return nil
}

// PublishWorkerd builds the stock workerd image for both linux platforms and
// publishes it. Separated from PublishImages so the workerd runtime image (which
// needs no clrk/source build) can be pushed on its own.
func (m *ApoxyCli) PublishWorkerd(
	ctx context.Context,
	gcrCreds *dagger.Secret,
	tag string,
	// +optional
	version string,
) error {
	var ctrs []*dagger.Container
	for _, platform := range linuxPlatforms {
		ctrs = append(ctrs, m.buildWorkerd(ctx, platform, version))
	}
	return publishMultiarch(ctx, gcrCreds, "workerd", tag, ctrs)
}

// publishTarget is one multi-platform image PublishImages pushes.
type publishTarget struct {
	name     string
	variants []*dagger.Container
}

// PublishImages publishes images to the registry.
func (m *ApoxyCli) PublishImages(
	ctx context.Context,
	src *dagger.Directory,
	tag string,
	sha string,
	// +optional
	edgeRuntimeTag string,
	// gcrCreds authenticates the push to the public GAR repo; required (every
	// image now publishes through publishMultiarch, which needs it).
	gcrCreds *dagger.Secret,
	// +optional
	githubToken *dagger.Secret,
) error {
	var apiCtrs, bCtrs, tpCtrs, wdCtrs, wmCtrs, cliCtrs []*dagger.Container
	for _, platform := range linuxPlatforms {
		apiCtrs = append(apiCtrs, m.BuildAPIServer(ctx, src, platform, edgeRuntimeTag, gcrCreds))
		bCtrs = append(bCtrs, m.BuildBackplane(ctx, src, platform, edgeRuntimeTag, gcrCreds))
		tpCtrs = append(tpCtrs, m.BuildTunnelproxy(ctx, src, platform))
		// The stock workerd runtime image builds from the npm prebuilt with no
		// clrk/source dependency, so it always publishes.
		wdCtrs = append(wdCtrs, m.buildWorkerd(ctx, platform, ""))
		cliCtrs = append(cliCtrs, m.BuildCLIRelease(ctx, src, platform, tag, sha))
	}
	images := []publishTarget{
		{"apiserver", apiCtrs},
		{"backplane", bCtrs},
		{"tunnelproxy", tpCtrs},
		{"workerd", wdCtrs},
	}
	// workerd-manager depends on the private clrk module, which the default CI
	// GITHUB_TOKEN cannot fetch (clrk is a separate private repo). Publish it only
	// when a clrk-capable token is supplied.
	if githubToken != nil {
		for _, platform := range linuxPlatforms {
			wmCtrs = append(wmCtrs, m.buildWorkerdManager(ctx, src, platform, nil, githubToken))
		}
		images = append(images, publishTarget{"workerd-manager", wmCtrs})
	} else {
		fmt.Println("Skipping workerd-manager publish: no --github-token for the private clrk module")
	}
	images = append(images, publishTarget{"apoxy", cliCtrs})

	// Verify every image before the first push so a failure publishes nothing.
	for _, img := range images {
		if err := verifyCABundles(ctx, img.name, img.variants); err != nil {
			return err
		}
	}
	for _, img := range images {
		if err := publishMultiarch(ctx, gcrCreds, img.name, tag, img.variants); err != nil {
			return err
		}
	}
	return nil
}

// PublishHelmRelease publishes a Helm release.
func (m *ApoxyCli) PublishHelmRelease(
	ctx context.Context,
	src *dagger.Directory,
	gcrCreds *dagger.Secret,
	tag string,
) (string, error) {
	return dag.Container().
		From("cgr.dev/chainguard/helm:latest-dev").
		WithDirectory("/src", src).
		WithWorkdir("/src").
		WithSecretVariable("REGISTRY_PASSWORD", gcrCreds).
		WithExec([]string{
			"sh", "-c", fmt.Sprintf(`echo "$REGISTRY_PASSWORD" | helm registry login %s -u _json_key --password-stdin`, GARRegistry),
		}).
		WithExec([]string{
			"helm", "package",
			"--version", tag,
			"--app-version", tag,
			"--destination", "/tmp",
			"apoxy-gateway",
		}).
		WithExec([]string{
			"helm", "push",
			fmt.Sprintf("/tmp/apoxy-gateway-%s.tgz", tag),
			"oci://" + PublicGARRepo,
		}).
		Stdout(ctx)
}

// PrometheusImage pins the Prometheus release that checks the alert rules.
const PrometheusImage = "prom/prometheus:v3.5.0"

// helmTelemetryValues turns on the optional telemetry objects of the chart, so
// the lint covers the PrometheusRule, the dashboard ConfigMap and the pods
// metric of the autoscaler.
const helmTelemetryValues = `--set backplane.prometheusRule.enabled=true ` +
	`--set backplane.grafanaDashboard.enabled=true ` +
	`--set backplane.autoscaling.enabled=true ` +
	`--set 'backplane.autoscaling.podsMetrics[0].name=envoy_http_downstream_cx_active' ` +
	`--set 'backplane.autoscaling.podsMetrics[0].targetAverageValue=2700'`

// helmPassthroughValues sets the apiserver passthrough values, so the lint
// covers the extra arguments and the extra environment of the container.
const helmPassthroughValues = `--set-json 'apiserver.extraArgs=["--otel_collector_host=otel-collector"]' ` +
	`--set-json 'apiserver.extraEnv=[{"name":"APOXY_LINT_ENV","value":"1"}]'`

// LintHelmChart lints the Helm chart, renders it with the telemetry objects on,
// and checks the rendered alert rules and the Grafana dashboard. The src
// directory is deploy/helm, the same directory PublishHelmRelease packages.
func (m *ApoxyCli) LintHelmChart(
	ctx context.Context,
	src *dagger.Directory,
) (string, error) {
	render := dag.Container().
		From("cgr.dev/chainguard/helm:latest-dev").
		// The image runs as a user that cannot write to /out.
		WithUser("root").
		WithDirectory("/src", src).
		WithWorkdir("/src").
		WithExec([]string{"sh", "-c", strings.Join([]string{
			"set -e",
			"mkdir -p /out",
			"helm lint apoxy-gateway",
			"helm template apoxy-gateway apoxy-gateway " + helmTelemetryValues + " > /out/all.yaml",
			"helm template apoxy-gateway apoxy-gateway > /out/default.yaml",
			// The default values must not render any of the telemetry objects.
			`if grep -qE '^kind: (PrometheusRule|HorizontalPodAutoscaler)$' /out/default.yaml; then`,
			`  echo 'the chart renders telemetry objects with the default values' >&2`,
			`  exit 1`,
			`fi`,
			"helm template apoxy-gateway apoxy-gateway " + helmTelemetryValues +
				" -s templates/backplane_prometheusrule.yaml > /out/prometheusrule.yaml",
			"helm template apoxy-gateway apoxy-gateway " + helmPassthroughValues +
				" -s templates/apiserver_statefulset.yaml > /out/apiserver.yaml",
			// The apiserver container must carry both passthrough values.
			`if ! grep -q -- '--otel_collector_host=otel-collector' /out/apiserver.yaml; then`,
			`  echo 'the chart drops apiserver.extraArgs' >&2`,
			`  exit 1`,
			`fi`,
			`if ! grep -q 'APOXY_LINT_ENV' /out/apiserver.yaml; then`,
			`  echo 'the chart drops apiserver.extraEnv' >&2`,
			`  exit 1`,
			`fi`,
		}, "\n")})

	out, err := render.Stdout(ctx)
	if err != nil {
		return "", err
	}

	// promtool reads a file that starts with the rule groups, so take the
	// spec out of the rendered PrometheusRule here.
	manifest, err := render.File("/out/prometheusrule.yaml").Contents(ctx)
	if err != nil {
		return "", err
	}
	rules, err := helmrules.RulesFromPrometheusRule(manifest)
	if err != nil {
		return "", err
	}

	dashboard, err := src.File("apoxy-gateway/dashboards/backplane-envoy.json").Contents(ctx)
	if err != nil {
		return "", err
	}
	if err := helmrules.CheckDashboard(dashboard); err != nil {
		return "", err
	}

	rulesOut, err := dag.Container().
		From(PrometheusImage).
		WithNewFile("/out/rules.yaml", rules).
		WithExec([]string{"/bin/promtool", "check", "rules", "/out/rules.yaml"}).
		Stdout(ctx)
	if err != nil {
		return "", err
	}

	return out + rulesOut, nil
}
