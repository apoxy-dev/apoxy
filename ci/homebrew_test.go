package main

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestRenderHomebrewFormula(t *testing.T) {
	sum := func(c string) string { return strings.Repeat(c, 64) }
	full := strings.Join([]string{
		sum("a") + "  apoxy_Darwin_arm64.tar.gz",
		sum("b") + "  apoxy_Darwin_x86_64.tar.gz",
		sum("c") + "  apoxy_Linux_arm64.tar.gz",
		sum("d") + "  apoxy_Linux_x86_64.tar.gz",
		sum("e") + "  apoxy_darwin_amd64.tar.gz",
		sum("f") + " *apoxy_linux_amd64.tar.gz",
	}, "\n") + "\n"
	cases := []struct {
		name    string
		sums    string
		want    []string
		wantErr string
	}{
		{
			name: "all tarballs",
			sums: full,
			want: []string{
				`version "0.25.0"`,
				`releases/download/v0.25.0/apoxy_Darwin_arm64.tar.gz"` + "\n      sha256 \"" + sum("a") + `"`,
				`releases/download/v0.25.0/apoxy_Darwin_x86_64.tar.gz"` + "\n      sha256 \"" + sum("b") + `"`,
				`releases/download/v0.25.0/apoxy_Linux_arm64.tar.gz"` + "\n      sha256 \"" + sum("c") + `"`,
				`releases/download/v0.25.0/apoxy_Linux_x86_64.tar.gz"` + "\n      sha256 \"" + sum("d") + `"`,
			},
		},
		{
			name:    "missing tarball",
			sums:    strings.Join(strings.Split(full, "\n")[:3], "\n"),
			wantErr: "no sha256 for apoxy_Linux_x86_64.tar.gz",
		},
		{
			name:    "bad line",
			sums:    "abc  apoxy_Darwin_arm64.tar.gz",
			wantErr: "unexpected sha256sum line",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderHomebrewFormula("v0.25.0", tc.sums)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("renderHomebrewFormula() error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("renderHomebrewFormula() error = %v", err)
			}
			if strings.Contains(got, "{{") {
				t.Errorf("formula has a placeholder that is not filled:\n%s", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("formula does not contain %q:\n%s", w, got)
				}
			}
		})
	}
}

func TestCommitHomebrewFormula(t *testing.T) {
	cases := []struct {
		name      string
		old       string
		moves     int
		wantOID   string
		wantHeads []string
	}{
		{name: "new formula", old: "class Apoxy < Formula\nend\n", wantOID: "head1", wantHeads: []string{"head0"}},
		{name: "no formula in the tap", wantOID: "head1", wantHeads: []string{"head0"}},
		{name: "tap moves once", old: "old", moves: 1, wantOID: "head2", wantHeads: []string{"head0", "head1"}},
		{name: "formula did not change", old: "formula"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeGitHub{moves: tc.moves}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			gh := &githubGraphQL{url: srv.URL, token: "test-token", client: srv.Client()}

			prepare := func(context.Context, string) (branchChange, error) { return homebrewChange(tc.old, "formula"), nil }
			oid, err := commitOnBranch(context.Background(), gh, homebrewTapRepo, homebrewTapBranch, "apoxy v0.25.0", prepare)
			if err != nil {
				t.Fatalf("commitOnBranch() error = %v", err)
			}
			if oid != tc.wantOID {
				t.Errorf("commitOnBranch() = %q, want %q", oid, tc.wantOID)
			}
			var heads []string
			for _, c := range fake.commits {
				heads = append(heads, c.ExpectedHeadOid)
				want := commitOnBranchInput{
					Branch:          committableBranch{RepositoryNameWithOwner: "apoxy-dev/homebrew-tap", BranchName: "main"},
					ExpectedHeadOid: c.ExpectedHeadOid,
					FileChanges: fileChanges{Additions: []fileAddition{{
						Path:     "Formula/apoxy.rb",
						Contents: base64.StdEncoding.EncodeToString([]byte("formula")),
					}}},
					Message: commitMessage{Headline: "apoxy v0.25.0"},
				}
				if !reflect.DeepEqual(c, want) {
					t.Errorf("mutation input =\n%+v\nwant\n%+v", c, want)
				}
			}
			if !reflect.DeepEqual(heads, tc.wantHeads) {
				t.Errorf("mutation heads = %v, want %v", heads, tc.wantHeads)
			}
		})
	}
}
