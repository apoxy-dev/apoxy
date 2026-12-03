package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestBuildCommitInput(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct {
		name   string
		change changelogChange
		want   fileChanges
	}{
		{
			name: "new page, index and archive",
			change: changelogChange{writes: map[string]string{
				changelogPath + "/index.mdx":         "index",
				changelogPath + "/apoxy-v0-21-0.mdx": "page",
				changelogPath + "/archive.mdx":       "archive — ↗",
			}},
			want: fileChanges{Additions: []fileAddition{
				{Path: changelogPath + "/apoxy-v0-21-0.mdx", Contents: b64("page")},
				{Path: changelogPath + "/archive.mdx", Contents: b64("archive — ↗")},
				{Path: changelogPath + "/index.mdx", Contents: b64("index")},
			}},
		},
		{
			name: "archived pages are deleted",
			change: changelogChange{
				writes: map[string]string{changelogPath + "/index.mdx": "index"},
				deletes: []string{
					changelogPath + "/apoxy-v0-2-0.mdx",
					changelogPath + "/apoxy-v0-1-0.mdx",
				},
			},
			want: fileChanges{
				Additions: []fileAddition{{Path: changelogPath + "/index.mdx", Contents: b64("index")}},
				Deletions: []fileDeletion{
					{Path: changelogPath + "/apoxy-v0-1-0.mdx"},
					{Path: changelogPath + "/apoxy-v0-2-0.mdx"},
				},
			},
		},
		{
			name:   "deletions only",
			change: changelogChange{deletes: []string{changelogPath + "/apoxy-v0-1-0.mdx"}},
			want:   fileChanges{Deletions: []fileDeletion{{Path: changelogPath + "/apoxy-v0-1-0.mdx"}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildCommitInput(apoxyCloudRepo, "main", "abc123", "[docs2] add v0.21.0 release notes", tc.change)
			want := commitOnBranchInput{
				Branch:          committableBranch{RepositoryNameWithOwner: apoxyCloudRepo, BranchName: "main"},
				ExpectedHeadOid: "abc123",
				FileChanges:     tc.want,
				Message:         commitMessage{Headline: "[docs2] add v0.21.0 release notes"},
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("buildCommitInput() =\n%+v\nwant\n%+v", got, want)
			}
		})
	}
}

// fakeGitHub is a fake of the GitHub GraphQL endpoint. After each head read,
// main moves to a new commit while moves > 0.
type fakeGitHub struct {
	mu      sync.Mutex
	head    int
	moves   int
	commits []commitOnBranchInput
}

func (f *fakeGitHub) headOID() string { return fmt.Sprintf("head%d", f.head) }

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		http.Error(w, "bad credentials", http.StatusUnauthorized)
		return
	}
	var req struct {
		Query     string          `json:"query"`
		Variables json.RawMessage `json:"variables"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if !strings.Contains(req.Query, "createCommitOnBranch") {
		fmt.Fprintf(w, `{"data":{"repository":{"ref":{"target":{"oid":%q}}}}}`, f.headOID())
		if f.moves > 0 {
			f.moves--
			f.head++
		}
		return
	}
	var vars struct {
		Input commitOnBranchInput `json:"input"`
	}
	if err := json.Unmarshal(req.Variables, &vars); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.commits = append(f.commits, vars.Input)
	if vars.Input.ExpectedHeadOid != f.headOID() {
		fmt.Fprintf(w, `{"data":{"createCommitOnBranch":null},"errors":[{"type":"STALE_DATA","message":"Expected branch to point to \"%s\" but it did not. Pull and try again!"}]}`, vars.Input.ExpectedHeadOid)
		return
	}
	f.head++
	fmt.Fprintf(w, `{"data":{"createCommitOnBranch":{"commit":{"oid":%q}}}}`, f.headOID())
}

func TestCommitChangelog(t *testing.T) {
	cases := []struct {
		name        string
		moves       int
		empty       bool
		wantOID     string
		wantErr     error
		wantHeads   []string // expectedHeadOid of each mutation.
		wantPrepare []string // heads passed to prepare.
	}{
		{
			name:        "main does not move",
			wantOID:     "head1",
			wantHeads:   []string{"head0"},
			wantPrepare: []string{"head0"},
		},
		{
			name:        "main moves once",
			moves:       1,
			wantOID:     "head2",
			wantHeads:   []string{"head0", "head1"},
			wantPrepare: []string{"head0", "head1"},
		},
		{
			name:        "main moves on each attempt",
			moves:       commitAttempts,
			wantErr:     errHeadMoved,
			wantHeads:   []string{"head0", "head1", "head2"},
			wantPrepare: []string{"head0", "head1", "head2"},
		},
		{
			name:        "no changes",
			empty:       true,
			wantPrepare: []string{"head0"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeGitHub{moves: tc.moves}
			srv := httptest.NewServer(fake)
			defer srv.Close()
			gh := &githubGraphQL{url: srv.URL, token: "test-token", client: srv.Client()}

			var prepared []string
			prepare := func(_ context.Context, head string) (changelogChange, error) {
				prepared = append(prepared, head)
				if tc.empty {
					return changelogChange{}, nil
				}
				return changelogChange{writes: map[string]string{changelogPath + "/index.mdx": "index at " + head}}, nil
			}

			oid, err := commitChangelog(context.Background(), gh, apoxyCloudRepo, "main", "[docs2] add v0.21.0 release notes", prepare)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("commitChangelog() error = %v, want %v", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("commitChangelog() error = %v", err)
			}
			if oid != tc.wantOID {
				t.Errorf("commitChangelog() = %q, want %q", oid, tc.wantOID)
			}
			if !reflect.DeepEqual(prepared, tc.wantPrepare) {
				t.Errorf("prepare heads = %v, want %v", prepared, tc.wantPrepare)
			}
			var heads []string
			for i, c := range fake.commits {
				heads = append(heads, c.ExpectedHeadOid)
				// Each attempt sends the change computed from its own head.
				want := base64.StdEncoding.EncodeToString([]byte("index at " + c.ExpectedHeadOid))
				if got := c.FileChanges.Additions[0].Contents; got != want {
					t.Errorf("commit %d contents = %q, want %q", i, got, want)
				}
			}
			if !reflect.DeepEqual(heads, tc.wantHeads) {
				t.Errorf("mutation heads = %v, want %v", heads, tc.wantHeads)
			}
		})
	}
}
