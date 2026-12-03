package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"dagger/apoxy-cli/internal/dagger"
)

// CI jobs commit to other repos with the GitHub GraphQL createCommitOnBranch
// mutation, because GitHub signs commits made this way.

const (
	githubGraphQLURL = "https://api.github.com/graphql"
	// commitAttempts limits how often a job reads the branch again after the
	// branch moved before the commit.
	commitAttempts = 3
)

// branchChange holds the file changes for one commit. Paths are relative to
// the repo root.
type branchChange struct {
	writes  map[string]string
	deletes []string
}

func (c branchChange) empty() bool {
	return len(c.writes) == 0 && len(c.deletes) == 0
}

// optionalFileContents returns "" when the file does not exist.
func optionalFileContents(ctx context.Context, dir *dagger.Directory, name string) (string, error) {
	exists, err := dir.Exists(ctx, name)
	if err != nil {
		return "", fmt.Errorf("check %s: %w", name, err)
	}
	if !exists {
		return "", nil
	}
	contents, err := dir.File(name).Contents(ctx)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	return contents, nil
}

// commitOnBranch reads the branch head, computes the change on top of it,
// and commits it. When the branch moves before the commit, it starts again,
// up to commitAttempts times. It returns "" when there is nothing to commit.
func commitOnBranch(
	ctx context.Context,
	gh *githubGraphQL,
	repo, branch, headline string,
	prepare func(ctx context.Context, head string) (branchChange, error),
) (string, error) {
	var err error
	for attempt := 1; attempt <= commitAttempts; attempt++ {
		var head string
		head, err = gh.branchHead(ctx, repo, branch)
		if err != nil {
			return "", err
		}
		var change branchChange
		change, err = prepare(ctx, head)
		if err != nil {
			return "", err
		}
		if change.empty() {
			return "", nil
		}
		var oid string
		oid, err = gh.createCommitOnBranch(ctx, buildCommitInput(repo, branch, head, headline, change))
		if err == nil {
			return oid, nil
		}
		if !errors.Is(err, errHeadMoved) {
			return "", err
		}
		fmt.Printf("warning: %s@%s moved during commit attempt %d: %v\n", repo, branch, attempt, err)
	}
	return "", fmt.Errorf("%s@%s moved during each of %d commit attempts; run the job again: %w", repo, branch, commitAttempts, err)
}

// --- GitHub GraphQL helpers --------------------------------------------------

// Input types of the createCommitOnBranch mutation.
// https://docs.github.com/en/graphql/reference/input-objects#createcommitonbranchinput
type commitOnBranchInput struct {
	Branch          committableBranch `json:"branch"`
	ExpectedHeadOid string            `json:"expectedHeadOid"`
	FileChanges     fileChanges       `json:"fileChanges"`
	Message         commitMessage     `json:"message"`
}

type committableBranch struct {
	RepositoryNameWithOwner string `json:"repositoryNameWithOwner"`
	BranchName              string `json:"branchName"`
}

type fileChanges struct {
	Additions []fileAddition `json:"additions,omitempty"`
	Deletions []fileDeletion `json:"deletions,omitempty"`
}

type fileAddition struct {
	Path     string `json:"path"`
	Contents string `json:"contents"` // Base64.
}

type fileDeletion struct {
	Path string `json:"path"`
}

type commitMessage struct {
	Headline string `json:"headline"`
}

// buildCommitInput converts change into the mutation input. Paths are sorted
// so that the same change always gives the same request.
func buildCommitInput(repo, branch, head, headline string, change branchChange) commitOnBranchInput {
	in := commitOnBranchInput{
		Branch:          committableBranch{RepositoryNameWithOwner: repo, BranchName: branch},
		ExpectedHeadOid: head,
		Message:         commitMessage{Headline: headline},
	}
	paths := make([]string, 0, len(change.writes))
	for p := range change.writes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		in.FileChanges.Additions = append(in.FileChanges.Additions, fileAddition{
			Path:     p,
			Contents: base64.StdEncoding.EncodeToString([]byte(change.writes[p])),
		})
	}
	deletes := append([]string(nil), change.deletes...)
	sort.Strings(deletes)
	for _, p := range deletes {
		in.FileChanges.Deletions = append(in.FileChanges.Deletions, fileDeletion{Path: p})
	}
	return in
}

// errHeadMoved tells that the branch head is not the expectedHeadOid.
var errHeadMoved = errors.New("branch head moved")

type githubGraphQL struct {
	url    string
	token  string
	client *http.Client
}

type graphQLError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

func (g *githubGraphQL) do(ctx context.Context, query string, vars map[string]any, into any) error {
	payload, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(res.Body)
		return fmt.Errorf("graphql: %s: %s", res.Status, b)
	}
	var out struct {
		Data   json.RawMessage `json:"data"`
		Errors []graphQLError  `json:"errors"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return fmt.Errorf("decode graphql response: %w", err)
	}
	if len(out.Errors) > 0 {
		msgs := make([]string, 0, len(out.Errors))
		for _, e := range out.Errors {
			// GitHub sends STALE_DATA when expectedHeadOid is not the branch head.
			if e.Type == "STALE_DATA" || strings.Contains(e.Message, "Expected branch to point to") {
				return fmt.Errorf("%w: %s", errHeadMoved, e.Message)
			}
			msgs = append(msgs, e.Message)
		}
		return fmt.Errorf("graphql: %s", strings.Join(msgs, "; "))
	}
	return json.Unmarshal(out.Data, into)
}

const branchHeadQuery = `query($owner: String!, $name: String!, $ref: String!) {
  repository(owner: $owner, name: $name) {
    ref(qualifiedName: $ref) { target { oid } }
  }
}`

// branchHead returns the commit OID that branch points to.
func (g *githubGraphQL) branchHead(ctx context.Context, repo, branch string) (string, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok {
		return "", fmt.Errorf("repo %q is not owner/name", repo)
	}
	var data struct {
		Repository struct {
			Ref *struct {
				Target struct {
					Oid string `json:"oid"`
				} `json:"target"`
			} `json:"ref"`
		} `json:"repository"`
	}
	vars := map[string]any{"owner": owner, "name": name, "ref": "refs/heads/" + branch}
	if err := g.do(ctx, branchHeadQuery, vars, &data); err != nil {
		return "", fmt.Errorf("read %s@%s head: %w", repo, branch, err)
	}
	if data.Repository.Ref == nil || data.Repository.Ref.Target.Oid == "" {
		return "", fmt.Errorf("branch %s@%s not found", repo, branch)
	}
	return data.Repository.Ref.Target.Oid, nil
}

const createCommitMutation = `mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}`

// createCommitOnBranch makes the commit and returns its OID.
func (g *githubGraphQL) createCommitOnBranch(ctx context.Context, in commitOnBranchInput) (string, error) {
	var data struct {
		CreateCommitOnBranch struct {
			Commit struct {
				Oid string `json:"oid"`
			} `json:"commit"`
		} `json:"createCommitOnBranch"`
	}
	if err := g.do(ctx, createCommitMutation, map[string]any{"input": in}, &data); err != nil {
		return "", fmt.Errorf("commit to %s@%s: %w", in.Branch.RepositoryNameWithOwner, in.Branch.BranchName, err)
	}
	return data.CreateCommitOnBranch.Commit.Oid, nil
}
