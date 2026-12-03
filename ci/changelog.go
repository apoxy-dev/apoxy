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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"dagger/apoxy-cli/internal/dagger"
)

const (
	apoxyRepo        = "apoxy-dev/apoxy"
	apoxyCloudRepo   = "apoxy-dev/apoxy-cloud"
	apoxyCloudURL    = "https://github.com/" + apoxyCloudRepo + ".git"
	apoxyCloudBranch = "main"
	githubGraphQLURL = "https://api.github.com/graphql"
	changelogPath    = "run/docs2/content/docs/changelog"
	indexFile        = "index.mdx"
	archiveFile      = "archive.mdx"
	maxIndexEntries  = 10
	changelogModel   = "claude-sonnet-4-6"
	// commitAttempts limits how often the job reads main again after main
	// moved before the commit.
	commitAttempts = 3
)

// ghRelease mirrors the subset of the GitHub /releases/tags response we
// need. https://docs.github.com/en/rest/releases/releases
type ghRelease struct {
	Body        string    `json:"body"`
	PublishedAt time.Time `json:"published_at"`
	TagName     string    `json:"tag_name"`
}

// PublishApoxyCloudChangelog appends a new release entry to apoxy-cloud's
// docs2 changelog, trims the index to the most recent maxIndexEntries
// releases (older entries move to archive.mdx), and commits the change to
// apoxy-cloud main.
//
// The function runs a single Sonnet pass over the GitHub release body to
// reshape it into docs2 MDX style; it does not depend on the apoxy-cli
// source tree.
//
// The commit goes through the GitHub GraphQL createCommitOnBranch mutation
// because GitHub signs commits made this way, and main accepts only signed
// commits. When dryRun is true, the function makes no commit and returns
// the diff instead.
func (m *ApoxyCli) PublishApoxyCloudChangelog(
	ctx context.Context,
	tag string,
	githubToken *dagger.Secret,
	apoxyCloudToken *dagger.Secret,
	// +optional
	dryRun bool,
) (string, error) {
	ghTokenPlain, err := githubToken.Plaintext(ctx)
	if err != nil {
		return "", fmt.Errorf("read github token: %w", err)
	}
	cloudTokenPlain, err := apoxyCloudToken.Plaintext(ctx)
	if err != nil {
		return "", fmt.Errorf("read apoxy-cloud token: %w", err)
	}

	rel, err := fetchGitHubRelease(ctx, apoxyRepo, tag, ghTokenPlain)
	if err != nil {
		return "", fmt.Errorf("fetch release %s: %w", tag, err)
	}
	prevTag, err := previousGitHubTag(ctx, apoxyRepo, tag, ghTokenPlain)
	if err != nil {
		// Non-fatal — the body just won't get a Full Changelog footer.
		fmt.Printf("warning: previous tag lookup failed for %s: %v\n", tag, err)
		prevTag = ""
	}

	llmReply, err := dag.LLM(dagger.LLMOpts{Model: changelogModel}).
		WithPrompt(buildChangelogPrompt(tag, prevTag, rel.Body)).
		LastReply(ctx)
	if err != nil {
		return "", fmt.Errorf("llm reformat: %w", err)
	}
	desc, body, ok := parseLLMChangelog(llmReply)
	if !ok {
		fmt.Println("warning: LLM output did not match expected format; falling back to raw GitHub release body")
		desc = firstParagraph(rel.Body)
		body = strings.TrimSpace(rel.Body)
		if prevTag != "" && !strings.Contains(body, "Full Changelog") {
			body += fmt.Sprintf(
				"\n\n**Full Changelog**: [%s...%s](https://github.com/%s/compare/%s...%s)",
				prevTag, tag, apoxyRepo, prevTag, tag,
			)
		}
	}
	if desc == "" {
		desc = "Released " + rel.PublishedAt.UTC().Format("Jan 2, 2006") + "."
	}

	gh := &githubGraphQL{url: githubGraphQLURL, token: cloudTokenPlain, client: http.DefaultClient}
	repo := dag.Git(apoxyCloudURL, dagger.GitOpts{
		HTTPAuthUsername: "x-access-token",
		HTTPAuthToken:    apoxyCloudToken,
	})
	// The changes are computed from the same commit that the mutation names
	// as expectedHeadOid, so a commit never drops a change made on main.
	prepare := func(ctx context.Context, head string) (changelogChange, error) {
		cdir := repo.Commit(head).Tree().Directory(changelogPath)
		return buildChangelogChange(ctx, cdir, tag, desc, body, rel.PublishedAt.UTC())
	}

	if dryRun {
		head, err := gh.branchHead(ctx, apoxyCloudRepo, apoxyCloudBranch)
		if err != nil {
			return "", err
		}
		change, err := prepare(ctx, head)
		if err != nil {
			return "", err
		}
		return dryRunChangelog(ctx, repo.Commit(head).Tree(), change, tag)
	}

	headline := fmt.Sprintf("[docs2] add %s release notes", tag)
	oid, err := commitChangelog(ctx, gh, apoxyCloudRepo, apoxyCloudBranch, headline, prepare)
	if err != nil {
		return "", err
	}
	if oid == "" {
		return fmt.Sprintf("No changelog changes for %s; skipping commit.", tag), nil
	}
	return fmt.Sprintf("Committed %s release notes to %s@%s as %s.", tag, apoxyCloudRepo, apoxyCloudBranch, oid), nil
}

// changelogChange holds the file changes for one changelog commit. Paths are
// relative to the apoxy-cloud repo root.
type changelogChange struct {
	writes  map[string]string
	deletes []string
}

func (c changelogChange) empty() bool {
	return len(c.writes) == 0 && len(c.deletes) == 0
}

// buildChangelogChange computes the new page, index and archive for tag on
// top of cdir. Files whose contents do not change are left out.
func buildChangelogChange(ctx context.Context, cdir *dagger.Directory, tag, desc, body string, pub time.Time) (changelogChange, error) {
	slug := changelogSlug(tag)
	order, err := nextChangelogOrder(ctx, cdir, slug)
	if err != nil {
		return changelogChange{}, fmt.Errorf("compute order: %w", err)
	}

	dateStr := pub.Format("Jan 2, 2006")
	pageContent := renderChangelogPage(tag, desc, body, dateStr, order)

	indexContents, err := cdir.File(indexFile).Contents(ctx)
	if err != nil {
		return changelogChange{}, fmt.Errorf("read %s: %w", indexFile, err)
	}
	archiveContents, err := cdir.File(archiveFile).Contents(ctx)
	if err != nil {
		return changelogChange{}, fmt.Errorf("read %s: %w", archiveFile, err)
	}
	pageFile := slug + ".mdx"
	oldPage, err := optionalFileContents(ctx, cdir, pageFile)
	if err != nil {
		return changelogChange{}, err
	}

	newIndex := insertIndexEntry(indexContents, tag, slug, dateStr, desc, pub.Year())
	trimmedIndex, newArchive, archivedSlugs := trimIndexAndArchive(newIndex, archiveContents, dateStr)

	change := changelogChange{writes: map[string]string{}}
	for _, f := range []struct{ name, old, new string }{
		{pageFile, oldPage, pageContent},
		{indexFile, indexContents, trimmedIndex},
		{archiveFile, archiveContents, newArchive},
	} {
		if f.old != f.new {
			change.writes[changelogPath+"/"+f.name] = f.new
		}
	}
	for _, s := range archivedSlugs {
		exists, err := cdir.Exists(ctx, s+".mdx")
		if err != nil {
			return changelogChange{}, fmt.Errorf("check %s.mdx: %w", s, err)
		}
		if exists {
			change.deletes = append(change.deletes, changelogPath+"/"+s+".mdx")
		}
	}
	return change, nil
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

// dryRunChangelog applies change to tree and returns the git status and diff.
func dryRunChangelog(ctx context.Context, tree *dagger.Directory, change changelogChange, tag string) (string, error) {
	updated := tree
	paths := make([]string, 0, len(change.writes))
	for p := range change.writes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		updated = updated.WithNewFile(p, change.writes[p])
	}
	for _, p := range change.deletes {
		updated = updated.WithoutFile(p)
	}
	script := fmt.Sprintf(`
set -e
echo "=== DRY RUN for %s — staged changes (not committed) ==="
git status --short %s
echo "=== diff ==="
git diff --cached -- %s
`, tag, changelogPath, changelogPath)
	return dag.Container().
		From("alpine/git:latest").
		WithMountedDirectory("/repo", updated).
		WithWorkdir("/repo").
		WithExec([]string{"git", "add", "-A", changelogPath}).
		WithExec([]string{"sh", "-c", script}).
		Stdout(ctx)
}

// commitChangelog reads the branch head, computes the change on top of it,
// and commits it. When the branch moves before the commit, it starts again,
// up to commitAttempts times. It returns "" when there is nothing to commit.
func commitChangelog(
	ctx context.Context,
	gh *githubGraphQL,
	repo, branch, headline string,
	prepare func(ctx context.Context, head string) (changelogChange, error),
) (string, error) {
	var err error
	for attempt := 1; attempt <= commitAttempts; attempt++ {
		var head string
		head, err = gh.branchHead(ctx, repo, branch)
		if err != nil {
			return "", err
		}
		var change changelogChange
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
func buildCommitInput(repo, branch, head, headline string, change changelogChange) commitOnBranchInput {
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

// changelogSlug returns the per-release MDX filename stem for a tag.
func changelogSlug(tag string) string {
	return "apoxy-" + strings.ReplaceAll(tag, ".", "-")
}

// --- GitHub REST helpers -----------------------------------------------------

func githubGET(ctx context.Context, url, token string, into any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		b, _ := io.ReadAll(res.Body)
		return fmt.Errorf("%s: %s: %s", url, res.Status, b)
	}
	return json.NewDecoder(res.Body).Decode(into)
}

func fetchGitHubRelease(ctx context.Context, repo, tag, token string) (*ghRelease, error) {
	var rel ghRelease
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", repo, tag)
	if err := githubGET(ctx, url, token, &rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// previousGitHubTag returns the tag of the release published immediately
// before `tag`, or "" if `tag` is the oldest known release.
func previousGitHubTag(ctx context.Context, repo, tag, token string) (string, error) {
	var rels []ghRelease
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=200", repo)
	if err := githubGET(ctx, url, token, &rels); err != nil {
		return "", err
	}
	sort.Slice(rels, func(i, j int) bool {
		return rels[i].PublishedAt.After(rels[j].PublishedAt)
	})
	for i, r := range rels {
		if r.TagName == tag && i+1 < len(rels) {
			return rels[i+1].TagName, nil
		}
	}
	return "", nil
}

// --- LLM prompt + parser -----------------------------------------------------

func buildChangelogPrompt(tag, prevTag, rawNotes string) string {
	full := ""
	if prevTag != "" {
		full = fmt.Sprintf(
			"\n\nEnd the body with this exact line (no surrounding blank lines beyond a single one above it):\n"+
				"**Full Changelog**: [%s...%s](https://github.com/%s/compare/%s...%s)",
			prevTag, tag, apoxyRepo, prevTag, tag,
		)
	}
	return fmt.Sprintf(`You are rewriting GitHub release notes for tag %s into a docs2 MDX changelog page.

Output EXACTLY two sections separated by the literal sentinel lines "===DESC===" and "===BODY===". No other text.

===DESC===
<One sentence, plain text, no markdown, no leading "This release", no trailing
period drama. ≤180 characters. Summarize the most important user-facing changes.>

===BODY===
<docs2 MDX body. Open with one or two sentences that mirror the description,
written as prose (no heading). Then group changes under these headings, in this
order, skipping any heading that would have no bullets:

## Features
## Bug Fixes
## Improvements
## Infrastructure

Each bullet must be on a single line in this exact shape:
- **Short title** ([abbrevhash](https://github.com/%s/commit/<hash>))

When multiple commits share a theme, group them as:
- **Short title** ([h1](https://github.com/%s/commit/<h1>), [h2](https://github.com/%s/commit/<h2>))

Use ONLY external https links. Do NOT write any link whose target starts with
"/" — internal MDX links are routed by the site's basename and must not appear
in changelog bodies.

Do NOT emit YAML front-matter, h1 headings, or commentary before/after the
sections.>%s

Raw GitHub release notes for %s follow between the BEGIN/END markers. Use them
as the source of truth for content; reshape into the structure above:

BEGIN RAW NOTES
%s
END RAW NOTES
`, tag, apoxyRepo, apoxyRepo, apoxyRepo, full, tag, rawNotes)
}

// parseLLMChangelog extracts the description and body sections from the
// model reply. Returns ok=false if the sentinels are missing.
func parseLLMChangelog(reply string) (desc, body string, ok bool) {
	const (
		descSep = "===DESC==="
		bodySep = "===BODY==="
	)
	di := strings.Index(reply, descSep)
	bi := strings.Index(reply, bodySep)
	if di < 0 || bi < 0 || bi < di {
		return "", "", false
	}
	desc = strings.TrimSpace(reply[di+len(descSep) : bi])
	body = strings.TrimSpace(reply[bi+len(bodySep):])
	// The description is supposed to be a single sentence; if the LLM
	// added a second line, drop it.
	if nl := strings.IndexByte(desc, '\n'); nl > 0 {
		desc = strings.TrimSpace(desc[:nl])
	}
	if desc == "" || body == "" {
		return "", "", false
	}
	return desc, body, true
}

// firstParagraph picks the first non-heading, non-bullet, non-link line of a
// markdown body. Used only as the fallback description when LLM parsing fails.
func firstParagraph(body string) string {
	for _, ln := range strings.Split(body, "\n") {
		s := strings.TrimSpace(ln)
		if s == "" {
			continue
		}
		switch s[0] {
		case '#', '*', '-', '{', '[':
			continue
		}
		if strings.HasPrefix(s, "**Full") {
			continue
		}
		return s
	}
	return ""
}

// --- Order computation -------------------------------------------------------

var orderRe = regexp.MustCompile(`(?m)^order:\s*(\d+)\s*$`)

// nextChangelogOrder returns the order: value to use for a new (or
// re-published) release page. Re-runs preserve the existing order so the
// page doesn't jump around in the sidebar. New releases get
// (current minimum order) - 1, so they sit at the top.
func nextChangelogOrder(ctx context.Context, cdir *dagger.Directory, slug string) (int, error) {
	existingPath := slug + ".mdx"
	if exists, _ := cdir.Exists(ctx, existingPath); exists {
		contents, err := cdir.File(existingPath).Contents(ctx)
		if err == nil {
			if m := orderRe.FindStringSubmatch(contents); m != nil {
				n, err := strconv.Atoi(m[1])
				if err == nil {
					return n, nil
				}
			}
		}
	}

	matches, err := cdir.Glob(ctx, "apoxy-*.mdx")
	if err != nil {
		return 0, err
	}
	lo := 200
	for _, p := range matches {
		c, err := cdir.File(p).Contents(ctx)
		if err != nil {
			return 0, fmt.Errorf("read %s: %w", p, err)
		}
		if m := orderRe.FindStringSubmatch(c); m != nil {
			n, _ := strconv.Atoi(m[1])
			if n < lo {
				lo = n
			}
		}
	}
	return lo - 1, nil
}

// --- Page rendering ----------------------------------------------------------

func renderChangelogPage(tag, desc, body, date string, order int) string {
	return fmt.Sprintf(`---
title: "Apoxy %s"
navTitle: "%s"
description: "%s"
section: changelog
group: "Recent releases"
order: %d
eyebrow: Release
updated: "%s"
---

%s
`, tag, tag, yamlEsc(desc), order, date, strings.TrimSpace(body))
}

func yamlEsc(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

// --- Index manipulation ------------------------------------------------------

var (
	indexUpdatedRe     = regexp.MustCompile(`(?m)^updated:\s*".*"$`)
	indexYearRe        = regexp.MustCompile(`(?m)^## (\d{4})\n`)
	indexEntryHeaderRe = regexp.MustCompile(`(?m)^### \[Apoxy (v[\d.]+)\]\(/changelog/(apoxy-v[\d-]+)\) — (.+)$`)
)

// insertIndexEntry inserts (or refreshes) the entry for tag in index.mdx.
// Idempotent: if the slug is already present, returns the input unchanged.
func insertIndexEntry(index, tag, slug, date, desc string, year int) string {
	if strings.Contains(index, fmt.Sprintf("](/changelog/%s)", slug)) {
		return index
	}
	out := indexUpdatedRe.ReplaceAllString(index, fmt.Sprintf(`updated: "%s"`, date))
	entry := fmt.Sprintf("### [Apoxy %s](/changelog/%s) — %s\n\n%s\n\n", tag, slug, date, desc)
	marker := fmt.Sprintf("## %d\n\n", year)
	if strings.Contains(out, marker) {
		return strings.Replace(out, marker, marker+entry, 1)
	}
	section := fmt.Sprintf("## %d\n\n%s", year, entry)
	if loc := indexYearRe.FindStringIndex(out); loc != nil {
		return out[:loc[0]] + section + out[loc[0]:]
	}
	return strings.TrimRight(out, "\n") + "\n\n" + section
}

// indexEntry captures one parsed `### [Apoxy ...] — date\n\n<desc>\n\n` block.
type indexEntry struct {
	tag, slug, date, desc string
	start, end            int // byte offsets in the source string
}

// parseIndexEntries walks `### [Apoxy ...] — date` headings and pairs each
// with the following description paragraph. Entry byte ranges include the
// heading, the blank line after it, the description paragraph, and the
// trailing blank line — so that removing index[entry.start:entry.end]
// cleanly excises the block.
func parseIndexEntries(index string) []indexEntry {
	var entries []indexEntry
	// Iterate over each header position in the source.
	headers := indexEntryHeaderRe.FindAllStringSubmatchIndex(index, -1)
	if len(headers) == 0 {
		return nil
	}
	// To find where each entry's description ends, find the start of the
	// next entry — which is either the next `### ` header, the next `## `
	// year header, or EOF.
	nextDelim := func(after int) int {
		// Earliest index of "\n### " or "\n## " after `after`, or len(index).
		bound := len(index)
		if i := strings.Index(index[after:], "\n### "); i >= 0 {
			if cand := after + i + 1; cand < bound {
				bound = cand
			}
		}
		if i := strings.Index(index[after:], "\n## "); i >= 0 {
			if cand := after + i + 1; cand < bound {
				bound = cand
			}
		}
		return bound
	}
	for _, m := range headers {
		// m[0:1] is the header line bounds (excluding the trailing newline).
		headerStart := m[0]
		headerEnd := m[1] // points to the '\n' at the end of the header line
		tag := index[m[2]:m[3]]
		slug := index[m[4]:m[5]]
		date := strings.TrimSpace(index[m[6]:m[7]])

		// Description begins after the blank line that follows the header.
		// Defensive: if there's no blank line, treat the description as empty.
		descStart := headerEnd + 1 // skip header's '\n'
		// Skip a single blank line, if present.
		if strings.HasPrefix(index[descStart:], "\n") {
			descStart++
		}
		entryEnd := nextDelim(descStart)
		desc := strings.TrimSpace(index[descStart:entryEnd])

		entries = append(entries, indexEntry{
			tag:   tag,
			slug:  slug,
			date:  date,
			desc:  desc,
			start: headerStart,
			end:   entryEnd,
		})
	}
	return entries
}

// trimIndexAndArchive enforces the maxIndexEntries cap on index.mdx.
// Entries beyond the cap are removed from the index and inserted into
// archive.mdx in the condensed form already used by archive.mdx, and
// the corresponding per-release MDX file slugs are returned so the
// caller can WithoutFile() them. Idempotent: entries whose GitHub
// release URL is already in archive.mdx are not re-inserted.
func trimIndexAndArchive(index, archive, today string) (newIndex, newArchive string, archivedSlugs []string) {
	entries := parseIndexEntries(index)
	if len(entries) <= maxIndexEntries {
		return index, archive, nil
	}

	// Iterate from the tail (oldest) and pop until we're at the cap.
	overflow := entries[maxIndexEntries:]

	// Rebuild index without the overflow entries. Walk byte ranges in
	// reverse to keep offsets valid.
	newIndex = index
	for i := len(overflow) - 1; i >= 0; i-- {
		e := overflow[i]
		newIndex = newIndex[:e.start] + newIndex[e.end:]
	}
	// Drop any year-section headings that are now followed only by another
	// year heading (or EOF) with no entries between them.
	newIndex = stripEmptyYearSections(newIndex)
	// Bump `updated:` to today.
	newIndex = indexUpdatedRe.ReplaceAllString(newIndex, fmt.Sprintf(`updated: "%s"`, today))

	newArchive = archive
	for _, e := range overflow {
		tagURL := fmt.Sprintf("https://github.com/%s/releases/tag/%s", apoxyRepo, e.tag)
		if strings.Contains(newArchive, tagURL) {
			// Already archived. Still flag the per-release MDX for deletion
			// so cleanup happens on re-runs after a manual edit.
			archivedSlugs = append(archivedSlugs, e.slug)
			continue
		}
		year, err := parseEntryYear(e.date)
		if err != nil {
			fmt.Printf("warning: could not parse year from %q for %s, skipping archive: %v\n", e.date, e.tag, err)
			continue
		}
		newArchive = insertArchiveEntry(newArchive, e.tag, e.date, e.desc, year, tagURL)
		archivedSlugs = append(archivedSlugs, e.slug)
	}
	if len(archivedSlugs) > 0 {
		newArchive = indexUpdatedRe.ReplaceAllString(newArchive, fmt.Sprintf(`updated: "%s"`, today))
	}
	return newIndex, newArchive, archivedSlugs
}

// stripEmptyYearSections removes any `## YYYY\n\n` heading that has no
// `### ` entries underneath before the next `## ` heading or EOF.
func stripEmptyYearSections(index string) string {
	locs := indexYearRe.FindAllStringIndex(index, -1)
	if len(locs) == 0 {
		return index
	}
	// Walk in reverse so removals don't shift earlier offsets.
	for i := len(locs) - 1; i >= 0; i-- {
		start := locs[i][0]
		var end int
		if i+1 < len(locs) {
			end = locs[i+1][0]
		} else {
			end = len(index)
		}
		section := index[start:end]
		if !strings.Contains(section, "### ") {
			index = index[:start] + index[end:]
		}
	}
	return index
}

// insertArchiveEntry adds a condensed entry to archive.mdx under the
// matching `## YEAR` heading, creating the year section above the next
// newer one if it doesn't exist.
func insertArchiveEntry(archive, tag, date, desc string, year int, tagURL string) string {
	entry := fmt.Sprintf("### Apoxy %s — %s\n\n%s\n\n[GitHub release ↗](%s)\n\n", tag, date, desc, tagURL)
	marker := fmt.Sprintf("## %d\n\n", year)
	if strings.Contains(archive, marker) {
		return strings.Replace(archive, marker, marker+entry, 1)
	}
	section := fmt.Sprintf("## %d\n\n%s", year, entry)
	if loc := indexYearRe.FindStringIndex(archive); loc != nil {
		return archive[:loc[0]] + section + archive[loc[0]:]
	}
	return strings.TrimRight(archive, "\n") + "\n\n" + section
}

// parseEntryYear extracts the year from a "Jan 2, 2006"-style date string.
func parseEntryYear(date string) (int, error) {
	t, err := time.Parse("Jan 2, 2006", strings.TrimSpace(date))
	if err != nil {
		return 0, err
	}
	return t.Year(), nil
}
