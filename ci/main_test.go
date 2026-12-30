package main

import (
	"slices"
	"testing"
)

func TestParseReleaseNotes(t *testing.T) {
	cases := []struct {
		name    string
		reply   string
		want    string
		wantErr bool
	}{
		{
			name:  "notes only",
			reply: "===NOTES===\nSummary.\n\n## Features\n- One",
			want:  "Summary.\n\n## Features\n- One",
		},
		{
			name:  "commentary before the marker is dropped",
			reply: "Here are the release notes:\n\n---\n===NOTES===\n\nSummary.",
			want:  "Summary.",
		},
		{
			name:    "no marker",
			reply:   "Here are the release notes:\n\nSummary.",
			wantErr: true,
		},
		{
			name:    "nothing after the marker",
			reply:   "===NOTES===\n  \n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseReleaseNotes(tc.reply)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGithubReleaseArgsPrerelease(t *testing.T) {
	cases := []struct {
		tag  string
		want bool
	}{
		{tag: "v0.24.3", want: false},
		{tag: "v0.24.3-rc00", want: true},
		{tag: "v0.24.3-rc12", want: true},
		{tag: "v0.24.3-rc", want: false},
		{tag: "v0.24.3-src1", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.tag, func(t *testing.T) {
			got := slices.Contains(githubReleaseArgs(tc.tag, "notes"), "--prerelease")
			if got != tc.want {
				t.Fatalf("--prerelease = %v, want %v", got, tc.want)
			}
		})
	}
}
