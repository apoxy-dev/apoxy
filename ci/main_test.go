package main

import (
	"strings"
	"testing"
)

func TestParseReleaseNotes(t *testing.T) {
	cases := []struct {
		name    string
		reply   string
		want    string
		wantErr string
	}{
		{
			name:  "complete reply",
			reply: "===NOTES===\nSummary.\n\n## Features\n- One\n\n===END===\n",
			want:  "Summary.\n\n## Features\n- One",
		},
		{
			name:  "commentary before the marker is dropped",
			reply: "I will end with ===END===.\n\n---\n===NOTES===\n\nSummary.\n===END===",
			want:  "Summary.",
		},
		{
			name:    "no marker",
			reply:   "Here are the release notes:\n\nSummary.\n===END===",
			wantErr: "has no ===NOTES=== line",
		},
		{
			name:    "nothing after the marker",
			reply:   "===NOTES===\n  \n===END===",
			wantErr: "is empty after ===NOTES===",
		},
		{
			name:    "cut reply",
			reply:   "===NOTES===\nSummary.\n\n## Features\n- On",
			wantErr: "reply was cut or has no end marker",
		},
		{
			name:    "text after the end marker",
			reply:   "===NOTES===\nSummary.\n===END===\nMore text.",
			wantErr: "reply was cut or has no end marker",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseReleaseNotes(tc.reply)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
